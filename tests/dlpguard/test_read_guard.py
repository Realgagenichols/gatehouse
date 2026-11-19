"""R24 / R20 — the suite-facing read guard: ``evaluate_read(path) -> ReadVerdict``."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import pytest

from gatehouse.dlpguard import ReadVerdict, evaluate_read
from gatehouse.dlpguard import guard as guard_mod

REPO_ROOT = Path(__file__).resolve().parents[2]
SSNS = [f"{100 + i}-{10 + i}-{1000 + i}" for i in range(9)]
KEY_BLOCK = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
    "-----END RSA PRIVATE KEY-----\n"
)
SECRET_LINE = "password=hunter2hunter2\n"


def _set_xattr(path: str, name: str, value: str) -> None:
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/xattr", "-w", name, value, path], check=True)
    else:
        os.setxattr(path, f"user.{name}", value.encode())


def _list_xattrs(path: str) -> list[str]:
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/xattr", path], check=True, capture_output=True, text=True)
        return sorted(out.stdout.split())
    return sorted(os.listxattr(path))


def _snapshot(root: Path) -> dict:
    """Everything a read guard could disturb: names, bytes, mtimes, xattrs."""
    snap = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        snap[str(p.relative_to(root))] = (
            st.st_size, st.st_mtime_ns, st.st_mode,
            p.read_bytes() if p.is_file() else None,
            _list_xattrs(str(p)),
        )
    return snap


@pytest.fixture
def secret_file(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    path = work / "export.txt"
    path.write_text("ssn list\n" + "\n".join(SSNS) + "\n" + KEY_BLOCK)
    return path


class TestVerdict:
    def test_restricted_file(self, secret_file):
        verdict = evaluate_read(str(secret_file))

        assert isinstance(verdict, ReadVerdict)
        assert verdict.tier == "restricted"
        assert verdict.summary == (
            "9× Social Security Numbers (SSN), 1× Private cryptographic keys"
        )
        assert {(r.rule, r.count) for r in verdict.reasons} == {
            ("SSN_DASHED", 9), ("PRIVATE_KEY", 1),
        }
        assert all(r.description for r in verdict.reasons)

    def test_verdict_never_carries_matched_values(self, secret_file):
        verdict = evaluate_read(str(secret_file))
        rendered = repr(verdict) + json.dumps(verdict.to_dict())
        for ssn in SSNS:
            assert ssn not in rendered
        assert "MIIEvQ" not in rendered

    def test_plain_file_is_not_restricted(self, tmp_path):
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")
        verdict = evaluate_read(str(path))
        assert verdict.tier == "confidential"   # the policy's default tier
        assert verdict.reasons == ()
        assert verdict.summary == "no sensitive data indicators found"

    def test_tier_is_one_of_the_documented_values(self, tmp_path):
        path = tmp_path / "press.txt"
        path.write_text("FOR IMMEDIATE RELEASE: press release\n")
        assert evaluate_read(str(path)).tier == "public"
        assert set(guard_mod.TIERS) == {
            "restricted", "confidential", "internal", "public", "unknown",
        }

    def test_same_description_from_two_rules_is_summed_in_the_summary(self, tmp_path):
        path = tmp_path / "ids.txt"
        path.write_text(
            "SSN list\n123-45-6789\n123456789 234567891 345678912\n",
        )
        verdict = evaluate_read(str(path))
        assert "4× Social Security Numbers (SSN)" in verdict.summary
        assert {r.rule for r in verdict.reasons} >= {"SSN_DASHED", "SSN_NODASH"}

    def test_only_the_deciding_tier_is_summarised(self, tmp_path):
        path = tmp_path / "contract_notes.txt"   # Confidential by name
        path.write_text("ssn 123-45-6789\n")
        verdict = evaluate_read(str(path))
        assert verdict.summary == "1× Social Security Numbers (SSN)"


class TestNoState:
    @pytest.mark.regression
    def test_second_call_gives_the_same_answer(self, secret_file):
        """The old hook blocked once and then let the model's own retry through."""
        first = evaluate_read(str(secret_file))
        second = evaluate_read(str(secret_file))
        assert first == second
        assert second.tier == "restricted"

    @pytest.mark.regression
    def test_nothing_is_written_next_to_the_file_or_in_tmp(self, secret_file, monkeypatch):
        scratch = secret_file.parent.parent / "scratch"
        scratch.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(scratch))
        before = _snapshot(secret_file.parent)

        evaluate_read(str(secret_file))

        assert _snapshot(secret_file.parent) == before
        assert list(scratch.iterdir()) == []

    def test_snapshot_helper_sees_an_xattr_write(self, secret_file):
        """Proves the assertion above could fail: the old tier tag changes the snapshot."""
        before = _snapshot(secret_file.parent)
        _set_xattr(str(secret_file), "org.dlpguard.tier", "Restricted")
        assert _snapshot(secret_file.parent) != before

    def test_hook_module_and_override_state_are_gone(self):
        import importlib.util

        assert importlib.util.find_spec("gatehouse.dlpguard.hook") is None
        source = (REPO_ROOT / "gatehouse" / "dlpguard" / "guard.py").read_text()
        assert "CLAUDE_PLUGIN_ROOT" not in source
        assert "sys.path" not in source


class TestCacheIsNotTrusted:
    """R20 — the xattr cache is removed; every read is classified from content."""

    @pytest.mark.regression
    def test_attacker_written_public_tag_has_no_effect(self, secret_file):
        _set_xattr(str(secret_file), "org.dlpguard.tier", "Public")
        _set_xattr(str(secret_file), "org.dlpguard.tier.details", "nothing:::nothing")
        assert evaluate_read(str(secret_file)).tier == "restricted"

    @pytest.mark.regression
    def test_appending_a_secret_changes_the_verdict(self, tmp_path):
        path = tmp_path / "log.txt"
        path.write_text("Buy milk.\n")
        assert evaluate_read(str(path)).tier != "restricted"

        with path.open("a") as f:
            f.write(SECRET_LINE)

        assert evaluate_read(str(path)).tier == "restricted"

    @pytest.mark.regression
    def test_cli_does_not_trust_or_write_tags(self, secret_file, capsys):
        from gatehouse.dlpguard.cli import main

        _set_xattr(str(secret_file), "org.dlpguard.tier", "Public")
        tags_before = _list_xattrs(str(secret_file))

        with pytest.raises(SystemExit) as exc:
            main(["--check", str(secret_file)])

        assert exc.value.code == 1
        assert json.loads(capsys.readouterr().out)["tier"] == "Restricted"
        assert _list_xattrs(str(secret_file)) == tags_before

    def test_engine_has_no_xattr_api_left(self):
        from gatehouse.dlpguard.core import engine

        leftovers = [n for n in vars(engine) if "xattr" in n.lower()]
        assert leftovers == []
        assert [n for n in dir(engine.ClassificationEngine) if "cached" in n] == []


class TestNeverRaises:
    def test_missing_file_is_unknown(self, tmp_path):
        verdict = evaluate_read(str(tmp_path / "nope.txt"))
        assert verdict.tier == "unknown"
        assert [r.rule for r in verdict.reasons] == ["not_a_file"]

    def test_directory_is_unknown(self, tmp_path):
        assert evaluate_read(str(tmp_path)).tier == "unknown"

    @pytest.mark.parametrize("bad", [None, 42, "", "\x00bad"])
    def test_garbage_path_is_unknown(self, bad):
        assert evaluate_read(bad).tier == "unknown"

    @pytest.mark.regression
    def test_classifier_crash_is_unknown_and_does_not_leak_the_message(
        self, secret_file, monkeypatch,
    ):
        from gatehouse.dlpguard.core.engine import ClassificationEngine

        def boom(self, *a, **k):
            raise RuntimeError("matched 123-45-6789 in buffer")

        monkeypatch.setattr(ClassificationEngine, "classify_file", boom)

        verdict = evaluate_read(str(secret_file))

        assert verdict.tier == "unknown"
        assert [(r.rule, r.description) for r in verdict.reasons] == [
            ("error", "classification failed: RuntimeError"),
        ]
        assert "123-45-6789" not in repr(verdict)
        assert "123-45-6789" not in guard_mod.log_path().read_text()

    def test_policy_crash_is_unknown(self, secret_file, monkeypatch):
        def boom(*a, **k):
            raise OSError("disk on fire")

        monkeypatch.setattr(guard_mod, "load_policy", boom)
        assert evaluate_read(str(secret_file)).tier == "unknown"

    @pytest.mark.regression
    def test_budget_exhaustion_is_unknown_and_logged(self, tmp_path):
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")

        verdict = evaluate_read(str(path), budget_seconds=0)

        assert verdict.tier == "unknown"
        assert [r.rule for r in verdict.reasons] == ["budget_exhausted"]
        assert "budget" in verdict.summary
        assert "budget_exhausted" in guard_mod.log_path().read_text()

    def test_budget_comes_from_the_environment(self, tmp_path, monkeypatch):
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")
        monkeypatch.setenv("GATEHOUSE_DLP_BUDGET_SECONDS", "0")
        assert evaluate_read(str(path)).tier == "unknown"
        monkeypatch.setenv("GATEHOUSE_DLP_BUDGET_SECONDS", "not-a-number")
        assert evaluate_read(str(path)).tier == "confidential"

    def test_unwritable_log_location_does_not_break_the_verdict(self, secret_file, monkeypatch):
        blocker = secret_file.parent.parent / "blocker"
        blocker.write_text("a file where the log directory should be")
        monkeypatch.setenv("GATEHOUSE_DLP_LOG", str(blocker / "sub" / "read-guard.log"))
        assert evaluate_read(str(secret_file)).tier == "restricted"


class TestLogAndPolicyLocation:
    def test_tests_run_with_a_throwaway_home(self, isolated_home):
        assert Path.home() == isolated_home
        assert str(guard_mod.log_path()).startswith(str(isolated_home))

    def test_log_defaults_under_config_gatehouse(self, secret_file, isolated_home):
        evaluate_read(str(secret_file))

        log = isolated_home / ".config" / "gatehouse" / "read-guard.log"
        text = log.read_text()
        assert "tier=restricted" in text
        assert "SSN_DASHED=9" in text
        assert str(secret_file) in text
        assert not (isolated_home / ".claude").exists()

    @pytest.mark.regression
    def test_log_never_contains_matched_values(self, secret_file, monkeypatch):
        monkeypatch.setenv("DLPGUARD_LOG_LEVEL", "DEBUG")
        evaluate_read(str(secret_file))
        text = guard_mod.log_path().read_text()
        assert text  # vacuity guard: the log was written
        for ssn in SSNS:
            assert ssn not in text
        assert "MIIEvQ" not in text

    def test_log_is_private_to_the_user(self, secret_file):
        evaluate_read(str(secret_file))
        assert guard_mod.log_path().stat().st_mode & 0o077 == 0

    def test_log_path_override(self, secret_file, tmp_path, monkeypatch, isolated_home):
        monkeypatch.setenv("GATEHOUSE_DLP_LOG", str(tmp_path / "elsewhere.log"))
        evaluate_read(str(secret_file))
        assert "tier=restricted" in (tmp_path / "elsewhere.log").read_text()
        assert not (isolated_home / ".config" / "gatehouse" / "read-guard.log").exists()

    def _policy(self, path: Path, label: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'[tiers]\nRESTRICTED = "{label}"\n')
        return path

    def test_policy_defaults_under_config_gatehouse(self, isolated_home):
        from gatehouse.dlpguard.core.config import load_policy

        assert load_policy().tier_labels["RESTRICTED"] == "Restricted"
        self._policy(isolated_home / ".config" / "gatehouse" / "dlp-policy.toml", "FromHome")
        assert load_policy().tier_labels["RESTRICTED"] == "FromHome"

    def test_old_dlpguard_config_dir_is_not_read(self, isolated_home):
        from gatehouse.dlpguard.core.config import load_policy

        self._policy(isolated_home / ".config" / "dlpguard" / "policy.toml", "Old")
        assert load_policy().tier_labels["RESTRICTED"] == "Restricted"

    def test_env_overrides_in_order(self, tmp_path, isolated_home, monkeypatch):
        from gatehouse.dlpguard.core.config import load_policy

        self._policy(isolated_home / ".config" / "gatehouse" / "dlp-policy.toml", "FromHome")
        legacy = self._policy(tmp_path / "legacy.toml", "Legacy")
        suite = self._policy(tmp_path / "suite.toml", "Suite")

        monkeypatch.setenv("DLPGUARD_CONFIG", str(legacy))
        assert load_policy().tier_labels["RESTRICTED"] == "Legacy"
        monkeypatch.setenv("GATEHOUSE_DLP_CONFIG", str(suite))
        assert load_policy().tier_labels["RESTRICTED"] == "Suite"

    def test_evaluate_read_uses_the_policy(self, secret_file, tmp_path, monkeypatch):
        cfg = tmp_path / "p.toml"
        cfg.write_text(
            '[rules]\nenabled = ["payment_cards"]\n[engine]\ndefault_tier = "INTERNAL"\n',
        )
        monkeypatch.setenv("GATEHOUSE_DLP_CONFIG", str(cfg))
        assert evaluate_read(str(secret_file)).tier == "internal"


class TestExamplePolicy:
    EXAMPLE = REPO_ROOT / "examples" / "dlp-policy.toml.example"

    def test_example_loads_as_the_default_policy(self):
        from gatehouse.dlpguard.core.config import Policy, load_policy

        tomllib.loads(self.EXAMPLE.read_text())
        assert load_policy(self.EXAMPLE) == Policy()

    def test_example_warns_that_the_policy_is_security_sensitive(self):
        text = self.EXAMPLE.read_text()
        assert "~/.config/gatehouse/dlp-policy.toml" in text
        assert "SECURITY" in text
        assert "executes" in text and "extra_dirs" in text
        assert "claude-dlp-guard" not in text


BARE_SCRIPT = """
import sys
for name in {blocked!r}:
    sys.modules[name] = None
from gatehouse.dlpguard import evaluate_read
import json
print(json.dumps([evaluate_read(p).to_dict() for p in sys.argv[1:]]))
"""


class TestBarePythonDegradation:
    """No extras installed (no pdfplumber/docx/openpyxl/chardet/magic/xattr/yaml):
    the guard still answers. Runs the suite's own interpreter with a temp HOME."""

    BLOCKED = ("pdfplumber", "docx", "openpyxl", "chardet", "magic", "xattr", "yaml")

    def _run(self, home: Path, *paths: str, blocked=BLOCKED) -> list[dict]:
        env = {
            "HOME": str(home), "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [sys.executable, "-c", BARE_SCRIPT.format(blocked=blocked), *paths],
            capture_output=True, text=True, timeout=60, env=env, cwd=str(REPO_ROOT),
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        return json.loads(proc.stdout)

    def test_guard_works_without_any_optional_library(self, secret_file, tmp_path, isolated_home):
        pdf = tmp_path / "scan.pdf"
        pdf.write_bytes(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        docx = tmp_path / "letter.docx"
        docx.write_bytes(b"PK\x03\x04 not a real archive")
        xlsx = tmp_path / "sheet.xlsx"
        xlsx.write_bytes(b"PK\x03\x04 not a real archive")
        yml = tmp_path / "app.yaml"
        yml.write_text("db:\n  password: hunter2hunter2\n")

        restricted, pdf_v, docx_v, xlsx_v, yml_v = self._run(
            isolated_home, str(secret_file), str(pdf), str(docx), str(xlsx), str(yml),
        )

        assert restricted["tier"] == "restricted"
        assert {r["rule"] for r in restricted["reasons"]} == {"SSN_DASHED", "PRIVATE_KEY"}
        # Unreadable formats fall back to the default tier instead of crashing.
        assert [v["tier"] for v in (pdf_v, docx_v, xlsx_v)] == ["confidential"] * 3
        # Without PyYAML the structure rule is skipped; the regex rule still catches it.
        assert {r["rule"] for r in yml_v["reasons"]} == {"PASSWORD_ASSIGNMENT"}
        assert (isolated_home / ".config" / "gatehouse" / "read-guard.log").exists()

    def test_blocking_really_removes_the_library(self, tmp_path, isolated_home):
        """Control: with PyYAML importable the same file also trips the YAML rule."""
        yml = tmp_path / "app.yaml"
        yml.write_text("db:\n  password: hunter2hunter2\n")
        (verdict,) = self._run(isolated_home, str(yml), blocked=())
        assert {r["rule"] for r in verdict["reasons"]} == {
            "PASSWORD_ASSIGNMENT", "STRUCT_YAML_SECRETS",
        }
