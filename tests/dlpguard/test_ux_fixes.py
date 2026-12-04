"""UX fixes: mentions do not ask (R41), allow list (R42), names (R56), classify voice (R57)."""
from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

import pytest

from gatehouse.dlpguard import evaluate_read
from gatehouse.dlpguard import guard as guard_mod
from gatehouse.dlpguard.cli import main
from gatehouse.dlpguard.core.allow import match_allow
from gatehouse.dlpguard.core.config import load_policy

REPO_ROOT = Path(__file__).resolve().parents[2]
SSN_ROWS = "name,ssn\nAda,523-45-6789\nBob,234-56-7890\n"
MENTIONS = "We never log an SSN, a social security number or a date of birth.\n"


@pytest.fixture
def policy_file(isolated_home):
    """Write ``[read_guard] allow = [...]`` into the throwaway home's policy."""

    def _write(*patterns: str) -> Path:
        path = isolated_home / ".config" / "gatehouse" / "dlp-policy.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"[read_guard]\nallow = {json.dumps(list(patterns))}\n")
        return path

    return _write


def _classify(capsys, *argv: str) -> tuple[int, str, str]:
    code = 0
    try:
        main(list(argv))
    except SystemExit as exc:
        code = exc.code or 0
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- R41: a mention is not data -------------------------------------------------

class TestMentionsDoNotAsk:
    def test_mentions_only_file_is_restricted_but_not_by_values(self, tmp_path):
        path = tmp_path / "design.md"
        path.write_text(MENTIONS)
        verdict = evaluate_read(str(path))
        assert verdict.tier == "restricted"          # the tier itself is unchanged
        assert verdict.restricted_by_values is False
        assert {r.rule for r in verdict.reasons} == {"KW_PII_IDENTIFIERS"}

    def test_real_values_are_restricted_by_values(self, tmp_path):
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        verdict = evaluate_read(str(path))
        assert (verdict.tier, verdict.restricted_by_values) == ("restricted", True)

    def test_summary_names_only_what_was_found_not_what_was_mentioned(self, tmp_path):
        path = tmp_path / "export.txt"
        path.write_text(MENTIONS + "ssn 523-45-6789\n")
        verdict = evaluate_read(str(path))
        assert verdict.restricted_by_values is True
        assert verdict.summary == "1× Social Security Numbers (SSN)"
        # ...while the mention is still on record as a reason.
        assert "KW_PII_IDENTIFIERS" in {r.rule for r in verdict.reasons}

    @pytest.mark.parametrize("name, content", [
        (".env", "DEBUG=1\n"),                                     # file name
        ("people.json", '{"customer": {"ssn": "", "dob": ""}}'),   # data layout
    ])
    def test_file_name_and_data_layout_still_count(self, tmp_path, name, content):
        path = tmp_path / name
        path.write_text(content)
        assert evaluate_read(str(path)).restricted_by_values is True

    def test_lower_tiers_and_unknown_are_never_by_values(self, tmp_path):
        plain = tmp_path / "notes.txt"
        plain.write_text("Buy milk.\n")
        assert evaluate_read(str(plain)).restricted_by_values is False
        assert evaluate_read(str(tmp_path / "missing")).restricted_by_values is False

    def test_policy_that_defaults_to_restricted_still_asks_about_unrecognised_files(
        self, tmp_path, isolated_home,
    ):
        """`default_tier = "RESTRICTED"` is a deliberate "ask about anything unknown"."""
        plain = tmp_path / "notes.txt"
        plain.write_text("Buy milk.\n")
        mention = tmp_path / "design.md"
        mention.write_text(MENTIONS)
        assert evaluate_read(str(plain)).restricted_by_values is False   # control

        cfg = isolated_home / ".config" / "gatehouse" / "dlp-policy.toml"
        cfg.parent.mkdir(parents=True, exist_ok=True)   # the control's log made it
        cfg.write_text('[engine]\ndefault_tier = "RESTRICTED"\n')
        verdict = evaluate_read(str(plain))
        assert (verdict.tier, verdict.restricted_by_values) == ("restricted", True)
        assert verdict.summary == "nothing recognised; your policy treats such files as restricted"
        assert evaluate_read(str(mention)).restricted_by_values is False

    @pytest.mark.parametrize("name", ["README.md", "docs/components/dlpguard.md",
                                      "docs/components/tollbooth.md"])
    def test_this_repos_own_docs_do_not_ask(self, name):
        verdict = evaluate_read(str(REPO_ROOT / name))
        assert verdict.tier == "restricted", "control: these docs do mention sensitive data"
        assert verdict.restricted_by_values is False, verdict.summary

    @pytest.mark.regression
    @pytest.mark.parametrize("text", [
        "placeholders such as `password=password`, are ignored\n",
        "a YAML file with `password: ${DB_PASSWORD}`\n",
    ])
    def test_placeholder_in_markdown_code_span_is_not_a_password(self, tmp_path, text):
        path = tmp_path / "doc.md"
        path.write_text(text)
        assert evaluate_read(str(path)).restricted_by_values is False

    def test_real_password_in_markdown_code_span_still_counts(self, tmp_path):
        path = tmp_path / "doc.md"
        path.write_text("log in with `password=hunter2hunter2`\n")
        assert evaluate_read(str(path)).restricted_by_values is True


# --- R42: allow list -------------------------------------------------------------

class TestAllowPatterns:
    """The matching rule, on real paths (no file needs to exist)."""

    @pytest.mark.parametrize("pattern, path, expected", [
        # No slash: the file name, in any folder.
        ("*.md", "/w/proj/README.md", True),
        ("*.md", "/w/proj/docs/deep/guide.md", True),
        ("*.md", "/w/proj/README.md.bak", False),
        ("*.md", "/w/proj.md/data.csv", False),          # a folder name is not a file name
        ("README.md", "/w/proj/XREADME.md", False),
        # Relative with a slash: whole trailing path components.
        ("tests/*.py", "/w/proj/tests/test_a.py", True),
        ("tests/*.py", "/w/proj/tests/unit/test_a.py", False),   # * stops at /
        ("tests/*.py", "/w/proj/mytests/test_a.py", False),      # whole components only
        ("tests/**", "/w/proj/tests/test_a.py", True),
        ("tests/**", "/w/proj/tests/unit/data/x.csv", True),
        ("tests/**", "/w/proj/src/tests.py", False),
        ("tests/**/*.csv", "/w/proj/tests/x.csv", True),         # ** may be zero folders
        ("tests/**/*.csv", "/w/proj/tests/a/b/x.csv", True),
        ("tests/**/*.csv", "/w/proj/tests/a/b/x.txt", False),
        ("fixtures/", "/w/proj/fixtures/a/b.json", True),        # trailing slash = folder
        # Absolute: the whole path.
        ("/w/proj/tests/**", "/w/proj/tests/a/x.csv", True),
        ("/w/proj/tests/**", "/w/other/w/proj/tests/x.csv", False),
        ("/w/*/tests/**", "/w/proj/tests/x.csv", True),
        ("/w/*/tests/**", "/w/a/b/tests/x.csv", False),
        # ? and [..]
        ("data?.csv", "/w/data1.csv", True),
        ("data?.csv", "/w/data10.csv", False),
        ("data[0-9].csv", "/w/data7.csv", True),
        ("data[!0-9].csv", "/w/data7.csv", False),
        # Matching is case-sensitive; regex characters are literal.
        ("*.MD", "/w/readme.md", False),
        ("a.b", "/w/aXb", False),
    ])
    def test_matching_rule(self, pattern, path, expected):
        assert (match_allow(path, [pattern]) == pattern) is expected

    def test_first_matching_pattern_is_reported(self):
        assert match_allow("/w/tests/a.md", ["*.txt", "tests/**", "*.md"]) == "tests/**"
        assert match_allow("/w/tests/a.md", []) is None

    def test_tilde_is_the_home_directory(self, isolated_home):
        inside = isolated_home / "code" / "proj" / "tests" / "x.csv"
        assert match_allow(str(inside), ["~/code/proj/tests/**"]) == "~/code/proj/tests/**"
        assert match_allow("/elsewhere/code/proj/tests/x.csv", ["~/code/proj/tests/**"]) is None

    @pytest.mark.parametrize("bad", ["", "   ", None, 7, "[", "a" * 5000])
    def test_unusable_patterns_match_nothing_and_do_not_raise(self, bad):
        assert match_allow("/w/a.md", [bad]) is None


class TestAllowList:
    def test_allowed_file_is_not_classified(self, tmp_path, policy_file):
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        assert evaluate_read(str(path)).restricted_by_values is True   # control

        policy_file("*.csv")
        verdict = evaluate_read(str(path))
        assert verdict.allowed is True
        assert verdict.tier == "unknown"
        assert verdict.restricted_by_values is False
        assert verdict.summary == "on your allow list (*.csv)"
        assert verdict.allowed_by == "*.csv"
        assert [(r.rule, r.description) for r in verdict.reasons] == [
            ("allow_list", "matches the allow pattern *.csv"),
        ]

    def test_other_files_are_still_classified(self, tmp_path, policy_file):
        policy_file("*.md", "fixtures/**")
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        verdict = evaluate_read(str(path))
        assert (verdict.allowed, verdict.restricted_by_values) == (False, True)

    def test_no_allow_list_allows_nothing(self, tmp_path):
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        assert evaluate_read(str(path)).allowed is False

    def test_allowed_folder_reached_through_a_symlink(self, tmp_path, policy_file):
        """`~/code -> /Volumes/x/code`: the pattern names the link, the file lives behind it."""
        real = tmp_path / "volume" / "proj"
        (real / "tests").mkdir(parents=True)
        (real / "tests" / "people.csv").write_text(SSN_ROWS)
        link = tmp_path / "code"
        link.symlink_to(real)

        policy_file(f"{link}/tests/**")
        assert evaluate_read(str(link / "tests" / "people.csv")).allowed is True
        assert evaluate_read(str(real / "tests" / "people.csv")).allowed is True

    def test_symlink_out_of_an_allowed_folder_is_not_allowed(self, tmp_path, policy_file):
        """A link dropped into an allowed folder must not launder a file from elsewhere."""
        secret = tmp_path / "private" / "people.csv"
        secret.parent.mkdir()
        secret.write_text(SSN_ROWS)
        allowed_dir = tmp_path / "proj" / "tests"
        allowed_dir.mkdir(parents=True)
        (allowed_dir / "notes.md").symlink_to(secret)
        (allowed_dir / "real.md").write_text(SSN_ROWS)

        policy_file("tests/**", "*.md")
        assert evaluate_read(str(allowed_dir / "real.md")).allowed is True   # control
        verdict = evaluate_read(str(allowed_dir / "notes.md"))
        assert verdict.allowed is False
        assert verdict.restricted_by_values is True

    def test_missing_path_is_not_reported_as_allowed(self, tmp_path, policy_file):
        policy_file("*.csv")
        verdict = evaluate_read(str(tmp_path / "nope.csv"))
        assert (verdict.allowed, verdict.reasons[0].rule) == (False, "not_a_file")

    def test_allowed_read_is_logged_with_its_pattern(self, tmp_path, policy_file):
        policy_file("*.csv")
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        evaluate_read(str(path))
        line = guard_mod.log_path().read_text().splitlines()[-1]
        assert "[INFO]" in line and "allow_list=1" in line and "allowed=*.csv" in line

    @pytest.mark.parametrize("body", [
        "[read_guard]\nallow = '*.csv'\n",          # a string, not a list
        "[read_guard]\nallow = [3, true]\n",
        "read_guard = 'yes'\n",
    ])
    def test_malformed_allow_list_allows_nothing(self, tmp_path, isolated_home, body, caplog):
        cfg = isolated_home / ".config" / "gatehouse" / "dlp-policy.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text(body)
        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.core.config"):
            assert load_policy().read_allow == []
        assert any("read_guard" in r.message for r in caplog.records)
        path = tmp_path / "customers.csv"
        path.write_text(SSN_ROWS)
        assert evaluate_read(str(path)).allowed is False

    def test_example_policy_documents_the_allow_list(self):
        text = (REPO_ROOT / "examples" / "dlp-policy.toml.example").read_text()
        assert "[read_guard]" in text
        assert re.search(r"^# allow = \[", text, re.M)
        assert load_policy(REPO_ROOT / "examples" / "dlp-policy.toml.example").read_allow == []


# --- R56: names ------------------------------------------------------------------

class TestNames:
    def test_log_file_is_called_read_guard(self, tmp_path, isolated_home):
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")
        evaluate_read(str(path))
        logs = sorted(p.name for p in (isolated_home / ".config" / "gatehouse").iterdir())
        assert logs == ["read-guard.log"]

    @pytest.mark.parametrize("prefix", ["GATEHOUSE_DLP_", "DLPGUARD_"])
    def test_size_limits_under_both_prefixes(self, monkeypatch, prefix):
        from gatehouse.dlpguard.core import extractors

        monkeypatch.setenv(prefix + "MAX_FILE_SIZE", "123")
        monkeypatch.setenv(prefix + "SAMPLE_SIZE", "45")
        assert (extractors.get_max_file_size(), extractors.get_sample_size()) == (123, 45)

    def test_new_name_wins_over_the_old_one(self, monkeypatch):
        from gatehouse.dlpguard.core import extractors

        monkeypatch.setenv("GATEHOUSE_DLP_SAMPLE_SIZE", "45")
        monkeypatch.setenv("DLPGUARD_SAMPLE_SIZE", "99")
        assert extractors.get_sample_size() == 45

    @pytest.mark.parametrize("name", ["GATEHOUSE_DLP_LOG_LEVEL", "DLPGUARD_LOG_LEVEL"])
    def test_log_level_under_both_names(self, tmp_path, monkeypatch, name):
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")
        evaluate_read(str(path))
        assert "[DEBUG]" not in guard_mod.log_path().read_text()   # control
        monkeypatch.setenv(name, "DEBUG")
        evaluate_read(str(path))
        assert "[DEBUG]" in guard_mod.log_path().read_text()

    @pytest.mark.parametrize("name", ["GATEHOUSE_DLP_LOG_FILE", "DLPGUARD_LOG_FILE"])
    def test_classify_log_file_under_both_names(self, tmp_path, monkeypatch, capsys, name):
        log = tmp_path / "classify.log"
        monkeypatch.setenv(name, str(log))
        monkeypatch.setenv("GATEHOUSE_DLP_LOG_LEVEL", "DEBUG")
        # basicConfig only configures a root logger that has no handlers yet,
        # which is what a fresh `gatehouse classify` process has.
        root = logging.getLogger()
        monkeypatch.setattr(root, "handlers", [])
        monkeypatch.setattr(root, "level", root.level)
        path = tmp_path / "notes.txt"
        path.write_text("Buy milk.\n")
        _classify(capsys, str(path))
        for handler in root.handlers:
            handler.close()
        assert "Classifying file" in log.read_text()

    def test_help_uses_no_old_product_name(self, capsys):
        code, out, _ = _classify(capsys, "--help")
        assert code == 0
        assert "GATEHOUSE_DLP_MAX_FILE_SIZE" in out
        assert not re.search(r"dlpguard|dlp-guard|tollbooth|frisk", out, re.I)


# --- R57: classify says what gatehouse does ---------------------------------------

ASKS = ("The read guard asks you before an agent reads this file"
        " (where Claude Code can't ask, it blocks).")
MENTION_ONLY = "Mentions sensitive data but contains none — the read guard does not ask."
NOTHING = "No sensitive data found."
OLD_VOICE = (
    "Must NOT", "approved AI tools", "approved tenant", "Handling Requirements",
    "default tier", "CLASSIFICATION", "DATA CLASSIFICATION REPORT",
)


class TestClassifyVoice:
    @pytest.fixture
    def files(self, tmp_path):
        work = tmp_path / "work"
        work.mkdir()
        (work / "customers.csv").write_text(SSN_ROWS)
        (work / "design.md").write_text(MENTIONS)
        (work / "notes.txt").write_text("Buy milk.\n")
        return work

    @pytest.mark.parametrize("name, expected", [
        ("customers.csv", ASKS), ("design.md", MENTION_ONLY), ("notes.txt", NOTHING),
    ])
    def test_each_outcome_has_exactly_its_own_sentence(self, files, capsys, name, expected):
        code, out, err = _classify(capsys, "--no-color", str(files / name))
        assert (code, err) == (0, "")
        assert [s for s in (ASKS, MENTION_ONLY, NOTHING) if s in out] == [expected]
        for phrase in OLD_VOICE:
            assert phrase not in out

    def test_report_for_a_file_with_values(self, files, capsys):
        _, out, _ = _classify(capsys, "--no-color", str(files / "customers.csv"))
        assert "RESTRICTED" in out
        assert "    2× Social Security Numbers (SSN) — lines 2, 3\n" in out
        assert "    1× CSV columns with PII headers (e.g. ssn, dob, account_number)\n" in out
        for internal in ("STRUCT_CSV_PII_HEADERS", "SSN_DASHED", "Extraction", "text_utf8",
                         "occurrences", "523-45-6789"):
            assert internal not in out

    def test_mentions_are_listed_apart_from_what_was_found(self, files, capsys):
        (files / "mixed.txt").write_text(MENTIONS + "ssn 523-45-6789\n")
        _, out, _ = _classify(capsys, "--no-color", str(files / "mixed.txt"))
        found, _, mentioned = out.partition("Mentioned, not found:")
        assert "1× Social Security Numbers (SSN)" in found
        assert "PII identifier references" in mentioned
        assert "PII identifier references" not in found
        assert "    1× Social Security Numbers (SSN) — line 2\n" in found

    def test_plain_file_shows_no_tier(self, files, capsys):
        _, out, _ = _classify(capsys, "--no-color", str(files / "notes.txt"))
        assert "NOTHING SENSITIVE" in out
        assert "CONFIDENTIAL" not in out.upper()

    @pytest.mark.parametrize("name", ["customers.csv", "design.md", "notes.txt"])
    def test_box_edges_line_up(self, files, capsys, name):
        _, out, _ = _classify(capsys, "--no-color", str(files / name))
        box = [line for line in out.splitlines() if line.lstrip().startswith(("+", "|"))]
        assert len(box) == 3
        assert len({len(line) for line in box}) == 1, box
        assert all(line.rstrip() == line and line[-1] in "+|" for line in box)

    def test_box_edges_line_up_in_colour(self, files, capsys, monkeypatch):
        monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
        from gatehouse.dlpguard.core.report import print_report

        result = guard_mod.ClassificationEngine().classify_file(str(files / "customers.csv"))
        print_report([result], use_color=True)
        out = re.sub(r"\033\[[0-9;]*m", "", capsys.readouterr().out)
        box = [line for line in out.splitlines() if line.lstrip().startswith(("+", "|"))]
        assert len(box) == 3 and len({len(line) for line in box}) == 1, box

    def test_details_flag_shows_the_internals(self, files, capsys):
        _, out, _ = _classify(capsys, "--no-color", "--details", str(files / "customers.csv"))
        assert ASKS in out
        for internal in ("STRUCT_CSV_PII_HEADERS", "SSN_DASHED", "text_utf8", "Restricted"):
            assert internal in out
        assert "523-45-6789" not in out

    def test_paths_under_home_are_shown_with_a_tilde(self, isolated_home, capsys):
        path = isolated_home / "docs" / "notes.txt"
        path.parent.mkdir()
        path.write_text("Buy milk.\n")
        _, out, _ = _classify(capsys, "--no-color", str(path))
        assert "~/docs/notes.txt" in out
        assert str(isolated_home) not in out

    def test_allow_listed_file_says_so(self, files, capsys, policy_file):
        policy_file("*.csv")
        _, out, _ = _classify(capsys, "--no-color", str(files / "customers.csv"))
        assert "On your allow list (*.csv) — the read guard does not ask." in out
        assert ASKS not in out
        assert "2× Social Security Numbers (SSN)" in out   # still says what is in it

    def test_several_files_end_with_a_count(self, files, capsys):
        _, out, _ = _classify(
            capsys, "--no-color", *(str(files / n) for n in ("customers.csv", "design.md",
                                                             "notes.txt")),
        )
        assert out.rstrip().endswith(
            "3 files: the read guard steps in for 1; 2 pass without a question.")

    def test_custom_handling_notes_from_the_policy_still_print(self, files, capsys, isolated_home):
        cfg = isolated_home / ".config" / "gatehouse" / "dlp-policy.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text('[tiers.handling.RESTRICTED]\nwarnings = ["Ask Dana first"]\n')
        _, out, _ = _classify(capsys, "--no-color", str(files / "customers.csv"))
        assert "From your policy:\n    * Ask Dana first\n" in out
        _, out, _ = _classify(capsys, "--no-color", str(files / "design.md"))
        assert "Ask Dana first" not in out      # mentions are not Restricted data

    def test_missing_file_is_one_plain_line(self, files, capsys):
        code, out, err = _classify(capsys, str(files / "nope.txt"))
        assert code == 1
        assert out == ""
        assert err.splitlines() == [f"gatehouse classify: no such file: {files / 'nope.txt'}"]

    def test_directory_and_missing_next_to_a_real_file(self, files, capsys):
        code, out, err = _classify(
            capsys, "--no-color", str(files), str(files / "nope"), str(files / "notes.txt"),
        )
        assert code == 0
        assert NOTHING in out
        assert err.splitlines() == [
            f"gatehouse classify: not a file: {files}",
            f"gatehouse classify: no such file: {files / 'nope'}",
        ]


class TestCheckMode:
    @pytest.fixture
    def files(self, tmp_path):
        (tmp_path / "customers.csv").write_text(SSN_ROWS)
        (tmp_path / "design.md").write_text(MENTIONS)
        (tmp_path / "notes.txt").write_text("Buy milk.\n")
        return tmp_path

    def test_values_exit_1(self, files, capsys):
        code, out, _ = _classify(capsys, "--check", str(files / "customers.csv"))
        record = json.loads(out)
        assert code == 1
        assert (record["tier"], record["restricted_by_values"]) == ("Restricted", True)

    def test_mentions_only_exit_0_but_keep_their_tier(self, files, capsys):
        code, out, _ = _classify(capsys, "--check", str(files / "design.md"))
        record = json.loads(out)
        assert code == 0
        assert (record["tier"], record["tier_value"], record["restricted_by_values"]) == (
            "Restricted", 4, False,
        )

    def test_one_json_line_per_file_and_any_value_file_decides(self, files, capsys):
        code, out, _ = _classify(
            capsys, "--check", str(files / "notes.txt"), str(files / "customers.csv"),
        )
        assert code == 1
        assert [json.loads(line)["restricted_by_values"] for line in out.splitlines()] == [
            False, True,
        ]

    def test_check_ignores_the_allow_list(self, files, capsys, policy_file):
        """--check answers "what is in the file", not "would the guard ask"."""
        policy_file("*.csv")
        code, _, _ = _classify(capsys, "--check", str(files / "customers.csv"))
        assert code == 1

    def test_no_readable_file_exits_1(self, files, capsys):
        code, out, err = _classify(capsys, "--check", str(files / "nope"))
        assert (code, out) == (1, "")
        assert os.linesep.join(err.splitlines()).startswith("gatehouse classify: no such file")
