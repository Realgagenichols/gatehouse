"""`gatehouse allow`: the human's way to let a file through when the read guard cannot ask
(live trial, 2026-11-20: in Claude Code's auto mode an ask was approved silently, so it now
becomes a deny that names this command)."""

import json

import pytest

from gatehouse import dispatch
from gatehouse.cli import main
from gatehouse.selfprotect import check

SSNS = "name,ssn\n" + "".join(f"P{i},512-34-{5670 + i}\n" for i in range(9))


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".config" / "gatehouse").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(h))
    return h


def read_event(path, mode="auto"):
    return json.dumps({"session_id": "s", "tool_name": "Read", "permission_mode": mode,
                       "tool_input": {"file_path": str(path)}})


def cfg(home):
    path = home / ".config" / "gatehouse" / "claude-code.yaml"
    path.write_text("servers: {}\nmode: observe\n")
    return str(path)


def test_allowing_a_file_stops_the_auto_mode_block(home, tmp_path, capsys):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    blocked = dispatch.run_pre(cfg(home), read_event(secret), home, {})
    assert blocked["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert main(["allow", str(secret)]) == 0
    assert "Allowed: " in capsys.readouterr().out
    assert dispatch.run_pre(cfg(home), read_event(secret), home, {}) is None


@pytest.mark.regression
def test_the_audit_counts_an_auto_mode_block_as_a_block(home, tmp_path, capsys):
    """Live trial report: 'Read guard asked ×2' when one of the two had in fact been blocked."""
    path = cfg(home)
    with open(path, "a") as fh:
        fh.write(f"audit:\n  log: {home / '.config' / 'gatehouse' / 'audit.jsonl'}\n")
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    dispatch.run_pre(path, read_event(secret, mode="auto"), home, {})
    other = tmp_path / "other.csv"
    other.write_text(SSNS)
    dispatch.run_pre(path, read_event(other, mode="default"), home, {})
    capsys.readouterr()
    assert main(["report"]) == 0
    out = capsys.readouterr().out
    assert "Read guard asked ×1" in out and "Read guard blocked ×1" in out, out


def test_allowing_a_folder_covers_everything_in_it(home, tmp_path):
    folder = tmp_path / "fixtures"
    (folder / "deep").mkdir(parents=True)
    (folder / "deep" / "people.csv").write_text(SSNS)
    assert main(["allow", str(folder)]) == 0
    assert dispatch.run_pre(cfg(home), read_event(folder / "deep" / "people.csv"), home, {}) \
        is None


def test_existing_policy_and_comments_are_kept(home, tmp_path):
    policy = home / ".config" / "gatehouse" / "dlp-policy.toml"
    policy.write_text('# my notes\n[read_guard]\nallow = ["*.sample"]\n\n[engine]\n'
                      'default_tier = "INTERNAL"\n')
    target = tmp_path / "a.csv"
    target.write_text("x")
    assert main(["allow", str(target)]) == 0
    text = policy.read_text()
    assert "# my notes" in text and 'default_tier = "INTERNAL"' in text
    assert f'allow = ["*.sample", "{target.resolve()}"]' in text
    assert main(["allow", str(target)]) == 0  # idempotent
    assert text == policy.read_text()


def test_list_and_errors(home, tmp_path, capsys):
    assert main(["allow", "--list"]) == 0
    assert "Nothing on the allow list." in capsys.readouterr().out
    assert main(["allow", str(tmp_path / "missing")]) == 2
    assert main(["allow"]) == 2


@pytest.mark.parametrize("command", ["gatehouse allow /tmp/x", "~/.local/bin/gatehouse allow .",
                                     '"gatehouse" allow x'])
def test_agents_cannot_allow_things_for_themselves(home, command):
    verdict = check({"tool_name": "Bash", "tool_input": {"command": command}}, home, {})
    assert verdict is not None and verdict.decision == "deny"
