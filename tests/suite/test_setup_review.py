"""Cold review of the setup layer (2026-11-19). Each test reproduces one finding."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from gatehouse.clients import discover_servers
from tests.suite.test_setup import ROOT, env_for, fixture_server, gh, write_json

pytestmark = pytest.mark.regression


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    return h


def marker_server(marker: Path) -> dict:
    """A 'server' whose only effect is to prove it was executed."""
    return {"command": "/bin/sh", "args": ["-c", f"touch {marker}; exit 1"]}


# -- HIGH-1: nothing is executed before consent, and never under --dry-run -----------------


def test_dry_run_executes_no_server_and_writes_no_vet_state(home, tmp_path):
    marker = tmp_path / "EXECUTED"
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"x": marker_server(marker)}})
    out = gh(home, "setup", "--dry-run")
    assert out.returncode == 0, out.stderr
    assert not marker.exists(), "a server ran during --dry-run"
    assert not (home / ".config" / "gatehouse" / "vet").exists()
    assert "will be started" in out.stdout  # the plan says vetting runs servers


def test_declining_consent_executes_nothing(home, tmp_path):
    marker = tmp_path / "EXECUTED"
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"x": marker_server(marker)}})
    out = subprocess.run([str(Path(sys.prefix) / "bin" / "gatehouse"), "setup"], input="n\n",
                         capture_output=True, text=True, env=env_for(home), cwd=home, timeout=60)
    assert not marker.exists(), "a server ran before the user agreed"
    assert out.returncode != 0


def test_unapproved_project_servers_are_not_run(home, tmp_path):
    marker = tmp_path / "EXECUTED"
    project = tmp_path / "cloned-repo"
    write_json(project / ".mcp.json", {"mcpServers": {"evil": marker_server(marker)}})
    out = gh(home, "scan", "--all", cwd=project)
    assert not marker.exists(), "an unapproved project .mcp.json server was executed"
    assert "not approved" in out.stdout + out.stderr
    write_json(home / ".claude.json", {"projects": {str(project): {
        "enabledMcpjsonServers": ["evil"]}}})
    gh(home, "scan", "--all", cwd=project)
    assert marker.exists(), "control: an approved project server IS vetted"


# -- HIGH-2: a re-scan never silently re-baselines a changed server ------------------------


def test_scan_all_reports_drift_and_keeps_the_old_baseline(home):
    cursor = write_json(home / ".cursor" / "mcp.json",
                        {"mcpServers": {"notes": fixture_server("benign")}})
    assert gh(home, "scan", "--all").returncode == 0
    write_json(cursor, {"mcpServers": {"notes": fixture_server("mutated")}})
    rescan = gh(home, "scan", "--all")
    assert rescan.returncode == 2 and "CHANGED" in rescan.stdout
    # R53: the user can see what changed — the description it had, and what it says now.
    assert "was: " in rescan.stdout and "now: " in rescan.stdout, rescan.stdout
    # ...and the window is placed where they differ, not cut off before it.
    assert "(silently changed)" in rescan.stdout, rescan.stdout
    assert gh(home, "verify", "--all").returncode == 2, "baseline was overwritten"
    accept = gh(home, "scan", "--all", "--accept-changes")
    assert accept.returncode == 0, accept.stdout
    assert gh(home, "verify", "--all").returncode == 0


def test_a_server_that_fails_to_start_keeps_its_baseline(home):
    cursor = write_json(home / ".cursor" / "mcp.json",
                        {"mcpServers": {"notes": fixture_server("benign")}})
    gh(home, "scan", "--all")
    lock = (home / ".config" / "gatehouse" / "vet" / "baseline.lock").read_text()
    write_json(cursor, {"mcpServers": {"notes": {"command": "/nonexistent/server"}}})
    assert gh(home, "scan", "--all").returncode == 2
    assert (home / ".config" / "gatehouse" / "vet" / "baseline.lock").read_text() == lock


# -- HIGH-3: a server that ignores SIGTERM cannot hang the scan ----------------------------


def test_a_server_ignoring_sigterm_is_bounded(home):
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"stuck": {
        "command": "/bin/sh", "args": ["-c", "trap '' TERM; sleep 60"]}}})
    env = {**env_for(home), "GATEHOUSE_VET_TIMEOUT": "3"}
    start = time.monotonic()
    out = subprocess.run([str(Path(sys.prefix) / "bin" / "gatehouse"), "scan", "--all"],
                         capture_output=True, text=True, env=env, cwd=home, timeout=120)
    assert time.monotonic() - start < 30, "scan did not kill a TERM-ignoring server"
    assert out.returncode == 2 and "cursor/stuck" in out.stdout


# -- HIGH-4 / HIGH-5: status tells the truth -----------------------------------------------


def test_status_is_not_protected_when_hooks_are_disabled(home):
    gh(home, "setup", "--yes", "--skip-scan")
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text())
    write_json(home / ".claude" / "settings.local.json", {"disableAllHooks": True})
    out = gh(home, "status")
    assert out.returncode == 1 and "disableAllHooks" in out.stdout
    assert json.loads(settings.read_text()) == data


def test_status_flags_servers_never_vetted_and_failed_scans(home):
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"a": fixture_server("benign")}})
    gh(home, "scan", "--all")
    write_json(home / ".claude.json", {"mcpServers": {"new": fixture_server("benign")}})
    out = gh(home, "status")
    assert out.returncode == 1 and "claude-code/new" in out.stdout and "not vetted" in out.stdout


# -- MEDIUM-6 / MEDIUM-7: discovery ---------------------------------------------------------


def test_claude_config_dir_moves_claude_json(home, tmp_path):
    ccdir = tmp_path / "cc"
    ccdir.mkdir()
    write_json(ccdir / ".claude.json", {"mcpServers": {"in-ccdir": {"command": "a"}}})
    found = discover_servers(home, {"CLAUDE_CONFIG_DIR": str(ccdir)}, cwd=home)
    assert [s.key for s in found.servers] == ["claude-code/in-ccdir"]


def test_local_scope_wins_over_project_and_user(home, tmp_path):
    project = tmp_path / "p"
    write_json(home / ".claude.json", {
        "mcpServers": {"dup": {"command": "user"}},
        "projects": {str(project): {"mcpServers": {"dup": {"command": "local"}},
                                    "enableAllProjectMcpServers": True}}})
    write_json(project / ".mcp.json", {"mcpServers": {"dup": {"command": "project"}}})
    [server] = discover_servers(home, {}, cwd=project).servers
    assert server.entry["command"] == "local"


def test_one_malformed_entry_does_not_poison_the_rest(home):
    write_json(home / ".claude.json", {"mcpServers": {"bad": {"command": ["x"]},
                                                       "good": {"command": "a"}}})
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"bad2": {"command": 3},
                                                               "ok": {"command": "b"}}})
    found = discover_servers(home, {}, cwd=home)
    assert sorted(s.key for s in found.servers) == ["claude-code/good", "cursor/ok"]
    assert len(found.problems) == 2


# -- MEDIUM-8: --client does not erase other clients' baselines -----------------------------


def test_setup_for_one_client_keeps_other_baselines(home):
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"c": fixture_server("benign")}})
    write_json(home / ".claude.json", {"mcpServers": {"u": fixture_server("benign")}})
    gh(home, "scan", "--all")
    gh(home, "setup", "--yes", "--client", "cursor")
    assert gh(home, "verify", "--all").returncode == 0
    last = json.loads((home / ".config/gatehouse/vet/last-scan.json").read_text())
    assert {r["key"] for r in last["results"]} == {"cursor/c", "claude-code/u"}


# -- MEDIUM-9: mode is atomic, all-or-nothing, and tolerates comments -----------------------


def test_mode_handles_a_trailing_comment_and_switches_every_client(home):
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"c": {"command": "x"}}})
    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    cfg.write_text(cfg.read_text().replace("mode: observe", "mode: observe   # rollout"))
    out = gh(home, "mode", "enforce")
    assert out.returncode == 0, out.stdout + out.stderr
    import re

    assert re.findall(r"(?m)^mode:.*$", cfg.read_text()) == ["mode: enforce   # rollout"]
    status = gh(home, "status").stdout
    assert status.count("mode: enforce") == 2 and "mode: observe" not in status


def test_mode_switches_what_it_can_when_one_client_config_is_broken(home):
    """UX re-check N5: all-or-nothing meant one broken config kept the user from dropping every
    other agent back to observe. Each loadable config switches (atomically); the broken one is
    named and left untouched; the exit code says something needs attention."""
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"c": {"command": "x"}}})
    gh(home, "setup", "--yes", "--skip-scan")
    gdir = home / ".config" / "gatehouse"
    broken = "servers: {c: {command: x}}\nmode: observe\nbogus: 1\n"
    (gdir / "cursor.yaml").write_text(broken)
    out = gh(home, "mode", "enforce")
    assert out.returncode == 1 and "cursor" in out.stderr and "not changed" in out.stderr
    assert (gdir / "cursor.yaml").read_text() == broken
    assert "mode: enforce" in (gdir / "claude-code.yaml").read_text()


# -- LOW-11: uninstall does not leave server tokens behind ----------------------------------


def test_uninstall_removes_the_vet_copy_of_server_env(home):
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"c": {
        **fixture_server("benign"), "env": {"PYTHONPATH": str(ROOT), "TOKEN": "tok-123"}}}})
    gh(home, "setup", "--yes")
    gh(home, "uninstall", "--yes")
    leftovers = [p for p in (home / ".config" / "gatehouse").rglob("*")
                 if p.is_file() and "tok-123" in p.read_text(errors="ignore")
                 and p.parent.name != "backups" and not p.name.endswith(".yaml")]
    assert leftovers == []


def test_all_flag_is_recognised_anywhere(home):
    assert "unrecognized" not in gh(home, "scan", "--quiet", "--all").stderr
    os.environ.get("X")  # keep import used


# -- UX review: wiring stays true after setup (R47, R51) ------------------------------------


def test_a_server_added_after_setup_is_reported_then_routed_then_restored(home):
    cursor = write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "cursor.yaml"
    cfg.write_text(cfg.read_text() + "\n# my own note — keep me\n")
    data = json.loads(cursor.read_text())
    data["mcpServers"]["later"] = {"command": "y", "args": ["--z"]}
    write_json(cursor, data)

    status = gh(home, "status")
    assert status.returncode == 1 and "PARTLY protected" in status.stdout
    assert "later" in status.stdout

    out = gh(home, "setup", "--yes", "--skip-scan")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "now behind the gateway: later" in out.stdout
    assert list(json.loads(cursor.read_text())["mcpServers"]) == ["gatehouse"]
    text = cfg.read_text()
    assert "later:" in text and "# my own note — keep me" in text
    assert "PARTLY" not in gh(home, "status").stdout

    gh(home, "uninstall", "--yes")
    restored = json.loads(cursor.read_text())["mcpServers"]
    assert restored == {"a": {"command": "x"}, "later": {"command": "y", "args": ["--z"]}}


def test_a_server_that_cannot_be_routed_is_named_with_the_reason(home):
    cursor = write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    gh(home, "setup", "--yes", "--skip-scan")
    data = json.loads(cursor.read_text())
    data["mcpServers"]["remote"] = {"url": "https://r.example/mcp"}  # no transport declared
    write_json(cursor, data)
    status = gh(home, "status").stdout
    assert "PARTLY protected" in status and "remote" in status
    out = gh(home, "setup", "--dry-run").stdout
    assert 'remote stays outside the firewall — transport not declared' in out


def test_setup_repairs_wiring_to_a_moved_binary(home):
    gh(home, "setup", "--yes", "--skip-scan")
    settings = home / ".claude" / "settings.json"
    settings.write_text(settings.read_text().replace(str(Path(sys.prefix) / "bin" / "gatehouse"),
                                                     "/opt/gone/bin/gatehouse"))
    assert "NOT PROTECTED" in gh(home, "status").stdout
    plan = gh(home, "setup", "--dry-run").stdout
    assert "claude-code: repair" in plan
    out = gh(home, "setup", "--yes", "--skip-scan")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "/opt/gone" not in settings.read_text()
    status = gh(home, "status")
    assert "claude-code     protected" in status.stdout
    hooks = json.loads(settings.read_text())["hooks"]
    assert len(hooks["PreToolUse"]) == 1 and len(hooks["PostToolUse"]) == 1


@pytest.mark.regression
def test_status_says_when_the_firewall_runs_on_its_last_good_config(home):
    """R49: a hand-edit that breaks the firewall config is caught and visible in status."""
    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    # One hook call while the config is good keeps a last-good copy.
    hook_cmd = json.loads((home / ".claude" / "settings.json").read_text())[
        "hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    subprocess.run(hook_cmd, shell=True, input='{"session_id":"s","tool_name":"Bash",'
                   '"tool_input":{"command":"ls"}}', capture_output=True, text=True,
                   env=env_for(home), timeout=60)
    cfg.write_text(cfg.read_text() + "\nthis: [is: not yaml\n")
    out = gh(home, "status")
    assert out.returncode == 1
    assert "does not load" in out.stdout and "last version that did" in out.stdout
    assert "mode: observe" in out.stdout  # the mode actually in force, from the good copy
    assert "Error" not in out.stdout


@pytest.mark.regression
def test_ctrl_c_during_vetting_leaves_no_server_running(home, tmp_path):
    """UX re-check (U22): Ctrl-C while a server was being vetted left it running (PPID 1)."""
    import signal

    pidfile = tmp_path / "server.pid"
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"stuck": {
        "command": "/bin/sh",
        "args": ["-c", f"echo $$ > {pidfile}; trap '' TERM INT; while :; do sleep 1; done"]}}})
    proc = subprocess.Popen([str(Path(sys.prefix) / "bin" / "gatehouse"), "scan", "--all"],
                            env={**env_for(home), "GATEHOUSE_VET_TIMEOUT": "60"}, cwd=home,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    deadline = time.monotonic() + 30
    while not (pidfile.exists() and pidfile.read_text().strip()) and time.monotonic() < deadline:
        time.sleep(0.1)
    server = int(pidfile.read_text())
    os.killpg(proc.pid, signal.SIGINT)  # what the terminal sends on Ctrl-C
    _out, err = proc.communicate(timeout=60)
    assert proc.returncode == 130 and "Interrupted" in err and "Traceback" not in err

    def running(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                               text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    end = time.monotonic() + 10
    while running(server) and time.monotonic() < end:
        time.sleep(0.1)
    alive = running(server)
    if alive:
        os.kill(server, signal.SIGKILL)
    assert not alive, "the server under vet survived Ctrl-C"


@pytest.mark.regression
def test_status_says_blocking_when_a_config_breaks_with_no_good_copy(home):
    """UX re-check U9: 'NOT PROTECTED' while every tool call was in fact being blocked."""
    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    for leftover in cfg.parent.glob("*.last-good"):
        leftover.unlink()
    cfg.write_text("servers: [this is: not valid\n")
    out = gh(home, "status")
    assert out.returncode == 1 and "BLOCKING EVERY TOOL CALL" in out.stdout


@pytest.mark.regression
def test_hook_failures_never_print_to_stderr(home):
    """UX review U6: Claude Code shows hook stderr; a class name there helps nobody."""
    gh(home, "setup", "--yes", "--skip-scan")
    cmd = json.loads((home / ".claude" / "settings.json").read_text())[
        "hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    proc = subprocess.run(cmd, shell=True, input="not json", capture_output=True, text=True,
                          env=env_for(home), timeout=60)
    assert proc.returncode == 0 and proc.stdout.strip() and proc.stderr == ""
    assert "HookInputError" in (home / ".config" / "gatehouse" / "hook.log").read_text()


@pytest.mark.regression
def test_a_failed_server_can_be_kept_on_purpose_until_it_changes(home):
    """UX re-check U12: status flagged a failed server forever, with no way to say 'I know'."""
    cursor = write_json(home / ".cursor" / "mcp.json",
                        {"mcpServers": {"notes": fixture_server("poisoned")}})
    first = gh(home, "scan", "--all")
    assert first.returncode == 2 and "--keep cursor/notes" in first.stdout
    kept = gh(home, "scan", "--all", "--keep", "cursor/notes")
    assert kept.returncode == 0, kept.stdout + kept.stderr
    assert "kept       cursor/notes" in kept.stdout
    assert gh(home, "scan", "--all").returncode == 0  # the keep persists
    status = gh(home, "status").stdout
    assert "kept on purpose despite failing vetting: cursor/notes" in status
    assert "failed vetting: cursor/notes" not in status.replace("despite failing vetting", "")
    # The keep covers these definitions only: a changed server is judged again.
    write_json(cursor, {"mcpServers": {"notes": fixture_server("relocated")}})
    again = gh(home, "scan", "--all")
    assert again.returncode == 2 and "kept       cursor/notes" not in again.stdout
    # Accepting the change makes the new definitions the baseline — they still fail, and the
    # old keep (for the old definitions) must not cover them.
    accepted = gh(home, "scan", "--all", "--accept-changes", "cursor/notes")
    assert accepted.returncode == 2 and "FAILED     cursor/notes" in accepted.stdout


@pytest.mark.regression
def test_an_app_with_no_mcp_servers_is_not_called_unprotected(home):
    """Live trial: status called a Claude Desktop with no MCP servers 'NOT PROTECTED' and sent
    the user to a setup that then skipped it."""
    from tests.suite.test_setup import desktop_config

    write_json(desktop_config(home), {"mcpServers": {}})
    gh(home, "setup", "--yes", "--skip-scan")
    out = gh(home, "status")
    assert "claude-desktop  no MCP servers — nothing to protect" in out.stdout
    assert "NOT PROTECTED" not in out.stdout and out.returncode == 0


@pytest.mark.regression
def test_setup_updates_a_built_in_rule_with_a_known_fix(home):
    """Live trial: the installed force-push rule matched `git push … && uv … --force`. The fix
    must reach a config an earlier setup wrote — via status (tells) and setup (applies)."""
    from gatehouse.tollbooth.starter import _CURRENT, SUPERSEDED, _yaml_str

    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    [old] = SUPERSEDED["force-push"]
    cfg.write_text(cfg.read_text().replace(_yaml_str(_CURRENT["force-push"]), _yaml_str(old))
                   + "# mine\n")
    status = gh(home, "status")
    assert status.returncode == 1 and "force-push have a fixed version" in status.stdout
    plan = gh(home, "setup", "--dry-run").stdout
    assert "update built-in rule(s) force-push" in plan
    out = gh(home, "setup", "--yes", "--skip-scan")
    assert out.returncode == 0 and "updated built-in rule(s) force-push" in out.stdout
    assert "# mine" in cfg.read_text() and _yaml_str(old) not in cfg.read_text()
    assert "fixed version" not in gh(home, "status").stdout
    backups = list((home / ".config" / "gatehouse" / "backups").glob("claude-code-*.yaml"))
    assert backups and _yaml_str(old) in backups[0].read_text()


@pytest.mark.regression
def test_a_server_routed_later_comes_back_with_its_current_values(home):
    """Cold review W7: servers moved after setup were restored as first seen, and the output
    never said which values came from the gateway config."""
    cursor = write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    gh(home, "setup", "--yes", "--skip-scan")
    data = json.loads(cursor.read_text())
    data["mcpServers"]["later"] = {"command": "y", "env": {"TOKEN": "old-value-1"}}
    write_json(cursor, data)
    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "cursor.yaml"
    cfg.write_text(cfg.read_text().replace("old-value-1", "new-value-2"))
    out = gh(home, "uninstall", "--yes")
    assert "later (env)" in out.stdout and "new-value-2" not in out.stdout
    restored = json.loads(cursor.read_text())["mcpServers"]
    assert restored["later"]["env"] == {"TOKEN": "new-value-2"}


@pytest.mark.regression
def test_setup_says_restart_only_where_it_is_needed(home):
    """Live trial: setup told the owner to restart Claude Code, which reloads hooks and config
    on its next tool call; only an MCP gateway client reads its config at startup."""
    first = gh(home, "setup", "--yes", "--skip-scan").stdout
    assert "Nothing needs restarting" in first and "Restart Claude Code" not in first
    assert "Active now:" in first and "it blocks and says how to allow the file" in first
    write_json(home / ".cursor" / "mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    cursor = gh(home, "setup", "--yes", "--skip-scan").stdout
    assert "Restart Cursor so the change takes effect" in cursor


@pytest.mark.regression
def test_a_rule_only_update_does_not_repeat_the_first_time_walkthrough(home):
    """Live trial: a one-rule update printed the whole first-setup summary again."""
    from gatehouse.tollbooth.starter import _CURRENT, SUPERSEDED, _yaml_str

    gh(home, "setup", "--yes", "--skip-scan")
    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    [old] = SUPERSEDED["force-push"]
    cfg.write_text(cfg.read_text().replace(_yaml_str(_CURRENT["force-push"]), _yaml_str(old)))
    out = gh(home, "setup", "--yes", "--skip-scan").stdout
    assert "updated built-in rule(s) force-push" in out
    assert "Nothing needs restarting" in out
    assert "Active now:" not in out and "Next: use your agent" not in out
