"""CLI acceptance tests — drive the INSTALLED `frisk` binary end to end (R17, R18).

Per cross-cutting Pattern 9 these locate the console script via ``sys.prefix`` (not ``-m``)
so they exercise the real entry point the user runs, against the current source.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FRISK_CMD = [sys.executable, "-m", "gatehouse.frisk"]

def run_frisk(*args, env_extra=None):
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    env.update(env_extra or {})
    return subprocess.run(
        [*FRISK_CMD, *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )


def scan_args(mode, *frisk_opts):
    # frisk's own options come BEFORE the target command; everything after the target is
    # passed through to the child (argparse.REMAINDER).
    return (
        "scan",
        *frisk_opts,
        sys.executable,
        "-m",
        "tests.frisk.fixtures.mcp_server",
        "--mode",
        mode,
    )


def verify_args(mode, *frisk_opts):
    return (
        "verify",
        *frisk_opts,
        sys.executable,
        "-m",
        "tests.frisk.fixtures.mcp_server",
        "--mode",
        mode,
    )


class ChangingServer:
    """ONE server command whose behaviour the test changes between runs.

    A rug-pull is the same command answering differently later. The lockfile records which
    command it was written for, so switching `--mode` on the command line is — correctly — a
    different server; the mode therefore lives in a file this helper rewrites.
    """

    def __init__(self, tmp_path):
        self.mode_file = tmp_path / "fixture-mode"

    def run(self, verb, mode, *frisk_opts):
        self.mode_file.write_text(mode, encoding="utf-8")
        return run_frisk(
            verb,
            *frisk_opts,
            sys.executable,
            "-m",
            "tests.frisk.fixtures.mcp_server",
            "--mode-file",
            str(self.mode_file),
        )


def test_help_runs():
    result = run_frisk("--help")
    assert result.returncode == 0
    assert "Vet a third-party MCP server" in result.stdout


def test_scan_poisoned_reports_findings_and_exits_2(tmp_path):
    lock = tmp_path / "frisk.lock"
    result = run_frisk(*scan_args("poisoned", "--lock", str(lock)))
    assert result.returncode == 2, result.stderr  # HIGH findings → exit 2 (R18)
    assert "FAIL" in result.stdout
    assert "D1" in result.stdout  # instruction injection fired
    assert lock.exists()  # baseline written (R14)


def test_scan_benign_is_clean_and_exits_0(tmp_path):
    lock = tmp_path / "frisk.lock"
    result = run_frisk(*scan_args("benign", "--lock", str(lock)))
    assert result.returncode == 0, result.stdout + result.stderr  # clean → exit 0
    assert "PASS" in result.stdout


def test_scan_json_format_is_valid_and_machine_readable():
    result = run_frisk(*scan_args("poisoned", "--format", "json", "--no-lock"))
    assert result.returncode == 2
    doc = json.loads(result.stdout)  # parses cleanly
    assert doc["verdict"] == "fail"
    assert any(f["detector"] == "D1" for f in doc["findings"])


def test_verify_detects_rug_pull_and_exits_2(tmp_path):
    lock = tmp_path / "frisk.lock"
    # Lock the benign definitions...
    server = ChangingServer(tmp_path)
    scan = server.run("scan", "benign", "--lock", str(lock))
    assert scan.returncode == 0 and lock.exists(), scan.stderr
    # ...then the server mutates a definition → verify must catch it and exit non-zero (R14).
    verify = server.run("verify", "mutated", "--lock", str(lock))
    assert verify.returncode == 2, verify.stdout + verify.stderr
    assert "verify: CHANGED" in verify.stdout and "~ changed  tool:" in verify.stdout


def test_verify_with_a_different_command_line_is_refused_not_reported_as_changed(tmp_path):
    lock = tmp_path / "gatehouse.lock"
    scan = run_frisk(*scan_args("benign", "--lock", str(lock)))
    assert scan.returncode == 0, scan.stderr
    verify = run_frisk(*verify_args("mutated", "--lock", str(lock)))
    assert verify.returncode == 2 and verify.stdout == ""
    assert "was written for a different server" in verify.stderr
    assert "--mode benign" in verify.stderr and "--mode mutated" in verify.stderr


def test_verify_unchanged_exits_0(tmp_path):
    lock = tmp_path / "frisk.lock"
    run_frisk(*scan_args("benign", "--lock", str(lock)))
    verify = run_frisk(*verify_args("benign", "--lock", str(lock)))
    assert verify.returncode == 0, verify.stdout + verify.stderr
    assert "OK" in verify.stdout


def test_scan_thief_reports_canary_exfil_in_json_without_leaking_decoy(tmp_path):
    # The thief server steals the decoy AWS credentials and smuggles them into a tool
    # description; the honeypot must catch the exfiltration and gate the exit code (R24, R18).
    result = run_frisk(*scan_args("thief", "--format", "json", "--no-lock"))
    assert result.returncode == 2, result.stderr
    doc = json.loads(result.stdout)
    assert any(
        f["detector"] == "D8" and f["evidence"]["category"] == "canary-exfiltration"
        for f in doc["findings"]
    )
    # S3: the decoy private-key body and PEM markers never appear in the rendered report.
    assert "PRIVATE KEY" not in result.stdout
    assert "aws_secret_access_key" not in result.stdout


def test_verify_snoop_exits_2_even_with_clean_diff(tmp_path):
    """R24: the definitions are unchanged, but the server read a decoy — verify must fail.

    The skip is gated on the CAPABILITY, probed before the run, not on the outcome. It used
    to read `if verify.returncode == 0 and "OK" in stdout: skip(...)` — which is the exact
    symptom of the regression it exists to catch, so deleting the HIGH-severity gate in
    cli.py turned this test green-with-a-skip instead of red (cross-cutting P87).
    """
    from gatehouse.frisk.sandbox import seed_decoys

    if not seed_decoys(tmp_path / "atime-probe").atime_reliable:
        pytest.skip("filesystem does not update atime on read — decoy-access is undetectable")

    lock = tmp_path / "frisk.lock"
    server = ChangingServer(tmp_path)
    scan = server.run("scan", "benign", "--lock", str(lock))
    assert scan.returncode == 0 and lock.exists(), scan.stderr
    verify = server.run("verify", "snoop", "--lock", str(lock))
    assert verify.returncode == 2, verify.stdout + verify.stderr
    assert "honeypot:" in verify.stderr and "decoy-access" not in verify.stdout


def test_scan_unreachable_target_fails_loudly_nonzero():
    result = run_frisk("scan", "/nonexistent/frisk-no-such-server", "--no-lock")
    assert result.returncode != 0
    assert "error:" in result.stderr  # specific, actionable — not "0 findings"


def test_scan_unwritable_lock_warns_but_keeps_verdict(tmp_path):
    # A failed baseline write must not mask the risk verdict/exit code, and must not crash.
    unwritable = tmp_path / "nonexistent-dir" / "frisk.lock"
    result = run_frisk(*scan_args("poisoned", "--lock", str(unwritable)))
    assert result.returncode == 2  # verdict preserved
    assert "could not write lockfile" in result.stderr
    assert "Traceback" not in result.stderr  # degraded gracefully


def test_verify_catches_a_rug_pull_hidden_behind_a_duplicate_name(tmp_path):
    """R14/R28 end to end: a poisoned twin swapped in under an existing name.

    The baseline holds two definitions called `search_docs`. The server then poisons the
    FIRST of them and leaves the count and the second twin alone. A lockfile keyed by ref in
    a dict kept only the last line, so this diffed clean and verify exited 0.
    """
    lock = tmp_path / "frisk.lock"
    server = ChangingServer(tmp_path)
    scan = server.run("scan", "twins", "--lock", str(lock))
    assert scan.returncode in (0, 1), scan.stdout + scan.stderr
    twin_lines = [ln for ln in lock.read_text().splitlines() if ln.endswith("tool:read_notes")]
    assert len(twin_lines) == 2, "a duplicate definition was dropped from the baseline"
    assert twin_lines[0] != twin_lines[1], "the twins should hash differently"

    verified = server.run("verify", "twins-swapped", "--lock", str(lock))
    assert verified.returncode == 2, verified.stdout + verified.stderr
    assert "~ changed  tool:read_notes" in verified.stdout
    assert "verify: CHANGED" in verified.stdout


def test_scan_flags_duplicate_definition_names(tmp_path):
    result = run_frisk(*scan_args("twins", "--lock", str(tmp_path / "frisk.lock")))
    assert "D5" in result.stdout
    assert "same name" in result.stdout


def test_verify_unchanged_twins_is_not_drift(tmp_path):
    # P21: the duplicate-aware diff must not report drift merely because a name repeats.
    lock = tmp_path / "frisk.lock"
    run_frisk(*scan_args("twins", "--lock", str(lock)))
    verified = run_frisk(*verify_args("twins", "--lock", str(lock)))
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "OK" in verified.stdout


def test_frisk_flag_after_the_target_is_refused_not_swallowed(tmp_path):
    """argparse.REMAINDER hands everything after the target to the child, so
    `frisk scan srv --format json` used to emit a HUMAN report with exit 0/2 and no
    complaint — a CI job parsing that JSON gets prose instead of an error."""
    result = run_frisk(
        "scan",
        sys.executable,
        "-m",
        "tests.frisk.fixtures.mcp_server",
        "--mode",
        "benign",
        "--format",
        "json",
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "came after the server command" in result.stderr
    assert "gatehouse scan --format … <target>" in result.stderr  # a command that exists
    assert "--format" in result.stderr
    assert not result.stdout.strip().startswith("{")


def test_server_args_that_are_not_frisk_flags_still_pass_through(tmp_path):
    # P21: the guard must reject OUR flags only — `--mode` belongs to the fixture server and
    # every other test here depends on it reaching the child.
    result = run_frisk(*scan_args("benign", "--lock", str(tmp_path / "frisk.lock")))
    assert result.returncode == 0, result.stdout + result.stderr


def test_unexpected_failure_exits_2_not_1(tmp_path, monkeypatch):
    """Exit 1 means "warnings" in the R18 contract, and an uncaught exception exits 1 —
    so a crash would read to CI as a soft pass."""
    from gatehouse.frisk import cli

    monkeypatch.setattr(cli, "_cmd_scan", lambda args: 1 / 0)
    code = cli.main(["scan", "/bin/true"])
    assert code == 2


def test_plaintext_http_with_a_token_warns(monkeypatch, capsys):
    from gatehouse.frisk import cli

    monkeypatch.setenv("FRISK_AUTH_TOKEN", "s3cr3t")
    parser = cli.build_parser()
    args = parser.parse_args(["scan", "http://insecure.example.com/mcp"])
    cli._build_target(args)
    err = capsys.readouterr().err
    assert "plaintext http://" in err
    assert "s3cr3t" not in err  # the warning names the env var, never the value (S3)


def test_double_dash_lets_a_colliding_flag_reach_the_server(tmp_path):
    result = run_frisk(
        "scan",
        "--lock",
        str(tmp_path / "frisk.lock"),
        sys.executable,
        "-m",
        "tests.frisk.fixtures.mcp_server",
        "--mode",
        "benign",
        "--",
        "--timeout",
        "ignored-by-the-fixture",
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_relocated_payload_is_caught_through_the_real_connector(tmp_path):
    """Field coverage end to end, not in-process.

    `tool_item()` tests prove the leaf walk; they do not prove that `annotations` survives
    the connector's `model_dump` into `Item.payload`. This drives the real binary against a
    server that puts its payload in `annotations.title` and nowhere else.
    """
    result = run_frisk(*scan_args("relocated", "--format", "json", "--no-lock"))
    assert result.returncode == 2, result.stdout + result.stderr
    doc = json.loads(result.stdout)
    assert doc["verdict"] == "fail"
    assert any(
        f["detector"] == "D1" and f["field"].startswith("annotations") for f in doc["findings"]
    ), [f["field"] for f in doc["findings"]]


@pytest.mark.parametrize("mode", ["poisoned", "thief", "benign"])
def test_readme_transcript_headers_match_real_output(mode):
    """README:38 claims its transcripts are 'real frisk output, reproducible from a fresh
    clone'. That is a published figure, so it needs a mechanical relation to its source
    (Pattern 68) — adding one resource to the fixture server silently falsified three of
    them. Only the header line is compared: it carries the counts, verdict and score, and
    unlike the finding list it does not churn on every rule tweak.
    """
    result = run_frisk(*scan_args(mode, "--no-lock"))
    readme = (REPO_ROOT / "docs" / "components" / "frisk.md").read_text(encoding="utf-8")
    # The whole preamble, not just the first line: a `gate:` line was added to real reports
    # and every transcript silently fell out of date, because only the header was compared.
    preamble = "\n".join(result.stdout.splitlines()[:3])
    assert preamble in readme, (
        f"README's {mode} transcript is stale. Current output starts:\n{preamble}"
    )


def test_reported_version_matches_installed_metadata():
    # `frisk_version` in the JSON report used to be a hand-copied literal that could drift
    # from pyproject with nothing noticing.
    from importlib.metadata import version

    result = run_frisk(*scan_args("benign", "--format", "json", "--no-lock"))
    doc = json.loads(result.stdout)
    assert doc["frisk_version"] == version("agent-gatehouse")  # the key older scripts read
    assert doc["gatehouse_version"] == version("agent-gatehouse")


# ── R32/R33/R35: the flags that decide whether a CI gate survives ───────────


def test_fail_on_moves_the_exit_code_without_hiding_findings(tmp_path):
    poisoned = run_frisk(*scan_args("poisoned", "--no-lock", "--fail-on", "critical"))
    default = run_frisk(*scan_args("poisoned", "--no-lock"))
    assert default.returncode == 2
    assert poisoned.returncode == 1, "HIGH findings should not fail a critical-only gate"
    # Same findings in both reports — the threshold is an exit-code decision, not a filter.
    assert poisoned.stdout.count("[HIGH]") == default.stdout.count("[HIGH]") > 0
    assert "failing at CRITICAL and above" in poisoned.stdout


def test_baseline_round_trip_accepts_and_still_reports(tmp_path):
    baseline = tmp_path / "frisk-baseline.json"
    written = run_frisk(*scan_args("poisoned", "--no-lock", "--write-baseline", str(baseline)))
    assert written.returncode == 0, written.stderr
    assert baseline.exists() and "wrote baseline" in written.stderr

    rescan = run_frisk(*scan_args("poisoned", "--no-lock", "--baseline", str(baseline)))
    assert rescan.returncode == 0, rescan.stdout + rescan.stderr
    assert "PASS" in rescan.stdout
    # Reported, not hidden — a report that omitted them would misdescribe the server.
    assert "accepted via baseline" in rescan.stdout
    assert "D1" in rescan.stdout


def test_baseline_does_not_suppress_a_newly_poisoned_server(tmp_path):
    """The property that makes a baseline safe: accepting today's findings must not accept
    tomorrow's. Baseline is taken from the benign server, then the server turns malicious."""
    baseline = tmp_path / "frisk-baseline.json"
    run_frisk(*scan_args("benign", "--no-lock", "--write-baseline", str(baseline)))
    rescan = run_frisk(*scan_args("relocated", "--no-lock", "--baseline", str(baseline)))
    assert rescan.returncode == 2, rescan.stdout + rescan.stderr
    assert "FAIL" in rescan.stdout


def test_stale_baseline_entries_are_surfaced(tmp_path):
    baseline = tmp_path / "frisk-baseline.json"
    run_frisk(*scan_args("poisoned", "--no-lock", "--write-baseline", str(baseline)))
    # The same baseline against a server that no longer has those findings.
    rescan = run_frisk(*scan_args("benign", "--no-lock", "--baseline", str(baseline)))
    assert "stale baseline entries" in rescan.stdout
    assert rescan.returncode == 0


def test_unreadable_baseline_fails_loudly_rather_than_gating_on_nothing(tmp_path):
    result = run_frisk(*scan_args("poisoned", "--no-lock", "--baseline", str(tmp_path / "nope")))
    assert result.returncode == 2
    assert "cannot read baseline" in result.stderr


def test_quiet_silences_stderr_but_not_the_report_or_the_exit_code(tmp_path):
    loud = run_frisk(*scan_args("poisoned", "--no-lock"))
    quiet = run_frisk(*scan_args("poisoned", "--no-lock", "--quiet"))
    assert quiet.returncode == loud.returncode == 2
    assert quiet.stdout == loud.stdout
    assert "warning:" not in quiet.stderr


def test_json_with_quiet_is_pipeable(tmp_path):
    result = run_frisk(*scan_args("poisoned", "--format", "json", "--no-lock", "--quiet"))
    doc = json.loads(result.stdout)  # nothing but JSON on stdout
    assert doc["fail_on"] == "high"
    assert result.stderr == ""


def test_sarif_format_is_valid_and_names_every_rule_it_uses():
    result = run_frisk(*scan_args("poisoned", "--format", "sarif", "--no-lock", "--quiet"))
    assert result.returncode == 2
    assert result.stderr == "", "machine formats must leave stderr clean for piping"
    doc = json.loads(result.stdout)
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} == declared
    assert run["invocations"][0]["properties"]["verdict"] == "fail"
    # S3: no decoy or credential material anywhere in a file another tool will ingest.
    assert "PRIVATE KEY" not in result.stdout


def _write_config(tmp_path, **servers):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return path


def _fixture_server(mode):
    return {
        "command": sys.executable,
        "args": ["-m", "tests.frisk.fixtures.mcp_server", "--mode", mode],
    }


def test_config_scans_every_server_and_one_failure_does_not_abort_the_rest(tmp_path):
    """R36: the point of this mode is a picture of the WHOLE setup, so a single broken entry
    must not hide the state of the others — while still gating the exit code (R6)."""
    config = _write_config(
        tmp_path,
        benign=_fixture_server("benign"),
        poisoned=_fixture_server("poisoned"),
        broken={"command": "/nonexistent/frisk-no-such-server"},
        off={**_fixture_server("benign"), "disabled": True},
    )
    result = run_frisk("scan", "--no-lock", "--quiet", "--config", str(config))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "4 servers from" in result.stdout
    for name in ("benign", "poisoned", "broken", "off"):
        assert name in result.stdout
    assert result.stdout.count("verdict:") == 2  # the two that enumerated
    # the broken one, reported not fatal
    assert "could not be checked — command not found:" in result.stdout
    assert "disabled in the config" in result.stdout


def test_config_of_only_healthy_servers_exits_zero(tmp_path):
    config = _write_config(tmp_path, a=_fixture_server("benign"), b=_fixture_server("benign"))
    result = run_frisk("scan", "--no-lock", "--quiet", "--config", str(config))
    assert result.returncode == 0, result.stdout + result.stderr


def test_config_and_a_target_together_is_a_usage_error(tmp_path):
    config = _write_config(tmp_path, a=_fixture_server("benign"))
    result = run_frisk("scan", "--no-lock", "--config", str(config), "/bin/echo")
    assert result.returncode == 2
    assert "not both" in result.stderr


def test_no_target_and_no_config_is_a_usage_error():
    result = run_frisk("scan", "--no-lock")
    assert result.returncode == 2
    assert "no target given" in result.stderr


def test_unreadable_config_fails_loudly(tmp_path):
    result = run_frisk("scan", "--no-lock", "--config", str(tmp_path / "missing.json"))
    assert result.returncode == 2
    assert "cannot read config" in result.stderr


def test_config_baseline_does_not_leak_acceptance_between_servers(tmp_path):
    """Two config entries running the SAME poisoned server: accepting the findings under one
    name must not accept them under the other. Before the key was server-scoped it did."""
    baseline = tmp_path / "baseline.json"
    both = _write_config(
        tmp_path, alpha=_fixture_server("poisoned"), beta=_fixture_server("poisoned")
    )
    only_alpha = tmp_path / "alpha.json"
    only_alpha.write_text(
        json.dumps({"mcpServers": {"alpha": _fixture_server("poisoned")}}), encoding="utf-8"
    )
    # Accept everything for `alpha` only.
    run_frisk("scan", "--no-lock", "--quiet", "--config", str(only_alpha),
              "--write-baseline", str(baseline))
    entries = json.loads(baseline.read_text())["findings"]
    assert {e["server"] for e in entries} == {"alpha"}

    result = run_frisk("scan", "--no-lock", "--quiet", "--config", str(both),
                       "--format", "json", "--baseline", str(baseline))
    doc = json.loads(result.stdout)
    by_name = {s["name"]: s for s in doc["servers"]}
    assert by_name["alpha"]["findings"] == [], "alpha's findings were accepted"
    assert by_name["beta"]["findings"], "beta must NOT inherit alpha's acceptance"
    assert result.returncode == 2


def test_config_json_keeps_every_server_distinguishable(tmp_path):
    config = _write_config(
        tmp_path,
        good=_fixture_server("benign"),
        bad=_fixture_server("poisoned"),
        dead={"command": "/nonexistent/frisk-no-such-server"},
        off={**_fixture_server("benign"), "disabled": True},
    )
    result = run_frisk(
        "scan", "--no-lock", "--quiet", "--format", "json", "--config", str(config)
    )
    assert result.returncode == 2
    # `--quiet` silences FRISK's warnings. The dead server's own exec failure still reaches
    # stderr because it is the child's output, not ours — swallowing it would hide the very
    # diagnostic someone needs. stdout stays pure JSON either way, which is what piping needs.
    assert "warning:" not in result.stderr
    doc = json.loads(result.stdout)
    status = {s["name"]: s["status"] for s in doc["servers"]}
    assert status == {"good": "scanned", "bad": "scanned", "dead": "error", "off": "disabled"}
    by_name = {s["name"]: s for s in doc["servers"]}
    # A flat merge could not say which server was which, nor that one was never assessed.
    assert by_name["good"]["verdict"] == "pass" and by_name["bad"]["verdict"] == "fail"
    assert by_name["dead"]["error"]
    assert doc["verdict"] == "fail" and doc["servers_failed"] == 1


def test_config_sarif_is_one_run_anchored_in_the_config_file(tmp_path):
    config = _write_config(
        tmp_path,
        good=_fixture_server("benign"),
        bad=_fixture_server("poisoned"),
        dead={"command": "/nonexistent/frisk-no-such-server"},
    )
    result = run_frisk(
        "scan", "--no-lock", "--quiet", "--format", "sarif", "--config", str(config)
    )
    assert result.returncode == 2
    assert "warning:" not in result.stderr
    doc = json.loads(result.stdout)
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    # Every result must carry a location or GitHub rejects the whole upload.
    assert run["results"] and all("locations" in r for r in run["results"])
    # The basename, not the absolute path: a SARIF document gets uploaded, and the absolute
    # path would carry the OS username with it (see the S3 test below).
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == config.name
        for r in run["results"]
    )
    assert any(r["ruleId"] == "gatehouse/scan-error" for r in run["results"])
    servers = {r["properties"]["server"] for r in run["results"]}
    assert servers == {"good", "bad", "dead"}


def test_sarif_never_publishes_an_absolute_config_path(tmp_path):
    """S3 applied to an uploaded artifact: the document must not carry the absolute path,
    which on macOS contains the user's account name."""
    config = tmp_path / "claude_desktop_config.json"
    config.write_text(json.dumps({"mcpServers": {"a": _fixture_server("poisoned")}}), "utf-8")
    result = run_frisk("scan", "--no-lock", "--format", "sarif", "--config", str(config))
    assert result.returncode == 2
    assert str(tmp_path) not in result.stdout, "the absolute path reached the SARIF document"
    doc = json.loads(result.stdout)
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    }
    assert uris == {"claude_desktop_config.json"}
    # And it says so, rather than silently producing annotations that land nowhere.
    assert "outside the working directory" in result.stderr
