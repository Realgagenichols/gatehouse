"""R4: the `gatehouse` command routes each verb, with its arguments, to the component that
owns it; and what the suite emits for clients actually runs (M1 review #1, #5, #12)."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from gatehouse import __version__
from gatehouse.cli import main

ROOT = Path(__file__).resolve().parents[2]
GATEHOUSE = Path(sys.prefix) / "bin" / "gatehouse"
FIXTURE = [sys.executable, "-m", "tests.frisk.fixtures.mcp_server"]


def run_bin(*args, **kw):
    """Drive the INSTALLED console script (lessons L1): fail, never skip, when it is missing."""
    assert GATEHOUSE.exists(), "gatehouse console script missing — run `uv sync`"
    env = {**os.environ, "PYTHONPATH": str(ROOT), **kw.pop("env", {})}
    return subprocess.run([str(GATEHOUSE), *args], capture_output=True, text=True, cwd=ROOT,
                          env=env, timeout=120, **kw)


@pytest.mark.parametrize(
    ("argv", "marker"),
    [
        (["scan", "--help"], "usage: gatehouse scan"),
        (["verify", "--help"], "usage: gatehouse verify"),
        (["gateway", "run", "--help"], "usage: gatehouse gateway run"),
        (["gateway", "validate", "--help"], "usage: gatehouse gateway validate"),
        (["gateway", "emit-config", "--help"], "usage: gatehouse gateway emit-config"),
        (["gateway", "import", "--help"], "usage: gatehouse gateway import"),
        (["gateway", "auth", "--help"], "usage: gatehouse gateway auth"),
        (["audit", "--help"], "usage: gatehouse audit"),
        (["report", "--help"], "usage: gatehouse report"),
        (["classify", "--help"], "usage: gatehouse classify"),
        (["hook", "--help"], "usage: gatehouse hook"),
    ],
)
def test_each_verb_reaches_its_component(argv, marker, capsys):
    assert main(argv) == 0
    assert marker in capsys.readouterr().out


def test_top_level_help_lists_every_verb(capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for verb in ("scan", "verify", "gateway", "audit", "report", "classify", "hook"):
        assert f"\n  {verb}" in out, verb


def test_unknown_command_exits_2_with_usage_on_stderr(capsys):
    assert main(["bogus"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: gatehouse <command>" in captured.err
    assert "unknown command 'bogus'" in captured.err


@pytest.mark.parametrize("argv", [["gateway"], ["gateway", "bogus"]])
def test_gateway_without_a_known_verb_exits_2_on_stderr(argv, capsys):
    assert main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "usage: gatehouse gateway" in captured.err


def test_main_never_raises_systemexit_for_component_errors():
    # frisk's argparse calls sys.exit(2) on a bad flag; main() must return it, not raise.
    assert main(["scan", "--definitely-not-a-flag"]) == 2


def test_installed_console_script_reports_version():
    out = run_bin("--version", env={"PYTHONPATH": ""})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == f"gatehouse {__version__}"
    assert __version__ != "0.0.0+unknown"


def test_scan_and_verify_pass_arguments_through(tmp_path):
    """Multi-argument pass-through, through the installed binary: options before the target,
    the target's own argv after it, and a lockfile shared by scan and verify."""
    lock = tmp_path / "x.lock"
    scan = run_bin("scan", "--format", "json", "--lock", str(lock), *FIXTURE, "--mode", "benign")
    assert scan.returncode == 0, scan.stderr
    report = json.loads(scan.stdout)
    assert report["verdict"] == "pass" and report["frisk_version"] == __version__
    assert lock.exists()
    verify = run_bin("verify", "--lock", str(lock), *FIXTURE, "--mode", "benign")
    assert verify.returncode == 0, verify.stderr
    drift = run_bin("verify", "--lock", str(lock), *FIXTURE, "--mode", "rug-pull")
    assert drift.returncode == 2, "verify must see a changed server through the router"


def test_classify_passes_arguments_through(tmp_path):
    secret = tmp_path / "customers.csv"
    secret.write_text("name,ssn\n" + "".join(f"P{i},123-45-{6780 + i}\n" for i in range(9)))
    plain = tmp_path / "notes.txt"
    plain.write_text("lunch at noon\n")
    restricted = run_bin("classify", "--check", str(secret))
    clean = run_bin("classify", "--check", str(plain))
    assert restricted.returncode == 1, restricted.stdout + restricted.stderr
    assert clean.returncode == 0, clean.stdout + clean.stderr


@pytest.fixture
def gateway_config(tmp_path):
    path = tmp_path / "gw config.yaml"  # a space, to prove quoting end to end
    path.write_text(f"servers: {{}}\naudit:\n  log: {tmp_path / 'audit.jsonl'}\n")
    return path


def test_emitted_gateway_entry_runs_the_suite_binary(gateway_config):
    out = run_bin("gateway", "emit-config", "-c", str(gateway_config))
    assert out.returncode == 0, out.stderr
    entry = json.loads(out.stdout)["mcpServers"]["gatehouse"]
    assert entry["args"] == ["gateway", "run", "-c", str(gateway_config.resolve())]
    assert Path(entry["command"]).name == "gatehouse" and os.access(entry["command"], os.X_OK)
    # The emitted command + a validate in place of run: the exact binary and route work.
    check = subprocess.run([entry["command"], "gateway", "validate", *entry["args"][2:]],
                           capture_output=True, text=True, timeout=60)
    assert check.returncode == 0, check.stderr


def test_emitted_hook_command_runs_and_answers(gateway_config):
    out = run_bin("gateway", "emit-config", "--claude-hooks", "-c", str(gateway_config))
    assert out.returncode == 0, out.stderr
    command = json.loads(out.stdout)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    argv = shlex.split(command)
    assert Path(argv[0]).name == "gatehouse" and argv[1:3] == ["hook", "pre"]
    event = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    proc = subprocess.run(argv, input=json.dumps(event), capture_output=True, text=True,
                          timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "deny" not in proc.stdout


_HOOK_PROBE = """
import io, json, sys
sys.stdin = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}))
from gatehouse.cli import main
main(["hook", "pre", "-c", sys.argv[1]])
sys.stderr.write(json.dumps(sorted(sys.modules)))
"""


def test_hook_through_the_suite_entry_point_does_not_load_mcp(tmp_path):
    """N2: settings.json invokes gatehouse.cli, so the budget is measured there."""
    config = tmp_path / "t.yaml"
    config.write_text("servers: {}\n")
    env = {**os.environ, "HOME": str(tmp_path)}  # the hook logs under HOME: never the real one
    proc = subprocess.run([sys.executable, "-c", _HOOK_PROBE, str(config)], capture_output=True,
                          text=True, timeout=60, check=True, env=env)
    loaded = set(json.loads(proc.stderr.strip().splitlines()[-1]))
    assert "gatehouse.tollbooth.hook" in loaded  # vacuity guard: the hook path really ran
    assert {"mcp", "anyio", "httpx", "gatehouse.frisk.cli"} & loaded == set()
