"""R4: the `gatehouse` command routes each verb to the component that owns it."""

import subprocess
import sys
from pathlib import Path

import pytest

from gatehouse import __version__
from gatehouse.cli import main

GATEHOUSE = Path(sys.prefix) / "bin" / "gatehouse"


@pytest.mark.parametrize(
    ("argv", "marker"),
    [
        (["scan", "--help"], "usage: frisk scan"),
        (["verify", "--help"], "usage: frisk verify"),
        (["gateway", "run", "--help"], "usage: tollbooth run"),
        (["gateway", "validate", "--help"], "usage: tollbooth validate"),
        (["gateway", "import", "--help"], "usage: tollbooth import"),
        (["gateway", "auth", "--help"], "usage: tollbooth auth"),
        (["audit", "--help"], "usage: tollbooth audit"),
        (["report", "--help"], "usage: tollbooth report"),
        (["classify", "--help"], "Classify files into a 4-tier"),
        (["hook", "--help"], "usage: tollbooth hook"),
    ],
)
def test_each_verb_reaches_its_component(argv, marker, capsys):
    try:
        code = main(argv)
    except SystemExit as exc:  # frisk's argparse exits directly on --help
        code = exc.code
    assert code == 0
    assert marker in capsys.readouterr().out


def test_top_level_help_lists_every_verb(capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for verb in ("scan", "verify", "gateway", "audit", "report", "classify", "hook"):
        assert f"\n  {verb}" in out, verb


def test_unknown_command_exits_2(capsys):
    assert main(["bogus"]) == 2
    assert "unknown command 'bogus'" in capsys.readouterr().err


def test_unknown_gateway_command_exits_2(capsys):
    assert main(["gateway", "bogus"]) == 2


def test_installed_console_script_runs():
    """Drive the real installed entry point, no PYTHONPATH (lessons L1). Fail, never skip."""
    assert GATEHOUSE.exists(), "gatehouse console script missing — run `uv sync`"
    env = {"PATH": "/usr/bin:/bin"}
    out = subprocess.run([str(GATEHOUSE), "--version"], capture_output=True, text=True, env=env,
                         timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == f"gatehouse {__version__}"
    assert __version__ != "0.0.0+unknown"
