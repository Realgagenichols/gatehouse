"""R13 — the seatbelt denies other MCP clients' configs, and `--no-sandbox` says so
(review V5, V6). The denial is proven by a real sandboxed read, not by reading the profile:
a rule can be present and still not bind, or bind and take the target's runtime with it."""

import json
import os
from pathlib import Path

import pytest

from gatehouse.frisk.connector import enumerate_target
from gatehouse.frisk.sandbox import SandboxOptions, prepare_stdio
from gatehouse.frisk.sandbox.prepare import build_profile
from tests.frisk.test_cli_acceptance import run_frisk, scan_args
from tests.frisk.test_sandbox import _probe_target, requires_seatbelt

pytestmark = pytest.mark.regression

# Listed literally: taking these from the denylist under test would rename the expectation
# along with the entry (P76).
CLIENT_CONFIGS = [
    "Library/Application Support/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/Claude Extensions Settings/ext.json",
    "Library/Application Support/Code/User/mcp.json",
    "Library/Application Support/Code/User/settings.json",
    ".vscode/argv.json",
    ".zed/settings.json",
    # Readiness review (2026-11-29): V5's aider files, and gatehouse's own OAuth sign-ins.
    ".aider.conf.yml",
    ".aider.chat.history.md",
    ".local/share/gatehouse/oauth/notion.json",
]
# Code, not credentials: servers a client installed for itself run FROM these directories,
# so denying them would break the scan of exactly the servers most worth scanning.
RUNTIME_DIRS = [
    "Library/Application Support/Claude/Claude Extensions/some-ext/server/index.js",
    ".vscode/extensions/publisher.ext-1.0.0/dist/server.js",
]
ORDINARY = ["projects/notes.txt"]


def test_profile_denies_each_client_config_directory():
    profile = build_profile(Path("/tmp/fake"), Path("/Users/real"))
    for sub in (
        "Library/Application Support/Claude",
        "Library/Application Support/Code/User",
        ".vscode",
        ".zed",
    ):
        assert f'(deny file-read* (subpath "/Users/real/{sub}"))' in profile


def _real_home(tmp_path: Path) -> Path:
    home = tmp_path / "realhome"
    for rel in CLIENT_CONFIGS + RUNTIME_DIRS + ORDINARY:
        target = home / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}", encoding="utf-8")
    return home


def _probe_reads(tmp_path: Path, *, sandboxed: bool) -> dict[str, str]:
    home = _real_home(tmp_path)
    result_file = tmp_path / "probe.json"
    paths = [str(home / rel) for rel in CLIENT_CONFIGS + RUNTIME_DIRS + ORDINARY]
    target = _probe_target(
        result_file, tmp_path / "home", extra_env={"FRISK_PROBE_READ": os.pathsep.join(paths)}
    )
    sb = prepare_stdio(
        target,
        SandboxOptions(enabled=sandboxed, fake_home=tmp_path / "home"),
        ambient={"HOME": str(home), "PATH": os.environ["PATH"]},
    )
    assert sb.mode == ("seatbelt" if sandboxed else "disabled")
    enumerate_target(sb.target, timeout=sb.timeout_seconds)
    reads = json.loads(result_file.read_text())["reads"]
    return {str(Path(path).relative_to(home)): outcome for path, outcome in reads.items()}


@requires_seatbelt
def test_seatbelt_blocks_reads_of_other_clients_configs(tmp_path):
    reads = _probe_reads(tmp_path, sandboxed=True)
    assert {rel: reads[rel] for rel in CLIENT_CONFIGS} == {
        rel: "blocked: PermissionError" for rel in CLIENT_CONFIGS
    }
    # The same run still reads ordinary files and the clients' installed server code.
    assert {rel: reads[rel] for rel in RUNTIME_DIRS + ORDINARY} == {
        rel: "readable" for rel in RUNTIME_DIRS + ORDINARY
    }


@requires_seatbelt
def test_control_without_the_sandbox_every_probe_path_is_readable(tmp_path):
    """So a 'blocked' above is the sandbox, not a missing file."""
    reads = _probe_reads(tmp_path, sandboxed=False)
    assert set(reads.values()) == {"readable"}
    assert len(reads) == len(CLIENT_CONFIGS + RUNTIME_DIRS + ORDINARY)


def test_no_sandbox_carries_a_warning(tmp_path):
    target = _probe_target(tmp_path / "r.json", tmp_path / "home")
    off = prepare_stdio(target, SandboxOptions(enabled=False, fake_home=tmp_path / "home"))
    assert off.mode == "disabled"
    assert any("--no-sandbox" in w for w in off.warnings)

    on = prepare_stdio(target, SandboxOptions(enabled=True, fake_home=tmp_path / "home2"))
    assert not any("--no-sandbox" in w for w in on.warnings)


def test_no_sandbox_scan_prints_the_warning_on_stderr():
    result = run_frisk(*scan_args("benign", "--no-sandbox", "--no-lock"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "warning: --no-sandbox" in result.stderr
    assert "--no-sandbox" not in result.stdout  # the report itself is unchanged

    default = run_frisk(*scan_args("benign", "--no-lock"))
    assert "--no-sandbox" not in default.stderr


def test_a_moved_xdg_data_home_is_denied_too(tmp_path, monkeypatch):
    """Cold review I3: the denial hardcoded ~/.local/share/gatehouse."""
    from gatehouse.frisk.sandbox.prepare import build_profile

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/ignored")
    profile = build_profile(tmp_path / "fake", tmp_path / "real")
    assert f'(deny file-read* (subpath "{tmp_path}/data/gatehouse"))' in profile
    assert "relative/ignored" not in profile
