"""R14 — `scan --config` locks every server, `verify --config` checks every server, and
config-declared credentials handed to an unconfined server are announced (review V7, V8).
Also V10: the SARIF line for a server is its KEY, not the first place its name appears."""

import json
import sys
from pathlib import Path

import pytest

from gatehouse.frisk import cli
from gatehouse.frisk.core.models import Inventory, Item, ItemKind
from gatehouse.frisk.core.multi import config_line_of
from gatehouse.frisk.lockfile import (
    LockError,
    diff_lock,
    read_config_lock,
    read_lock,
    write_config_lock,
    write_lock,
)
from tests.frisk.test_cli_acceptance import _fixture_server, _write_config, run_frisk
from tests.frisk.test_sandbox import requires_seatbelt

pytestmark = pytest.mark.regression


def _inv(*names: str, instructions: str = "hello") -> Inventory:
    return Inventory(
        items=[
            Item(
                kind=ItemKind.TOOL,
                name=n,
                description="d",
                input_schema=None,
                raw_bytes=f'{{"name":"{n}"}}'.encode(),
            )
            for n in names
        ],
        server_info={"name": "s", "version": "1", "instructions": instructions},
    )


# --- the lock layout ------------------------------------------------------------------------


def test_config_lock_round_trips_one_section_per_server(tmp_path):
    path = tmp_path / "frisk.lock"
    write_config_lock(path, [("alpha", _inv("a", "b")), ("beta", _inv("c"))])
    locked = read_config_lock(path)
    assert list(locked) == ["alpha", "beta"]
    assert [ref for _, ref in locked["alpha"]] == ["serverInfo", "tool:a", "tool:b"]
    assert [ref for _, ref in locked["beta"]] == ["serverInfo", "tool:c"]
    # Each section diffs exactly like a single-server lock.
    assert not diff_lock(locked["alpha"], _inv("a", "b")).changed
    assert diff_lock(locked["alpha"], _inv("c")).changed  # beta's inventory is not alpha's
    assert diff_lock(locked["beta"], _inv("c", instructions="changed")).mutated == ["serverInfo"]


def test_a_server_name_cannot_forge_a_section_or_an_entry(tmp_path):
    path = tmp_path / "frisk.lock"
    evil = "x\n@server beta\n" + "0" * 64 + "  tool:forged"
    write_config_lock(path, [(evil, _inv("a"))])
    locked = read_config_lock(path)
    assert len(locked) == 1
    (entries,) = locked.values()
    assert [ref for _, ref in entries] == ["serverInfo", "tool:a"]


def test_two_servers_that_escape_to_one_name_are_refused(tmp_path):
    with pytest.raises(LockError, match="same lock name"):
        write_config_lock(tmp_path / "l", [("a", _inv("x")), ("a", _inv("y"))])


def test_the_two_lock_kinds_are_not_interchangeable(tmp_path):
    single, multi = tmp_path / "single.lock", tmp_path / "multi.lock"
    write_lock(single, _inv("a"))
    write_config_lock(multi, [("alpha", _inv("a"))])
    with pytest.raises(LockError, match="--config"):
        read_lock(multi)
    with pytest.raises(LockError, match="single-server"):
        read_config_lock(single)


# --- scan --config writes it, verify --config checks it -------------------------------------


def _scan(config, lock, *opts):
    return run_frisk("scan", "--quiet", "--lock", str(lock), *opts, "--config", str(config))


def _verify(config, lock, *opts):
    return run_frisk("verify", "--quiet", "--lock", str(lock), *opts, "--config", str(config))


def _section(stdout: str, name: str) -> str:
    """The report lines for one server — throws if the server has no section (P104)."""
    start = stdout.index(f"═══ {name} ═══")
    end = stdout.find("═══", start + len(name) + 8)
    return stdout[start : end if end != -1 else len(stdout)]


def test_scan_config_locks_each_scanned_server_and_only_those(tmp_path):
    config = _write_config(
        tmp_path,
        first=_fixture_server("benign"),
        second=_fixture_server("twins"),
        broken={"command": "/nonexistent/frisk-no-such-server"},
        off={**_fixture_server("benign"), "disabled": True},
    )
    lock = tmp_path / "frisk.lock"
    result = _scan(config, lock)
    assert result.returncode == 2  # `broken` could not be assessed
    locked = read_config_lock(lock)
    assert list(locked) == ["first", "second"]
    assert "tool:read_notes" in [ref for _, ref in locked["first"]]
    assert [ref for _, ref in locked["second"]].count("tool:read_notes") == 2
    assert all(entries[0][1] == "serverInfo" for entries in locked.values())


def test_scan_config_no_lock_writes_nothing(tmp_path):
    config = _write_config(tmp_path, first=_fixture_server("benign"))
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock, "--no-lock").returncode == 0
    assert not lock.exists()


def test_verify_config_unchanged_is_ok_and_exits_0(tmp_path):
    config = _write_config(
        tmp_path, first=_fixture_server("benign"), second=_fixture_server("instructions-a")
    )
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0
    result = _verify(config, lock)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in _section(result.stdout, "first")
    assert "OK" in _section(result.stdout, "second")
    assert "result: OK — 2 of 2 servers match the lockfile" in result.stdout


@pytest.mark.parametrize(
    ("changed", "to_mode", "expect"),
    [
        ("first", "mutated", "~ changed  tool:read_notes"),
        ("second", "instructions-b", "~ changed  serverInfo"),
    ],
)
def test_verify_config_names_the_server_that_drifted(tmp_path, changed, to_mode, expect):
    modes = {"first": "benign", "second": "instructions-a"}
    config = _write_config(tmp_path, **{n: _fixture_server(m) for n, m in modes.items()})
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0

    modes[changed] = to_mode
    config = _write_config(tmp_path, **{n: _fixture_server(m) for n, m in modes.items()})
    result = _verify(config, lock)
    assert result.returncode == 2, result.stdout + result.stderr
    other = "second" if changed == "first" else "first"
    assert "verify: CHANGED" in _section(result.stdout, changed)
    assert expect in _section(result.stdout, changed)
    assert "OK" in _section(result.stdout, other)
    assert "CHANGED" not in _section(result.stdout, other)
    assert "result: FAILED — 1 changed" in result.stdout


def test_verify_config_server_that_errors_is_not_no_drift(tmp_path):
    config = _write_config(
        tmp_path, first=_fixture_server("benign"), second=_fixture_server("benign")
    )
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0
    config = _write_config(
        tmp_path,
        first=_fixture_server("benign"),
        second={"command": "/nonexistent/frisk-no-such-server"},
    )
    result = _verify(config, lock)
    assert result.returncode == 2
    assert "could not be checked — command not found:" in _section(result.stdout, "second")
    assert "OK" not in _section(result.stdout, "second")
    assert "OK" in _section(result.stdout, "first")
    assert "result: FAILED — 1 could not be checked" in result.stdout


def test_verify_config_unlocked_server_fails_and_is_not_executed(tmp_path):
    config = _write_config(tmp_path, first=_fixture_server("benign"))
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0

    ran = tmp_path / "ran.json"
    newcomer = {
        "command": sys.executable,
        "args": ["-m", "tests.frisk.fixtures.mcp_server", "--mode", "probe"],
        "env": {"FRISK_PROBE_RESULT": str(ran)},
    }
    config = _write_config(tmp_path, first=_fixture_server("benign"), newcomer=newcomer)
    result = _verify(config, lock)
    assert result.returncode == 2
    assert "NOT LOCKED" in _section(result.stdout, "newcomer")
    assert "OK" in _section(result.stdout, "first")
    assert not ran.exists(), "verify executed a server that was never vetted"

    # Control: the same entry DOES leave its mark when a scan runs it.
    _scan(config, tmp_path / "other.lock")  # exits 2: the probe trips the honeypot
    assert ran.exists()


def test_verify_config_removed_or_disabled_server_is_noted_not_drift(tmp_path):
    config = _write_config(
        tmp_path, first=_fixture_server("benign"), second=_fixture_server("benign")
    )
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0

    config = _write_config(tmp_path, first=_fixture_server("benign"))
    removed = _verify(config, lock)
    assert removed.returncode == 0, removed.stdout
    assert "second" in removed.stdout and "no longer in the config" in removed.stdout

    config = _write_config(
        tmp_path,
        first=_fixture_server("benign"),
        second={**_fixture_server("mutated"), "disabled": True},
    )
    disabled = _verify(config, lock)
    assert disabled.returncode == 0, disabled.stdout
    assert "disabled in the config" in _section(disabled.stdout, "second")
    assert "result: OK — 1 of 1 servers match the lockfile" in disabled.stdout


def test_verify_usage_errors(tmp_path):
    config = _write_config(tmp_path, first=_fixture_server("benign"))
    lock = tmp_path / "frisk.lock"
    assert _scan(config, lock).returncode == 0

    both = run_frisk("verify", "--lock", str(lock), "--config", str(config), "some-server")
    assert both.returncode == 2 and "not both" in both.stderr

    # A per-server lock handed to single-target verify, and the reverse: loud, exit 2.
    single = run_frisk(
        "verify", "--quiet", "--lock", str(lock), sys.executable, "-m",
        "tests.frisk.fixtures.mcp_server", "--mode", "benign",
    )  # fmt: skip
    assert single.returncode == 2 and "--config" in single.stderr

    single_lock = tmp_path / "single.lock"
    write_lock(single_lock, _inv("a"))
    reverse = _verify(config, single_lock)
    assert reverse.returncode == 2 and "single-server" in reverse.stderr

    missing = _verify(config, tmp_path / "nope.lock")
    assert missing.returncode == 2 and "no lockfile at" in missing.stderr


# --- credentials handed to an unconfined server (V8) ----------------------------------------

SECRET_VALUE = "s3cr3t-value-never-print-me"


def _config_with_env(tmp_path):
    with_env = {**_fixture_server("benign"), "env": {"MY_SERVICE_TOKEN": SECRET_VALUE}}
    return _write_config(tmp_path, with_env=with_env, no_env=_fixture_server("benign"))


def test_no_sandbox_with_config_credentials_warns_by_name_never_by_value(tmp_path):
    config = _config_with_env(tmp_path)
    result = run_frisk("scan", "--no-sandbox", "--no-lock", "--config", str(config))
    assert result.returncode == 0, result.stdout + result.stderr
    warnings = [
        line for line in result.stderr.splitlines() if "declared in the config" in line
    ]
    # Exactly one: the server that HAS declared env, not the one beside it.
    assert len(warnings) == 1, result.stderr
    assert "'with_env'" in warnings[0] and "MY_SERVICE_TOKEN" in warnings[0]
    assert SECRET_VALUE not in result.stdout + result.stderr


def test_fallback_sandbox_with_config_credentials_warns(tmp_path, monkeypatch, capfd):
    monkeypatch.setattr("gatehouse.frisk.sandbox.prepare.seatbelt_available", lambda: False)
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[2]))
    config = _config_with_env(tmp_path)
    assert cli.main(["scan", "--no-lock", "--config", str(config)]) == 0
    err = capfd.readouterr().err
    warnings = [line for line in err.splitlines() if "declared in the config" in line]
    assert len(warnings) == 1 and "'with_env'" in warnings[0]
    assert SECRET_VALUE not in err


@requires_seatbelt
def test_seatbelt_with_config_credentials_does_not_warn(tmp_path):
    config = _config_with_env(tmp_path)
    result = run_frisk("scan", "--no-lock", "--config", str(config))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "declared in the config" not in result.stderr


# --- V10: the annotation line -----------------------------------------------------------------


def test_config_line_is_the_servers_key_not_the_first_mention_of_its_name():
    text = json.dumps(
        {
            "inputs": [{"id": "github", "description": "token for \"github\""}],
            "mcpServers": {
                "proxy": {"command": "npx", "args": ["github", "fetch"]},
                "github": {"command": "npx", "args": ["-y", "server-github"]},
                "fetch": {"command": "uvx", "args": ["fetch"]},
            },
        },
        indent=2,
    )
    lines = text.splitlines()

    def declared(name):
        (line,) = [
            n for n, raw in enumerate(lines, start=1) if raw.strip() == f'"{name}": {{'
        ]
        return line

    assert config_line_of(text, "github") == declared("github")
    assert config_line_of(text, "fetch") == declared("fetch")
    assert config_line_of(text, "proxy") == declared("proxy")
    # The value mentions come first in the file, so a first-substring scan gets these wrong.
    assert lines.index(next(raw for raw in lines if '"github"' in raw)) + 1 < declared("github")
    assert config_line_of(text, "absent") == 1


@pytest.mark.regression
def test_config_mode_never_forwards_the_shared_bearer_token(monkeypatch, capsys):
    """Orchestrator finding on the M2 frisk branch: in --config mode the single
    FRISK_AUTH_TOKEN went to every remote server the config declared."""
    import argparse

    from gatehouse.frisk import cli
    from gatehouse.frisk.core.clientconfig import parse_client_config

    monkeypatch.setenv("FRISK_AUTH_TOKEN", "tok-for-server-a")
    [a, b] = parse_client_config(
        '{"mcpServers": {"a": {"url": "https://a.example/mcp"},'
        ' "b": {"url": "https://b.example/mcp"}}}'
    )
    base = argparse.Namespace(auth_env="FRISK_AUTH_TOKEN", transport="auto", args=[],
                              quiet=False)
    for server in (a, b):
        target = cli._build_target(cli._target_args_for(base, server))
        assert target.auth_token is None, server.name
    # Control: a single hand-typed remote target still gets the token.
    single = argparse.Namespace(**vars(base), target="https://a.example/mcp")
    assert cli._build_target(single).auth_token == "tok-for-server-a"
