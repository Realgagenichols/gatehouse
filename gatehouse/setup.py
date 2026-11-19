"""`gatehouse setup | uninstall | status | mode`, and `scan|verify --all` (SPEC R30–R32, R36, R37).

Wiring is the firewall's onboarding (plan → consent → backup → apply, and its structural
uninstall), unchanged: it is the most-tested code in the suite and it already writes the one
hook entry the dispatcher answers. This module adds what makes it a suite:

* every MCP server is vetted before setup routes it, and the verdicts are shown in the plan;
* `status` answers "am I protected?" in one screen;
* `mode` moves every wired client between observe and enforce at once.

Vet state lives in ``<config dir>/vet/``: ``servers.json`` (every discovered server, 0600 —
it carries the servers' own env, like the firewall YAML does), ``frisk.lock`` (the rug-pull
baseline) and ``last-scan.json`` (verdicts only, for `status`).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from gatehouse import __version__
from gatehouse.clients import (
    GATEWAY_KEY,
    DiscoveredServer,
    as_client_config,
    config_dir,
    detect_clients,
    discover_servers,
)

VET_DIR = "vet"
SEVERITY_ORDER = {"pass": 0, "warn": 1, "fail": 2, "error": 3}


# -- vetting --------------------------------------------------------------------------------


@dataclass(frozen=True)
class VetResult:
    key: str
    status: str            # scanned | disabled | error
    verdict: str | None    # pass | warn | fail (scanned only)
    detail: str            # highest severity / first findings / error type — never values


def _vet_paths(home: Path, env) -> tuple[Path, Path, Path]:
    vdir = config_dir(home, env) / VET_DIR
    return vdir / "servers.json", vdir / "frisk.lock", vdir / "last-scan.json"


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, 0o600)


def _run_frisk(argv: list[str]) -> tuple[int, str, str]:
    """Run the vetter in its own process: it spawns the servers it scans and hands them real
    file descriptors, which an in-process stdout/stderr capture cannot provide."""
    import subprocess

    proc = subprocess.run([sys.executable, "-m", "gatehouse.frisk", *argv],
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def vet(servers: list[DiscoveredServer], home: Path, env) -> list[VetResult]:
    """Scan every server (sandboxed, decoy credentials), lock what was seen, record verdicts."""
    servers_path, lock_path, last_path = _vet_paths(home, env)
    _write_private(servers_path, json.dumps(as_client_config(servers), indent=2))
    code, out, err = _run_frisk(["scan", "--config", str(servers_path), "--format", "json",
                                 "--lock", str(lock_path), "--quiet"])
    try:
        report = json.loads(out)
    except ValueError:
        # The scan itself failed: every server is un-assessed, never "clean".
        first = (err.strip().splitlines() or ["scan failed"])[-1]
        return [VetResult(s.key, "error", None, first[:200]) for s in servers]
    results = []
    for entry in report.get("servers", []):
        if entry.get("status") == "scanned":
            findings = [f for f in entry.get("findings", [])
                        if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]
            top = "; ".join(f"{f['item']}: {f['message']}" for f in findings[:2])
            detail = entry.get("highest_severity") or "no findings"
            results.append(VetResult(entry["name"], "scanned", entry.get("verdict"),
                                     f"{detail}" + (f" — {top}" if top else "")))
        else:
            results.append(VetResult(entry["name"], entry.get("status", "error"), None,
                                     str(entry.get("error") or entry.get("status"))[:200]))
    _write_private(last_path, json.dumps({
        "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gatehouse_version": __version__,
        "results": [r.__dict__ for r in results],
    }, indent=2))
    return results


def render_vet(results: list[VetResult], servers_path: Path | None = None) -> str:
    if not results:
        return "Vet: no MCP servers configured.\n"
    lines = [f"Vet: {len(results)} MCP server(s), scanned in a sandbox with decoy credentials"]
    for r in results:
        mark = {"pass": "ok  ", "warn": "warn", "fail": "FAIL"}.get(r.verdict or "", "----")
        state = r.verdict or r.status
        lines.append(f"  [{mark}] {r.key:<32} {state:<8} {r.detail}")
    failing = [r.key for r in results if r.verdict == "fail" or r.status == "error"]
    if failing:
        lines.append("")
        lines.append("  !! " + ", ".join(failing) + " did not pass. Setup still routes them "
                     "through the firewall, but consider removing them.")
        if servers_path is not None:
            lines.append(f"     Details: gatehouse scan --config {servers_path}")
    lines.append("  A pass means no known attack pattern matched — not proof a server is safe.")
    return "\n".join(lines) + "\n"


# -- setup / uninstall ----------------------------------------------------------------------


def _onboard_args(args: argparse.Namespace) -> argparse.Namespace:
    return argparse.Namespace(client=args.client, yes=args.yes, dry_run=args.dry_run)


def cmd_setup(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.main import cmd_init

    home, env = Path.home(), os.environ
    if not args.skip_scan:
        found = discover_servers(home, env)
        for problem in found.problems:
            print(f"gatehouse: skipped {problem}", file=sys.stderr)
        servers = [s for s in found.servers
                   if not s.disabled and (args.client is None or s.client == args.client)]
        print(render_vet(vet(servers, home, env) if servers else [], _vet_paths(home, env)[0]))
    code = cmd_init(_onboard_args(args))
    if code == 0 and not args.dry_run:
        print("Read guard: on for Claude Code — reads of restricted files ask you first.\n"
              "Check everything any time with `gatehouse status`.")
    return code


def cmd_uninstall(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.main import cmd_uninstall as tb_uninstall

    return tb_uninstall(_onboard_args(args))


# -- status / mode --------------------------------------------------------------------------


@dataclass
class Wiring:
    client: str
    kind: str
    wired: bool
    config: Path | None = None
    problem: str | None = None


def wiring(home: Path, env) -> list[Wiring]:
    from gatehouse.tollbooth import onboard

    gdir = config_dir(home, env).resolve()
    out = []
    for client in detect_clients(home, env):
        state = Wiring(client.name, client.kind, wired=False)
        try:
            data = json.loads(client.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        targets: list[tuple[str, Path]] = []
        if client.kind == "hooks":
            targets = [(binary, path) for _kind, path, binary in onboard._tollbooth_hooks(data)]
        else:
            entry = (data.get("mcpServers") or {}).get(GATEWAY_KEY)
            target = onboard._gateway_target(entry)
            targets = [target] if target else []
        ours = [(b, p) for b, p in targets if Path(p).resolve().is_relative_to(gdir)]
        if ours:
            binary, path = ours[0]
            state.wired, state.config = True, Path(path)
            state.problem = onboard._wiring_problem(binary, Path(path), home)
        out.append(state)
    return out


def _mode_of(path: Path) -> str:
    from gatehouse.tollbooth.config import load_config

    try:
        return load_config(path).mode
    except Exception as exc:  # noqa: BLE001 — status reports, never crashes
        return f"config error ({type(exc).__name__})"


def _audit_line(home: Path, env, configs: list[Path], show) -> str:
    from gatehouse.tollbooth.audit import AuditError, audit_key_from_env, verify_chain
    from gatehouse.tollbooth.config import load_config

    logs = set()
    for path in configs:
        with contextlib.suppress(Exception):
            log = load_config(path).audit.log
            if log:
                logs.add(Path(log))
    if not logs:
        return "Audit: no audit log configured"
    lines = []
    for log in sorted(logs):
        if not log.exists():
            lines.append(f"Audit: {show(log, home)} — no events yet")
            continue
        try:
            head = verify_chain(log, audit_key_from_env())
        except AuditError as exc:
            lines.append(f"Audit: {show(log, home)} — CHAIN BROKEN: {exc}")
            continue
        note = f", {len(head.recovered)} recovered gap(s) — see `gatehouse audit verify`" \
            if head.recovered else ""
        lines.append(f"Audit: {show(log, home)} — {head.events} events, chain verified{note}")
    return "\n".join(lines)


def cmd_status(_args: argparse.Namespace) -> int:
    home, env = Path.home(), os.environ
    states = wiring(home, env)
    from gatehouse.tollbooth.onboard import show

    print(f"gatehouse {__version__} — config in {show(config_dir(home, env), home)}\n")
    if not states:
        print("No supported agent found (Claude Code, Claude Desktop, Cursor).")
        return 1
    healthy = True
    for s in states:
        if not s.wired:
            healthy = False
            print(f"  {s.client:<15} NOT PROTECTED — run `gatehouse setup`")
            continue
        mode = _mode_of(s.config)
        how = "hooks: read guard + firewall" if s.kind == "hooks" else "MCP gateway: firewall"
        line = f"  {s.client:<15} protected ({how}), mode: {mode}"
        if s.problem or mode not in ("observe", "enforce"):
            healthy = False
            line += f"\n  {'':<15} !! {s.problem or 'firewall config does not load'}"
        print(line)
    _, _, last_path = _vet_paths(home, env)
    print()
    try:
        last = json.loads(last_path.read_text(encoding="utf-8"))
        results = last["results"]
        bad = [r["key"] for r in results if r.get("verdict") == "fail" or r["status"] == "error"]
        print(f"Vet: last scan {last['scanned_at']}, {len(results)} server(s)"
              + (f" — NOT PASSING: {', '.join(bad)}" if bad else " — all passed"))
        healthy = healthy and not bad
    except (OSError, ValueError, KeyError):
        print("Vet: no scan yet — run `gatehouse scan --all`")
    print(_audit_line(home, env, [s.config for s in states if s.config], show))
    return 0 if healthy else 1


_MODE_LINE = re.compile(r"(?m)^mode:[ \t]*\S+[ \t]*$")


def cmd_mode(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.config import load_config

    home, env = Path.home(), os.environ
    wired = [s for s in wiring(home, env) if s.wired and s.config]
    if not wired:
        print("gatehouse: nothing is wired yet — run `gatehouse setup` first.", file=sys.stderr)
        return 1
    failed = False
    for s in wired:
        original = s.config.read_text(encoding="utf-8")
        if _MODE_LINE.search(original):
            updated = _MODE_LINE.sub(f"mode: {args.mode}", original, count=1)
        else:
            updated = f"mode: {args.mode}\n" + original
        if updated == original:
            print(f"  {s.client}: already {args.mode}")
            continue
        s.config.write_text(updated, encoding="utf-8")
        try:
            if load_config(s.config).mode != args.mode:
                raise ValueError("mode did not take effect")
        except Exception as exc:  # noqa: BLE001 — restore, then report
            s.config.write_text(original, encoding="utf-8")
            print(f"  {s.client}: unchanged — the edited config did not load "
                  f"({type(exc).__name__})", file=sys.stderr)
            failed = True
            continue
        print(f"  {s.client}: {args.mode}")
    if args.mode == "enforce" and not failed:
        print("Enforce mode: policy denials block calls and secrets are redacted. "
              "Switch back any time with `gatehouse mode observe`.")
    return 1 if failed else 0


# -- scan / verify --all --------------------------------------------------------------------


def cmd_scan_all(_args: argparse.Namespace) -> int:
    home, env = Path.home(), os.environ
    found = discover_servers(home, env)
    for problem in found.problems:
        print(f"gatehouse: skipped {problem}", file=sys.stderr)
    servers = [s for s in found.servers if not s.disabled]
    results = vet(servers, home, env) if servers else []
    print(render_vet(results, _vet_paths(home, env)[0]), end="")
    worst = max((SEVERITY_ORDER.get(r.verdict or "error", 3) for r in results), default=0)
    return 0 if worst == 0 else (1 if worst == 1 else 2)


def cmd_verify_all(_args: argparse.Namespace) -> int:
    home, env = Path.home(), os.environ
    servers_path, lock_path, _ = _vet_paths(home, env)
    if not lock_path.exists():
        print("gatehouse: no baseline yet — run `gatehouse scan --all` first.", file=sys.stderr)
        return 2
    # Re-discover: a server added since the last scan must show up as unvetted, not be skipped.
    found = discover_servers(home, env)
    _write_private(servers_path, json.dumps(as_client_config(
        [s for s in found.servers if not s.disabled]), indent=2))
    code, out, err = _run_frisk(["verify", "--quiet", "--config", str(servers_path), "--lock",
                                 str(lock_path)])
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


# -- argv -----------------------------------------------------------------------------------


def _parser(verb: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"gatehouse {verb}")
    if verb in ("setup", "uninstall"):
        parser.add_argument("--client", choices=["claude-code", "claude-desktop", "cursor"],
                            help="Only this client")
        consent = parser.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true", help="Apply without asking")
        consent.add_argument("--dry-run", action="store_true", help="Only show the plan")
    if verb == "setup":
        parser.add_argument("--skip-scan", action="store_true",
                            help="Do not vet MCP servers before routing them")
    if verb == "mode":
        parser.add_argument("mode", choices=["observe", "enforce"])
    return parser


COMMANDS = {"setup": cmd_setup, "uninstall": cmd_uninstall, "status": cmd_status,
            "mode": cmd_mode}


def main(verb: str, argv: list[str]) -> int:
    args = _parser(verb).parse_args(argv)
    return COMMANDS[verb](args)


def scan_all(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="gatehouse scan --all",
                            description="Vet every MCP server of every detected agent."
                            ).parse_args(argv)
    return cmd_scan_all(None)


def verify_all(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="gatehouse verify --all",
                            description="Check every vetted server against its lock "
                            "(rug-pull detection).").parse_args(argv)
    return cmd_verify_all(None)
