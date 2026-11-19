"""`gatehouse setup | uninstall | status | mode`, and `scan|verify --all` (SPEC R30–R32, R36, R37).

Wiring is the firewall's onboarding (plan → backup → apply, and its structural uninstall). This
module adds what makes it a suite, under three rules learned the hard way:

* **Nothing runs before you agree.** Vetting STARTS every MCP server, so the plan says so, and
  servers are only started after consent — never under ``--dry-run``. Project servers from a
  repo's ``.mcp.json`` are vetted only once Claude Code itself has approved them.
* **A re-scan never erases evidence.** Each server keeps its own section of the lock; a server
  that changed since it was vetted is reported and its old baseline is kept until the user
  accepts the change (``--accept-changes``); a server that fails to start keeps its baseline.
* **Every server is bounded.** Each is vetted in its own process group with a deadline, and the
  whole group is killed when it passes — a server that ignores SIGTERM cannot hang setup.

Vet state lives in ``<config dir>/vet/`` (0700): ``servers.json`` (every discovered server, with
its own env — removed by `uninstall`), ``frisk.lock`` (per-server baselines) and
``last-scan.json`` (verdicts only, merged per server, read by `status`).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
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
from gatehouse.selfprotect import claude_dir

VET_DIR = "vet"
DEFAULT_VET_TIMEOUT = 30          # seconds a server gets to start and list its definitions
KILL_GRACE = 15                   # extra seconds before its whole process group is killed
_RANK = {"pass": 0, "warn": 1, "fail": 2, "changed": 2, "error": 2}


# -- vetting --------------------------------------------------------------------------------


@dataclass
class VetResult:
    key: str
    status: str            # scanned | error
    verdict: str | None    # pass | warn | fail (scanned only)
    detail: str            # highest severity / first findings / error — never values
    changed: list[str] | None = None  # refs that differ from the kept baseline

    @property
    def outcome(self) -> str:
        if self.status != "scanned":
            return "error"
        return "changed" if self.changed else (self.verdict or "error")


def _vet_paths(home: Path, env) -> tuple[Path, Path, Path]:
    vdir = config_dir(home, env) / VET_DIR
    return vdir / "servers.json", vdir / "frisk.lock", vdir / "last-scan.json"


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)  # atomic, and mkstemp already made it 0600


def _vet_timeout(env) -> int:
    try:
        return max(1, int(env.get("GATEHOUSE_VET_TIMEOUT", DEFAULT_VET_TIMEOUT)))
    except ValueError:
        return DEFAULT_VET_TIMEOUT


def _run_bounded(argv: list[str], deadline: float) -> tuple[int | None, str, str]:
    """Run the vetter in its own process group; past the deadline, kill the whole group (the
    server it spawned included). Returns (None, …) when it had to be killed."""
    proc = subprocess.Popen([sys.executable, "-m", "gatehouse.frisk", *argv],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    try:
        out, err = proc.communicate(timeout=deadline)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        # EPERM: on macOS a group whose only member left is a zombie cannot be signalled.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:  # something outside the group still holds a pipe
            for stream in (proc.stdout, proc.stderr):
                if stream:
                    stream.close()
            proc.wait()
        return None, "", ""


def _scan_one(server: DiscoveredServer, vdir: Path, timeout: int):
    """(VetResult, lock section or None) for one server, from a fresh sandboxed scan."""
    from gatehouse.frisk.lockfile.lock import LockError, lock_name, read_config_lock

    vdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, cfg = tempfile.mkstemp(dir=vdir, prefix=".scan-", suffix=".json")
    lock = cfg[:-5] + ".lock"
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(as_client_config([server]), fh)
        code, out, err = _run_bounded(
            ["scan", "--config", cfg, "--format", "json", "--lock", lock, "--quiet",
             "--timeout", str(timeout)], timeout + KILL_GRACE)
        if code is None:
            return VetResult(server.key, "error", None,
                             f"did not finish within {timeout + KILL_GRACE}s — killed"), None
        try:
            [entry] = json.loads(out)["servers"]
        except (ValueError, KeyError, TypeError):
            reason = (err.strip().splitlines() or ["scan failed"])[-1]
            return VetResult(server.key, "error", None, reason[:200]), None
        if entry.get("status") != "scanned":
            return VetResult(server.key, "error", None,
                             str(entry.get("error") or entry.get("status"))[:200]), None
        findings = [f for f in entry.get("findings", [])
                    if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]
        top = "; ".join(f"{f['item']}: {f['message']}" for f in findings[:2])
        detail = (entry.get("highest_severity") or "no findings") + (f" — {top}" if top else "")
        result = VetResult(server.key, "scanned", entry.get("verdict"), detail)
        try:
            section = read_config_lock(lock).get(lock_name(server.key))
        except LockError:
            section = None
        return result, section
    finally:
        for path in (cfg, lock):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)


def _diff(old: list[tuple[str, str]], new: list[tuple[str, str]]) -> list[str]:
    """What changed between two lock sections, as `+ ref` / `- ref` / `~ ref` lines."""
    before = {ref: digest for digest, ref in old}
    after = {ref: digest for digest, ref in new}
    changes = [f"+ {r}" for r in after if r not in before]
    changes += [f"- {r}" for r in before if r not in after]
    changes += [f"~ {r}" for r in after if r in before and before[r] != after[r]]
    return changes


def assess(servers: list[DiscoveredServer], home: Path, env, *, record: bool,
           accept_changes: bool = False) -> list[VetResult]:
    """Scan each server and compare it with its baseline. With `record`, write the merged
    lock and last-scan results; without it (verify) only report."""
    from gatehouse.frisk.lockfile.lock import (
        LockError,
        lock_name,
        read_config_lock,
        write_config_sections,
    )

    servers_path, lock_path, last_path = _vet_paths(home, env)
    try:
        baseline = read_config_lock(lock_path) if lock_path.exists() else {}
    except LockError:
        baseline = {}
    merged = dict(baseline)
    timeout = _vet_timeout(env)
    results = []
    for server in servers:
        where = "connecting to" if "url" in server.entry else "starting"
        print(f"  … {where} {server.key}", flush=True)
        result, section = _scan_one(server, servers_path.parent, timeout)
        name = lock_name(server.key)
        if section is not None:
            old = baseline.get(name)
            changes = _diff(old, section) if old is not None else []
            if changes and not accept_changes:
                result.changed = changes  # keep the old baseline: the user has not seen this
            else:
                merged[name] = section
        elif result.status == "scanned":
            result.status, result.detail = "error", "scanned but nothing to lock"
        results.append(result)
    if record:
        _write_private(servers_path, json.dumps(as_client_config(servers), indent=2))
        write_config_sections(lock_path, merged)
        os.chmod(lock_path, 0o600)
        try:
            previous = {r["key"]: r for r in json.loads(last_path.read_text())["results"]}
        except (OSError, ValueError, KeyError, TypeError):
            previous = {}
        previous.update({r.key: {**asdict(r), "outcome": r.outcome} for r in results})
        _write_private(last_path, json.dumps({
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "gatehouse_version": __version__,
            "results": list(previous.values()),
        }, indent=2))
    return results


def render_vet(results: list[VetResult], *, during_setup: bool = False) -> str:
    if not results:
        return "Vet: no MCP servers to vet.\n"
    marks = {"pass": "ok  ", "warn": "warn", "fail": "FAIL", "changed": "CHNG", "error": "ERR "}
    lines = [f"Vet: {len(results)} MCP server(s)"]
    for r in results:
        lines.append(f"  [{marks[r.outcome]}] {r.key:<32} {r.outcome:<8} {r.detail}")
        if r.changed:
            lines.append(f"  {'':<7}CHANGED since it was vetted: {', '.join(r.changed[:6])}"
                         + (" …" if len(r.changed) > 6 else ""))
    bad = [r.key for r in results if r.outcome in ("fail", "error")]
    changed = [r.key for r in results if r.outcome == "changed"]
    if bad:
        tail = " Setup still routes them through the firewall;" if during_setup else ""
        lines.append(f"\n  !! {', '.join(bad)} did not pass.{tail} consider removing them.")
    if changed:
        lines.append(f"  !! {', '.join(changed)} changed since vetted — the old baseline is kept."
                     "\n     Review, then accept with `gatehouse scan --all --accept-changes`.")
    lines.append("  A pass means no known attack pattern matched — not proof a server is safe.")
    return "\n".join(lines) + "\n"


def _sandbox_note() -> str:
    if sys.platform == "darwin":
        return "inside a macOS sandbox, with decoy credentials and no access to your files"
    return ("with a scrubbed environment and a throwaway home — this platform has no "
            "filesystem or network sandbox, so only vet servers you would run anyway")


# -- setup / uninstall ----------------------------------------------------------------------


def cmd_setup(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.config import gateway_version
    from gatehouse.tollbooth.main import _consent
    from gatehouse.tollbooth.onboard import (
        OnboardError,
        apply_plan,
        build_init_plan,
        render_plan,
        resolve_binary,
    )

    home, env = Path.home(), os.environ
    to_vet: list[DiscoveredServer] = []
    if not args.skip_scan:
        found = discover_servers(home, env)
        for problem in found.problems:
            print(f"gatehouse: {problem}", file=sys.stderr)
        to_vet = [s for s in found.servers
                  if not s.disabled and (args.client is None or s.client == args.client)]
    try:
        binary, install = resolve_binary(version=gateway_version())
        plan = build_init_plan(home, env, binary=binary, install_cmd=install, only=args.client)
    except OnboardError as exc:
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 2
    print(render_plan(plan), end="")
    todo = [cp for cp in plan.clients if cp.status == "install"]
    refused = any(cp.status in ("refuse", "broken") for cp in plan.clients)
    if to_vet:
        print(f"\nVetting: {len(to_vet)} MCP server(s) will be started {_sandbox_note()}:")
        print("  " + ", ".join(s.key for s in to_vet))
    if not todo and not to_vet:
        print("Nothing to do.")
        return 1 if refused else 0
    if args.dry_run:
        return 0
    agreed = _consent(args, "Vet the servers and apply these changes?" if to_vet
                      else "Apply these changes?")
    if not agreed:
        if agreed is False:
            print("Nothing changed.")
        return 1
    if to_vet:
        results = assess(to_vet, home, env, record=True)
        print(render_vet(results, during_setup=True))
        failing = [r for r in results if r.outcome not in ("pass", "warn")]
        if failing and todo and not args.yes and sys.stdin.isatty():
            answer = input("Some servers did not pass. Wire gatehouse anyway? [y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                print("Nothing changed in your client configs.")
                return 1
    if not todo:
        print("Clients already protected.")
        return 1 if refused else 0
    try:
        for message in apply_plan(plan):
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 2
    names = ", ".join(cp.client.name for cp in todo)
    print(f"\nNext: restart {names} so the change takes effect. Everything runs in observe "
          "mode — nothing is blocked yet.\nRead guard: on for Claude Code — reads of restricted "
          "files ask you first.\nCheck any time with `gatehouse status`; see what would have "
          "been stopped with `gatehouse report`.")
    return 1 if refused else 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.main import cmd_uninstall as tb_uninstall

    code = tb_uninstall(argparse.Namespace(client=args.client, yes=args.yes,
                                           dry_run=args.dry_run))
    servers_path, _, _ = _vet_paths(Path.home(), os.environ)
    if code == 0 and not args.dry_run and args.client is None and servers_path.exists():
        servers_path.unlink()  # it holds the servers' own env (tokens): do not leave it behind
        print(f"Removed {servers_path} (a copy of your servers' settings used for vetting).")
    return code


# -- status / mode --------------------------------------------------------------------------


@dataclass
class Wiring:
    client: str
    kind: str
    wired: bool
    config: Path | None = None
    problem: str | None = None


def _managed_settings() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    return Path("/etc/claude-code/managed-settings.json")


def hooks_disabled(home: Path, env, cwd: Path) -> str | None:
    """Why Claude Code would NOT run gatehouse's hooks even though they are wired, or None."""
    cdir = claude_dir(home, env)
    files = [cdir / "settings.json", cdir / "settings.local.json",
             cwd / ".claude" / "settings.json", cwd / ".claude" / "settings.local.json"]
    managed = _managed_settings()
    for path in [*files, managed]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("disableAllHooks") is True:
            return f"disableAllHooks is set in {path}"
        if path == managed and data.get("allowManagedHooksOnly") is True:
            return f"allowManagedHooksOnly is set in {path}"
    return None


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
            if client.kind == "hooks" and state.problem is None:
                state.problem = hooks_disabled(home, env, Path.cwd())
        out.append(state)
    return out


def _mode_of(path: Path) -> str:
    from gatehouse.tollbooth.config import load_config

    try:
        return load_config(path).mode
    except Exception as exc:  # noqa: BLE001 — status reports, never crashes
        return f"config error ({type(exc).__name__})"


def _audit_line(home: Path, configs: list[Path], show) -> str:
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
        note = (f", {len(head.recovered)} recovered gap(s) — see `gatehouse audit verify`"
                if head.recovered else "")
        lines.append(f"Audit: {show(log, home)} — {head.events} events, chain verified{note}")
    return "\n".join(lines)


def _vet_status(home: Path, env) -> tuple[list[str], bool]:
    _, _, last_path = _vet_paths(home, env)
    current = {s.key for s in discover_servers(home, env).servers if not s.disabled}
    try:
        last = json.loads(last_path.read_text(encoding="utf-8"))
        results = {r["key"]: r for r in last["results"]}
        scanned_at = last["scanned_at"]
    except (OSError, ValueError, KeyError, TypeError):
        if not current:
            return ["Vet: no MCP servers configured"], True
        return [f"Vet: {len(current)} server(s) not vetted — run `gatehouse scan --all`"], False
    relevant = {k: v for k, v in results.items() if k in current}
    bad = sorted(k for k, r in relevant.items()
                 if r.get("outcome", r.get("verdict")) not in ("pass", "warn"))
    unvetted = sorted(current - set(results))
    lines = [f"Vet: last scan {scanned_at}, {len(relevant)} of {len(current)} server(s) "
             + ("— all passed" if not bad and not unvetted else "— attention needed")]
    if bad:
        lines.append(f"  !! NOT PASSING: {', '.join(bad)}")
    if unvetted:
        lines.append(f"  !! not vetted yet: {', '.join(unvetted)} — run `gatehouse scan --all`")
    return lines, not bad and not unvetted


def cmd_status(_args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.onboard import show

    home, env = Path.home(), os.environ
    states = wiring(home, env)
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
        if s.problem or mode not in ("observe", "enforce"):
            healthy = False
            why = s.problem or "firewall config does not load"
            print(f"  {s.client:<15} NOT PROTECTED — {why}")
            continue
        print(f"  {s.client:<15} protected ({how}), mode: {mode}")
    print()
    vet_lines, vet_ok = _vet_status(home, env)
    print("\n".join(vet_lines))
    print(_audit_line(home, [s.config for s in states if s.config], show))
    return 0 if healthy and vet_ok else 1


# A top-level `mode:` line, optionally followed by a comment — the comment is kept.
_MODE_LINE = re.compile(r"(?m)^mode:[ \t]*[^\s#]+(?P<rest>[ \t]*(?:#.*)?)$")


def cmd_mode(args: argparse.Namespace) -> int:
    """All or nothing: every wired client's config is rewritten to a temp file and validated
    first; only when all of them load in the new mode are they swapped in (atomically)."""
    from gatehouse.tollbooth.config import load_config

    home, env = Path.home(), os.environ
    wired = [s for s in wiring(home, env) if s.config]
    if not wired:
        print("gatehouse: nothing is wired yet — run `gatehouse setup` first.", file=sys.stderr)
        return 1
    staged: list[tuple[Wiring, str | None]] = []
    failed = []
    for s in wired:
        original = s.config.read_text(encoding="utf-8")
        if _MODE_LINE.search(original):
            updated = _MODE_LINE.sub(lambda m: f"mode: {args.mode}{m.group('rest')}", original,
                                     count=1)
        else:
            updated = f"mode: {args.mode}\n" + original
        if updated == original:
            staged.append((s, None))
            continue
        fd, tmp = tempfile.mkstemp(dir=s.config.parent, prefix=f".{s.config.name}.",
                                   suffix=".yaml")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(updated)
        try:
            if load_config(tmp).mode != args.mode:
                raise ValueError("mode did not take effect")
        except Exception as exc:  # noqa: BLE001 — report, change nothing
            failed.append(f"{s.client}: {s.config} does not load ({type(exc).__name__}) — "
                          f"check it with `gatehouse gateway validate -c {s.config}`")
            os.unlink(tmp)
            continue
        staged.append((s, tmp))
    if failed:
        for _s, tmp in staged:
            if tmp:
                os.unlink(tmp)
        print("gatehouse: mode unchanged for every client:", file=sys.stderr)
        for line in failed:
            print(f"  {line}", file=sys.stderr)
        return 1
    for s, tmp in staged:
        if tmp is None:
            print(f"  {s.client}: already {args.mode}")
            continue
        os.chmod(tmp, s.config.stat().st_mode & 0o777)
        os.replace(tmp, s.config)
        print(f"  {s.client}: {args.mode}")
    if args.mode == "enforce":
        print("Enforce mode: policy denials block calls and secrets are redacted. "
              "Switch back any time with `gatehouse mode observe`.")
    return 0


# -- scan / verify --all --------------------------------------------------------------------


def _servers_to_check(home: Path, env) -> list[DiscoveredServer]:
    found = discover_servers(home, env)
    for problem in found.problems:
        print(f"gatehouse: {problem}", file=sys.stderr)
    return [s for s in found.servers if not s.disabled]


def cmd_scan_all(args: argparse.Namespace) -> int:
    home, env = Path.home(), os.environ
    results = assess(_servers_to_check(home, env), home, env, record=True,
                     accept_changes=args.accept_changes)
    print(render_vet(results), end="")
    return max((_RANK[r.outcome] for r in results), default=0)


def cmd_verify_all(_args: argparse.Namespace) -> int:
    from gatehouse.frisk.lockfile.lock import lock_name, read_config_lock

    home, env = Path.home(), os.environ
    _, lock_path, _ = _vet_paths(home, env)
    if not lock_path.exists():
        print("gatehouse: no baseline yet — run `gatehouse scan --all` first.", file=sys.stderr)
        return 2
    locked = read_config_lock(lock_path)
    servers = _servers_to_check(home, env)
    unvetted = [s.key for s in servers if lock_name(s.key) not in locked]
    results = assess([s for s in servers if lock_name(s.key) in locked], home, env,
                     record=False)
    for r in results:
        if r.outcome == "changed":
            print(f"  [CHNG] {r.key}: {', '.join(r.changed)}")
        elif r.status != "scanned":
            print(f"  [ERR ] {r.key}: NOT checked — {r.detail}")
        else:
            print(f"  [ok  ] {r.key}: unchanged since vetted")
    for key in unvetted:
        print(f"  [new ] {key}: not vetted yet — run `gatehouse scan --all`")
    drifted = sum(r.outcome == "changed" for r in results)
    errors = sum(r.status != "scanned" for r in results)
    if drifted or errors or unvetted:
        print(f"result: FAILED — {drifted} drifted, {errors} could not be checked, "
              f"{len(unvetted)} not vetted")
        return 2
    print(f"result: OK — {len(results)} server(s) match their baseline")
    return 0


# -- argv -----------------------------------------------------------------------------------


def _parser(verb: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"gatehouse {verb}")
    if verb in ("setup", "uninstall"):
        parser.add_argument("--client", choices=["claude-code", "claude-desktop", "cursor"],
                            help="Only this client")
        consent = parser.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true", help="Apply without asking")
        consent.add_argument("--dry-run", action="store_true",
                             help="Only show the plan (starts no server)")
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
    parser = argparse.ArgumentParser(
        prog="gatehouse scan --all",
        description="Vet every MCP server of every detected agent. Starts each server "
                    "(sandboxed on macOS). A server that changed since it was vetted keeps "
                    "its old baseline unless you pass --accept-changes.")
    parser.add_argument("--accept-changes", action="store_true",
                        help="Re-baseline servers that changed since they were vetted")
    parser.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    return cmd_scan_all(parser.parse_args(argv))


def verify_all(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gatehouse verify --all",
        description="Check every vetted server against its baseline (rug-pull detection).")
    parser.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    return cmd_verify_all(parser.parse_args(argv))
