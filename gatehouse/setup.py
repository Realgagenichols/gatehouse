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
its own env — removed by `uninstall`), ``baseline.lock`` (per-server baselines) and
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
_RANK = {"pass": 0, "warn": 1, "kept": 0, "fail": 2, "changed": 2, "error": 2}


# -- vetting --------------------------------------------------------------------------------


@dataclass
class VetResult:
    key: str
    status: str            # scanned | error
    verdict: str | None    # pass | warn | fail (scanned only)
    detail: str            # highest severity / first findings / error — never values
    changed: list[str] | None = None  # refs that differ from the kept baseline
    concerns: list[str] | None = None  # plain-language reasons it failed (detector classes)
    source: str = ""       # the file that configures this server, for "how to remove it"
    before_after: list[str] | None = None  # changed definitions, old → new (truncated)
    kept: bool = False     # failed vetting, and the user chose to keep it (these definitions)

    @property
    def name(self) -> str:
        return self.key.split("/", 1)[-1]

    @property
    def outcome(self) -> str:
        if self.status != "scanned":
            return "error"
        if self.changed:
            return "changed"
        if self.verdict == "fail" and self.kept:
            return "kept"
        return self.verdict or "error"


# What each vetting detector means for someone who is not a security specialist.
CONCERNS = {
    "D1": "its tool descriptions contain instructions aimed at your AI",
    "D2": "its tool descriptions hide text you cannot see (invisible or look-alike characters)",
    "D3": "a tool asks your AI for sensitive data (credentials, conversation history)",
    "D4": "it exposes powerful capabilities (running commands, reading or writing files)",
    "D5": "a tool impersonates another tool",
    "D7": "its definitions are malformed or were cut short",
    "D8": "it reached for the decoy credentials it was given while being checked",
}


def _vet_paths(home: Path, env) -> tuple[Path, Path, Path]:
    vdir = config_dir(home, env) / VET_DIR
    lock = vdir / "baseline.lock"
    if not lock.exists() and (vdir / "frisk.lock").exists():  # written before 0.5's rename
        (vdir / "frisk.lock").rename(lock)
    return vdir / "servers.json", lock, vdir / "last-scan.json"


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
    except KeyboardInterrupt:
        # Never leave a server under vet running behind the user's back (R58). The server runs
        # in its own process group, which only the vetter knows: ask the vetter to stop (it
        # shuts its server down), and only then force it.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGINT)
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.kill()
        raise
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
                             _plain_error(entry.get("error") or entry.get("status"))), None
        findings = [f for f in entry.get("findings", [])
                    if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]
        serious = [f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")]
        counted = serious or findings
        detail = (f"{len(counted)} {'high-severity' if serious else 'medium'} finding"
                  f"{'' if len(counted) == 1 else 's'}") if counted else "no findings"
        concerns = list(dict.fromkeys(CONCERNS.get(f.get("detector", ""), f.get("message", ""))
                                      for f in counted))
        result = VetResult(server.key, "scanned", entry.get("verdict"), detail,
                           concerns=concerns or None)
        result.definitions = entry.get("definitions") or []  # type: ignore[attr-defined]
        try:
            section = read_config_lock(lock).get(lock_name(server.key))
        except LockError:
            section = None
        return result, section
    finally:
        for path in (cfg, lock):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)


def _plain_error(text: object) -> str:
    """The vetter's error, minus the target echo and any Python class name it still carries."""
    import re as _re

    msg = str(text or "the check failed")
    msg = _re.sub(r"^could not enumerate \S+: ", "", msg)
    msg = _re.sub(r"\b[A-Z][A-Za-z]+(?:Error|Exception)\b", "", msg).strip(" :—-")
    return (msg or "the check failed")[:200]


def _defs_path(vdir: Path, key: str) -> Path:
    import hashlib

    return vdir / "definitions" / (hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")


def _around_difference(old: str, new: str, width: int = 150) -> tuple[str, str]:
    """Both texts cut to the same window starting just before they first differ — a change at
    the end of a long description must not be truncated away."""
    old, new = " ".join(old.split()), " ".join(new.split())
    first = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b),
                 min(len(old), len(new)))
    start = max(0, first - 30)

    def window(text: str) -> str:
        piece = text[start:start + width]
        return ("…" if start else "") + piece + ("…" if start + width < len(text) else "")

    return window(old), window(new)


def _before_after(old: list[dict], new: list[dict], refs: list[str]) -> list[str]:
    """For each changed ref: the description it had when vetted, and what it says now."""
    before = {d.get("ref"): str(d.get("description") or "") for d in old if isinstance(d, dict)}
    after = {d.get("ref"): str(d.get("description") or "") for d in new if isinstance(d, dict)}
    lines = []
    for change in refs:
        mark, ref = change[0], change[2:]
        if mark == "+":
            shown, _ = _around_difference(after.get(ref, ""), "")
            lines.append(f"added    {ref}: {shown}")
        elif mark == "-":
            lines.append(f"removed  {ref}")
        else:
            lines.append(f"changed  {ref}")
            if ref in before or ref in after:
                was, now = _around_difference(before.get(ref, ""), after.get(ref, ""))
                lines.append(f"           was: {was}")
                lines.append(f"           now: {now}")
    return lines


def _diff(old: list[tuple[str, str]], new: list[tuple[str, str]]) -> list[str]:
    """What changed between two lock sections, as `+ ref` / `- ref` / `~ ref` lines."""
    before = {ref: digest for digest, ref in old}
    after = {ref: digest for digest, ref in new}
    changes = [f"+ {r}" for r in after if r not in before]
    changes += [f"- {r}" for r in before if r not in after]
    changes += [f"~ {r}" for r in after if r in before and before[r] != after[r]]
    return changes


def _section_digest(section: list[tuple[str, str]] | None) -> str:
    import hashlib

    return hashlib.sha256(json.dumps(sorted(section or [])).encode()).hexdigest()


def assess(servers: list[DiscoveredServer], home: Path, env, *, record: bool,
           accept_changes: bool | list[str] = False,
           keep: list[str] | None = None) -> list[VetResult]:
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
    kept_path = servers_path.parent / "kept.json"
    try:
        kept = json.loads(kept_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        kept = {}
    results = []
    for server in servers:
        where = "connecting to" if "url" in server.entry else "starting"
        print(f"  … {where} {server.key}", flush=True)
        result, section = _scan_one(server, servers_path.parent, timeout)
        result.source = _shown(server.source, home)
        name = lock_name(server.key)
        accepting = accept_changes is True or (
            isinstance(accept_changes, list) and server.key in accept_changes)
        definitions = getattr(result, "definitions", [])
        defs_file = _defs_path(servers_path.parent, server.key)
        if section is not None:
            old = baseline.get(name)
            changes = _diff(old, section) if old is not None else []
            if changes and not accepting:
                result.changed = changes  # keep the old baseline: the user has not seen this
                try:
                    old_defs = json.loads(defs_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    old_defs = []
                result.before_after = _before_after(old_defs, definitions, changes)
            else:
                merged[name] = section
                if changes:
                    result.detail += " — change accepted as the new baseline"
                if record and definitions:
                    _write_private(defs_file, json.dumps(definitions))
        elif result.status == "scanned":
            result.status, result.detail = "error", "scanned but nothing to lock"
        if result.verdict == "fail" and section is not None:
            digest = _section_digest(section)
            if keep and server.key in keep:
                kept[server.key] = digest
            # A keep covers these exact definitions: if the server changes, it is judged anew.
            result.kept = kept.get(server.key) == digest
        results.append(result)
    if record:
        _write_private(servers_path, json.dumps(as_client_config(servers), indent=2))
        write_config_sections(lock_path, merged)
        if keep:
            _write_private(kept_path, json.dumps(kept))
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


LABELS = {"pass": "passed", "warn": "warning", "fail": "FAILED", "changed": "CHANGED",
          "error": "UNCHECKED", "kept": "kept"}


def _shown(path: Path, home: Path) -> str:
    try:
        return "~/" + str(Path(path).resolve().relative_to(home.resolve()))
    except ValueError:
        return str(path)


def render_vet(results: list[VetResult], *, during_setup: bool = False) -> str:
    """Vet results a non-specialist can act on: what is wrong in plain words, where the server
    is configured, and what to do about it (R52, R53, R55)."""
    if not results:
        return "Vet: no MCP servers to vet.\n"
    lines = [f"Vet results ({len(results)} server{'' if len(results) == 1 else 's'}):"]
    for r in results:
        label = LABELS[r.outcome]
        if r.outcome in ("pass", "warn"):
            lines.append(f"  {label:<10} {r.key}")
        elif r.outcome == "kept":
            lines.append(f"  {label:<10} {r.key} — failed vetting ({'; '.join(r.concerns or [])}); "
                         "you chose to keep it until its definitions change")
        elif r.outcome == "fail":
            lines.append(f"  {label:<10} {r.key} — {'; '.join(r.concerns or [r.detail])} "
                         f"({r.detail})")
            lines.append(f"  {'':<10} To remove it: delete \"{r.name}\" from {r.source}, then run "
                         "`gatehouse scan --all`. To keep it anyway: "
                         f"`gatehouse scan --all --keep {r.key}`.")
        elif r.outcome == "changed":
            lines.append(f"  {label:<10} {r.key} — changed since it was vetted:")
            for line in r.before_after or [", ".join(r.changed or [])]:
                lines.append(f"  {'':<12}{line}")
        else:
            lines.append(f"  {label:<10} {r.key} — could not be checked: {r.detail}")
    if any(r.outcome == "fail" for r in results) and during_setup:
        lines.append("  A failed server keeps running, behind the firewall, until you remove it — "
                     "the firewall checks its calls, but its descriptions still reach your AI.")
    if any(r.outcome == "changed" for r in results):
        lines.append("  A changed server keeps its old baseline until you accept the change: "
                     "`gatehouse scan --all --accept-changes <server>` (or no name for all).")
    lines.append("  A pass means no known attack pattern matched — not proof a server is safe.")
    return "\n".join(lines) + "\n"


def _sandbox_note() -> str:
    if sys.platform == "darwin":
        return "inside a macOS sandbox, with decoy credentials and no access to your files"
    return ("with a scrubbed environment and a throwaway home — this platform has no "
            "filesystem or network sandbox, so only vet servers you would run anyway")


# -- setup / uninstall ----------------------------------------------------------------------

CLIENT_NAMES = {"claude-code": "Claude Code", "claude-desktop": "Claude Desktop",
                "cursor": "Cursor"}


def _ask(question: str, *, default: bool) -> bool | None:
    """Ask on a terminal. None when there is no terminal to ask on; Ctrl-D answers "no"."""
    if not sys.stdin.isatty():
        return None
    hint = "[Y/n]" if default else "[y/N]"
    try:
        answer = input(f"{question} {hint} ").strip().lower()
    except EOFError:
        print()
        return False
    return default if not answer else answer in ("y", "yes")


def _consent(args: argparse.Namespace, question: str) -> bool | None:
    if args.yes:
        return True
    sys.stdout.flush()
    agreed = _ask(question, default=False)
    if agreed is None:
        print("Re-run with --yes to apply (or --dry-run to only preview).", file=sys.stderr)
    return agreed


def _summary(home: Path, env, first: list[str], updated: list[str]) -> str:
    """What is true right after setup — per client, its real mode (R50).

    Only an MCP gateway client (Claude Desktop, Cursor) needs a restart: it reads its config
    when it starts. Claude Code reloads its hooks, and gatehouse its config, on the next tool
    call (docs/design/claude-code-hooks-facts.md). The walk-through below is for a FIRST setup;
    an update only says what changed and whether anything needs restarting."""
    kinds = {w.client: w.kind for w in wiring(home, env) if w.wired}
    restart = [CLIENT_NAMES.get(c, c) for c in dict.fromkeys(first + updated)
               if kinds.get(c) == "gateway"]
    done = (f"Done. Restart {', '.join(restart)} so the change takes effect." if restart
            else "Done. Nothing needs restarting: Claude Code picks this up on its next "
                 "tool call.")
    if not first:
        return "\n".join(["", done, "`gatehouse status` shows where things stand."])
    lines = ["", done, ""]
    modes = {}
    for w in wiring(home, env):
        if w.wired and w.config:
            modes[w.client] = _mode_of(w.config)
            what = ("firewall + read guard + self-protection" if w.kind == "hooks"
                    else "firewall (MCP gateway)")
            lines.append(f"  {CLIENT_NAMES.get(w.client, w.client):<15} {what}, "
                         f"mode: {modes[w.client]}")
    lines.append("")
    if "claude-code" in modes:
        lines.append("Active now: the read guard asks before an agent reads files with sensitive "
                     "data (in auto, dontAsk and bypass-permissions modes, where Claude Code "
                     "cannot ask, it blocks and says how to allow the file), and the agent "
                     "cannot change gatehouse or switch off its hooks.")
    if any(m == "observe" for m in modes.values()):
        lines.append("Firewall rules in observe mode log what they would block; nothing they "
                     "match is stopped until you run `gatehouse mode enforce`.")
    lines.append("Next: use your agent for a few days, then run `gatehouse report`. "
                 "`gatehouse status` shows all of this again.")
    return "\n".join(lines)


def cmd_setup(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.config import gateway_version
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
    chores = [u for u in upkeep(home, env) if args.client in (None, u.client)]
    repairable = {u.client for u in chores if u.repair}
    if repairable:  # don't print "broken — uninstall, then setup" above "repair" (N4)
        import dataclasses

        plan = dataclasses.replace(plan, clients=[cp for cp in plan.clients
                                                  if cp.client.name not in repairable])
    print(render_plan(plan), end="")
    print(render_upkeep(chores, home), end="")
    todo = [cp for cp in plan.clients if cp.status == "install"]
    repairing = {u.client for u in chores if u.repair}
    refused = any(cp.status in ("refuse", "broken") and cp.client.name not in repairing
                  for cp in plan.clients)
    work = todo or any(u.work for u in chores)
    if to_vet:
        print(f"\nVetting: {len(to_vet)} MCP server(s) will be started {_sandbox_note()}:")
        print("  " + ", ".join(s.key for s in to_vet))
    if not work and not to_vet:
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
        if failing and work and not args.yes:
            go_on = _ask("Some servers need attention (above). The firewall checks what they "
                         "do, but a failed server's tool descriptions still reach your AI until "
                         "you remove it. Continue protecting your agents?", default=True)
            if go_on is False:
                print("Stopped. Your client configs were not changed.")
                return 1
    if not work:
        print("Your agents are already protected.")
        return 1 if refused else 0
    try:
        for message in apply_upkeep(chores, home, env, binary):
            print(message)
        for message in apply_plan(plan) if todo else []:
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 2
    first = [cp.client.name for cp in todo]
    print(_summary(home, env, first,
                   [u.client for u in chores if u.work and u.client not in first]))
    return 1 if refused else 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.main import cmd_uninstall as tb_uninstall

    try:
        code = tb_uninstall(argparse.Namespace(client=args.client, yes=args.yes,
                                               dry_run=args.dry_run))
    except EOFError:
        print("\nNothing changed.")
        return 1
    if code == 0 and not args.dry_run:
        for message in restore_routed_later(Path.home(), os.environ, args.client):
            print(message)
    gdir = config_dir(Path.home(), os.environ)
    if code == 0 and not args.dry_run:
        # Last-good copies are a cache of the firewall configs, and hold the same server
        # tokens; the configs themselves are kept (as uninstall says), the copies are not.
        for copy in gdir.glob(f"{args.client or '*'}.yaml.last-good"):
            copy.unlink()
    servers_path, _, _ = _vet_paths(Path.home(), os.environ)
    if code == 0 and not args.dry_run and args.client is None and servers_path.exists():
        servers_path.unlink()  # it holds the servers' own env (tokens): do not leave it behind
        print(f"Removed {servers_path} (a copy of your servers' settings used for vetting).")
    return code


# -- keeping wiring true after setup (R47, R51) -----------------------------------------------

ROUTED_LATER = "routed-later"   # <config dir>/routed-later/<client>.json: original entries


@dataclass
class Upkeep:
    """Work an earlier setup left behind: new servers to route, wiring to repair."""
    client: str
    path: Path                      # the client's own config file
    config: Path                    # its gatehouse firewall config
    kind: str                       # hooks | gateway
    route: dict | None = None       # name -> original client entry (movable)
    kept: list[tuple[str, str]] | None = None  # (name, why it stays outside)
    repair: bool = False            # the wired gatehouse binary is gone
    rules: list[str] | None = None  # built-in rules whose pattern has a known fix

    @property
    def work(self) -> bool:
        return bool(self.repair or self.route or self.rules)


def upkeep(home: Path, env) -> list[Upkeep]:
    from gatehouse.tollbooth.onboard import _classify_entries
    from gatehouse.tollbooth.starter import outdated_rules

    out = []
    for w in wiring(home, env):
        if not (w.wired and w.config):
            continue
        client = next(c for c in detect_clients(home, env) if c.name == w.client)
        item = Upkeep(w.client, client.path, w.config, w.kind,
                      repair=bool(w.problem and "binary it runs" in w.problem))
        if w.kind == "gateway":
            try:
                entries = json.loads(client.path.read_text(encoding="utf-8")).get("mcpServers")
            except (OSError, ValueError, AttributeError):
                entries = None
            if isinstance(entries, dict):
                movable, kept = _classify_entries(entries)
                item.route = {n: entries[n] for n in movable}
                item.kept = [(n, why) for n, why in kept if why != "disabled"]
        item.rules = outdated_rules(w.config) or None
        if item.work or item.kept:
            out.append(item)
    return out


def render_upkeep(items: list[Upkeep], home: Path) -> str:
    lines = []
    for u in items:
        name = CLIENT_NAMES.get(u.client, u.client)
        if u.repair:
            lines.append(f"{u.client}: repair — the gatehouse program it was wired to has moved; "
                         f"point it at this one\n"
                         f"  modify  {_shown(u.path, home)}  (backed up first)")
        if u.route:
            lines.append(f"{u.client}: {len(u.route)} MCP server(s) added since setup run outside "
                         f"the firewall — move them behind the gateway: {', '.join(u.route)}\n"
                         f"  modify  {_shown(u.config, home)}\n"
                         f"  modify  {_shown(u.path, home)}  (backed up first)")
        for server, why in u.kept or []:
            lines.append(f"{u.client}: {server} stays outside the firewall — {why} "
                         f"({name} config)")
        if u.rules:
            lines.append(f"{u.client}: update built-in rule(s) {', '.join(u.rules)} to the fixed "
                         "version (it could match a flag from the next command in a chain)\n"
                         f"  modify  {_shown(u.config, home)}  (only those patterns)")
    return "\n".join(lines) + ("\n" if lines else "")


_SERVERS_LINE = re.compile(r"(?m)^servers:[ \t]*(\{\})?[ \t]*$")


def _merge_into_firewall_config(config: Path, entries: dict) -> None:
    """Add servers to an existing firewall config without touching anything else in it (the
    user's own rules and comments stay); validated before it replaces the file."""
    from gatehouse.tollbooth.config import load_config
    from gatehouse.tollbooth.onboard import _classify_entries
    from gatehouse.tollbooth.starter import _servers_block

    original = config.read_text(encoding="utf-8")
    present = set(load_config(config).servers)
    servers, _ = _classify_entries({n: e for n, e in entries.items() if n not in present})
    if not servers:
        return
    block = _servers_block(servers).split("\n", 1)[1]  # entries, already indented
    match = _SERVERS_LINE.search(original)
    if match is None:
        raise ValueError(f"cannot find the servers: section in {config}")
    updated = original[:match.start()] + "servers:\n" + block + original[match.end() + 1:]
    fd, tmp = tempfile.mkstemp(dir=config.parent, prefix=f".{config.name}.", suffix=".yaml")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(updated)
    try:
        if set(load_config(tmp).servers) != present | set(servers):
            raise ValueError("merged config does not list the expected servers")
    except Exception:
        os.unlink(tmp)
        raise
    os.chmod(tmp, config.stat().st_mode & 0o777)
    os.replace(tmp, config)


def apply_upkeep(items: list[Upkeep], home: Path, env, binary: str) -> list[str]:
    from gatehouse.tollbooth.onboard import (
        _add_hooks,
        _remove_hooks,
        backup,
        write_json_atomic,
    )

    gdir = config_dir(home, env)
    done = []
    for u in items:
        if u.rules:
            import shutil

            from gatehouse.tollbooth.starter import upgrade_rules

            gdir.joinpath("backups").mkdir(parents=True, exist_ok=True, mode=0o700)
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            shutil.copy2(u.config, gdir / "backups" / f"{u.config.stem}-{stamp}.yaml")
            updated = upgrade_rules(u.config, u.rules)
            if updated:
                done.append(f"{u.client}: updated built-in rule(s) {', '.join(updated)}")
        if not (u.repair or u.route):
            continue
        backup(u.path, f"upkeep.{u.client}", gdir / "backups")
        if u.repair and u.kind == "hooks":
            write_json_atomic(u.path, lambda d, c=u.config: _add_hooks(_remove_hooks(d, gdir),
                                                                      binary, c))
        elif u.repair:
            def repoint(d: dict) -> dict:
                servers = dict(d.get("mcpServers") or {})
                servers[GATEWAY_KEY] = {**servers[GATEWAY_KEY], "command": binary}
                return {**d, "mcpServers": servers}
            write_json_atomic(u.path, repoint)
        if u.repair:
            done.append(f"{u.client}: repaired — wired to {binary}")
        if u.route:
            _merge_into_firewall_config(u.config, u.route)
            sidecar = gdir / ROUTED_LATER / f"{u.client}.json"
            try:
                earlier = json.loads(sidecar.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                earlier = {}
            _write_private(sidecar, json.dumps({**earlier, **u.route}))

            moved = frozenset(u.route)

            def unroute(d: dict, names: frozenset = moved) -> dict:
                servers = {k: v for k, v in (d.get("mcpServers") or {}).items() if k not in names}
                return {**d, "mcpServers": servers}
            write_json_atomic(u.path, unroute)
            done.append(f"{u.client}: now behind the gateway: {', '.join(u.route)}")
    return done


def restore_routed_later(home: Path, env, only: str | None) -> list[str]:
    """Uninstall restores what setup moved at first; this puts back servers moved later."""
    from gatehouse.tollbooth.onboard import _load_existing, with_current_values, write_json_atomic

    gdir = config_dir(home, env)
    done = []
    for client in detect_clients(home, env):
        sidecar = gdir / ROUTED_LATER / f"{client.name}.json"
        if (only and client.name != only) or not sidecar.exists():
            continue
        loaded = json.loads(sidecar.read_text(encoding="utf-8"))
        # The sidecar is a file on disk, not trusted structure: skip what is not an entry.
        entries = {k: v for k, v in loaded.items() if isinstance(v, dict)} if isinstance(
            loaded, dict) else {}
        config, _ = _load_existing(gdir / f"{client.name}.yaml", home)
        updated = []
        if config is not None:
            for name, entry in entries.items():
                entries[name], changed = with_current_values(entry, config.servers.get(name))
                if changed:
                    updated.append(f"{name} ({', '.join(changed)})")

        def put_back(d: dict, entries=entries) -> dict:
            servers = dict(d.get("mcpServers") or {})
            for name, entry in entries.items():
                servers.setdefault(name, entry)  # a server the user re-added wins
            return {**d, "mcpServers": servers}
        write_json_atomic(client.path, put_back)
        sidecar.unlink()
        note = ("; with current values from the gateway config for " + ", ".join(updated)
                if updated else "")
        done.append(f"{client.name}: restored {', '.join(entries)}{note}")
    return done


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
            if state.problem and "binary it runs" not in state.problem:
                # The config does not load — but if the hook is running on its last good copy
                # the agent IS still protected; status reports that as a health warning (R49).
                from gatehouse.tollbooth.config import config_health

                with contextlib.suppress(Exception):
                    if config_health(Path(path))[0] == "using-last-good":
                        state.problem = None
            if client.kind == "hooks" and state.problem is None:
                state.problem = hooks_disabled(home, env, Path.cwd())
        out.append(state)
    return out


def _mode_of(path: Path) -> str:
    """The mode the firewall is actually running in — from the last good copy when the
    config itself no longer loads (R49)."""
    from gatehouse.tollbooth.config import load_config_or_last_good

    try:
        config, _problem = load_config_or_last_good(path)
        return config.mode
    except Exception:  # noqa: BLE001 — status reports, never crashes
        return "unknown (the config does not load)"


def _health_line(path: Path, home: Path) -> str | None:
    """A status line when the firewall config is not simply fine (R49), else None."""
    from gatehouse.tollbooth.config import config_health

    try:
        health, why = config_health(path)
    except Exception:  # noqa: BLE001
        return None
    shown = _shown(path, home)
    if health == "using-last-good":
        return (f"!! {shown} does not load ({why}); gatehouse is using the last version that "
                f"did. Fix it, then check with `gatehouse gateway validate -c {shown}`.")
    if health == "broken":
        return (f"!! {shown} does not load ({why}) and there is no earlier good copy — "
                "in enforce mode every tool call is blocked until it is fixed. Check with "
                f"`gatehouse gateway validate -c {shown}`.")
    return None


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

    def having(*outcomes: str) -> list[str]:
        return sorted(k for k, r in relevant.items()
                      if r.get("outcome", r.get("verdict")) in outcomes)

    failed, changed, unchecked = having("fail"), having("changed"), having("error")
    kept = having("kept")
    unvetted = sorted(current - set(results))
    trouble = failed or changed or unchecked or unvetted
    lines = [f"Vet: last scan {scanned_at}, {len(relevant)} of {len(current)} server(s) "
             + ("— attention needed" if trouble else "— all passed")]
    if failed:
        lines.append(f"  !! failed vetting: {', '.join(failed)} — consider removing; details: "
                     "`gatehouse scan --all`")
    if changed:
        lines.append(f"  !! changed since vetted: {', '.join(changed)} — review with "
                     "`gatehouse verify --all`, then accept or remove")
    if unchecked:
        lines.append(f"  !! could not be checked: {', '.join(unchecked)} — see "
                     "`gatehouse scan --all` for why")
    if unvetted:
        lines.append(f"  !! not vetted yet: {', '.join(unvetted)} — run `gatehouse scan --all`")
    if kept:
        lines.append(f"  kept on purpose despite failing vetting: {', '.join(kept)}")
    return lines, not trouble


def cmd_status(_args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.onboard import show

    home, env = Path.home(), os.environ
    states = wiring(home, env)
    chores = upkeep(home, env)
    print(f"gatehouse {__version__} — config in {show(config_dir(home, env), home)}\n")
    if not states:
        print("No supported agent found (Claude Code, Claude Desktop, Cursor).")
        return 1
    healthy = True
    servers_by_client: dict[str, int] = {}
    for server in discover_servers(home, env).servers:
        servers_by_client[server.client] = servers_by_client.get(server.client, 0) + 1
    for s in states:
        if not s.wired and s.kind == "gateway" and not servers_by_client.get(s.client):
            # Live trial: "NOT PROTECTED — run setup" for an app with no MCP servers sent the
            # user to a setup that skips it. Nothing to protect is not a problem.
            print(f"  {s.client:<15} no MCP servers — nothing to protect")
            continue
        if not s.wired:
            healthy = False
            print(f"  {s.client:<15} NOT PROTECTED — run `gatehouse setup`")
            continue
        mode = _mode_of(s.config)
        how = "hooks: read guard + firewall" if s.kind == "hooks" else "MCP gateway: firewall"
        if s.problem or mode not in ("observe", "enforce"):
            healthy = False
            from gatehouse.tollbooth.config import config_health

            try:
                broken = config_health(s.config)[0] == "broken"
            except Exception:  # noqa: BLE001
                broken = False
            if broken and s.kind == "hooks":
                # Fails closed: not "unprotected" — every tool call is being blocked (U9).
                print(f"  {s.client:<15} BLOCKING EVERY TOOL CALL — {_shown(s.config, home)} "
                      f"does not load and there is no earlier good copy.\n"
                      f"  {'':<15} Fix it (check with `gatehouse gateway validate -c "
                      f"{_shown(s.config, home)}`), or run `gatehouse uninstall`.")
                continue
            why = s.problem or "firewall config does not load"
            print(f"  {s.client:<15} NOT PROTECTED — {why}")
            continue
        outside = next((u for u in chores if u.client == s.client), None)
        if outside and (outside.route or outside.kept):
            healthy = False
            names = ", ".join([*(outside.route or {}), *(n for n, _ in outside.kept or [])])
            print(f"  {s.client:<15} PARTLY protected ({how}), mode: {mode}\n"
                  f"  {'':<15} !! {names} "
                  f"{'runs' if len(names.split(', ')) == 1 else 'run'} outside the firewall — "
                  + ("run `gatehouse setup`" if outside.route else "see `gatehouse setup`"))
            continue
        print(f"  {s.client:<15} protected ({how}), mode: {mode}")
        if outside and outside.rules:
            healthy = False
            print(f"  {'':<15} !! built-in rule(s) {', '.join(outside.rules)} have a fixed "
                  "version — run `gatehouse setup` to update them")
        health = _health_line(s.config, home)
        if health:
            healthy = False
            print(f"  {'':<15} {health}")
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
        except Exception:  # noqa: BLE001 — report, change nothing
            failed.append(f"{s.client}: {_shown(s.config, home)} does not load — "
                          f"check it with `gatehouse gateway validate -c {_shown(s.config, home)}`")
            os.unlink(tmp)
            continue
        staged.append((s, tmp))
    # Switch every config that loads: one broken file must not stop the user from dropping back
    # to observe mode everywhere else (UX re-check N5). Each switch is still atomic.
    for s, tmp in staged:
        if tmp is None:
            print(f"  {s.client}: already {args.mode}")
            continue
        os.chmod(tmp, s.config.stat().st_mode & 0o777)
        os.replace(tmp, s.config)
        print(f"  {s.client}: {args.mode}")
    for line in failed:
        print(f"  {line} — its mode was not changed", file=sys.stderr)
    if args.mode == "enforce" and len(failed) < len(wired):
        print("Enforce mode: policy denials block calls and secrets are redacted. "
              "Switch back any time with `gatehouse mode observe`.")
    return 1 if failed else 0


# -- scan / verify --all --------------------------------------------------------------------


def _servers_to_check(home: Path, env) -> list[DiscoveredServer]:
    found = discover_servers(home, env)
    for problem in found.problems:
        print(f"gatehouse: {problem}", file=sys.stderr)
    return [s for s in found.servers if not s.disabled]


def cmd_scan_all(args: argparse.Namespace) -> int:
    home, env = Path.home(), os.environ
    servers = _servers_to_check(home, env)
    accept = args.accept_changes or False
    if isinstance(accept, list):
        unknown = sorted(set(accept) - {sv.key for sv in servers})
        if unknown:
            print(f"gatehouse: no such server: {', '.join(unknown)} — names look like "
                  "cursor/notes; see `gatehouse status`.", file=sys.stderr)
            return 2
    unknown_keep = sorted(set(args.keep or []) - {sv.key for sv in servers})
    if unknown_keep:
        print(f"gatehouse: no such server: {', '.join(unknown_keep)}", file=sys.stderr)
        return 2
    results = assess(servers, home, env, record=True, accept_changes=accept, keep=args.keep)
    print(render_vet(results), end="")
    for r in results:
        if r.detail.endswith("change accepted as the new baseline"):
            print(f"Accepted: {r.key} — its current definitions are now the baseline.")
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
            print(f"  {'CHANGED':<10} {r.key} — changed since it was vetted:")
            for line in r.before_after or [", ".join(r.changed or [])]:
                print(f"  {'':<12}{line}")
        elif r.status != "scanned":
            print(f"  {'UNCHECKED':<10} {r.key} — could not be checked: {r.detail}")
        else:
            print(f"  {'unchanged':<10} {r.key}")
    _, _, last_path = _vet_paths(home, env)
    try:
        last = {r["key"]: r for r in json.loads(last_path.read_text())["results"]}
    except (OSError, ValueError, KeyError, TypeError):
        last = {}
    never_checked = []
    for key in unvetted:
        if last.get(key, {}).get("status") == "error":
            # Vetted before, but it could not be started — `scan --all` cannot fix that.
            print(f"  {'UNCHECKED':<10} {key} — could not be checked at its last scan: "
                  f"{last[key].get('detail', '')}")
        else:
            never_checked.append(key)
            print(f"  {'NEW':<10} {key} — not vetted yet")
    unvetted = never_checked
    changed = sum(r.outcome == "changed" for r in results)
    errors = sum(r.status != "scanned" for r in results)
    if changed or errors or unvetted:
        parts = [f"{changed} changed"] if changed else []
        parts += [f"{errors} could not be checked"] if errors else []
        parts += [f"{len(unvetted)} not vetted yet"] if unvetted else []
        print(f"Needs attention: {', '.join(parts)}.")
        if changed:
            print("Review the change; if you trust it: `gatehouse scan --all --accept-changes "
                  "<server>`. If not, remove the server.")
        if unvetted:
            print("Vet new servers with `gatehouse scan --all`.")
        return 2
    print(f"All {len(results)} vetted server(s) are unchanged.")
    return 0


# -- argv -----------------------------------------------------------------------------------


HELP = {
    "setup": ("Protect the AI agents on this machine: Claude Code (hooks), Claude Desktop and "
              "Cursor (MCP gateway). Shows a plan first; vets each MCP server before routing it; "
              "everything starts in observe mode.",
              "examples:\n  gatehouse setup              show the plan, ask, then apply\n"
              "  gatehouse setup --dry-run    only show the plan (starts nothing)\n"
              "  gatehouse setup --client cursor --yes"),
    "uninstall": ("Remove everything setup added and restore your agents' configs. Keeps your "
                  "firewall configs and audit log.", "examples:\n  gatehouse uninstall"),
    "status": ("One screen: is each agent protected, in which mode, the last vet results, and "
               "whether the audit log is intact. Exits 1 when something needs attention.", None),
    "mode": ("Switch every protected agent between observe (log what would be blocked) and "
             "enforce (block it). Takes effect on the next tool call; restart Claude Desktop "
             "or Cursor for their gateway.",
             "examples:\n  gatehouse mode enforce\n  gatehouse mode observe"),
    "allow": ("Let agents read these files or folders without the read guard stepping in "
              "(added to the read guard's allow list). Only you can run this — agents are "
              "blocked from it. Use it for test fixtures, or for a file gatehouse blocked "
              "because Claude Code was in a mode where it cannot ask you.",
              "examples:\n  gatehouse allow ~/code/myapp/tests/fixtures\n"
              "  gatehouse allow ./customers.sample.csv\n  gatehouse allow --list"),
}


def cmd_allow(args: argparse.Namespace) -> int:
    """Add paths to `[read_guard] allow` in the read-guard policy, keeping the rest of the file
    (comments included) as it is."""
    import tomllib

    from gatehouse.dlpguard.core.config import config_dir as dlp_config_dir

    policy = dlp_config_dir() / "dlp-policy.toml"
    text = policy.read_text(encoding="utf-8") if policy.exists() else ""
    try:
        current = tomllib.loads(text).get("read_guard", {}).get("allow", []) if text else []
    except tomllib.TOMLDecodeError as exc:
        print(f"gatehouse: {_shown(policy, Path.home())} is not valid TOML ({exc}); fix it "
              "first.", file=sys.stderr)
        return 1
    if args.list:
        print("\n".join(current) if current else "Nothing on the allow list.")
        return 0
    if not args.paths:
        print("gatehouse allow: name at least one file or folder (or --list).",
              file=sys.stderr)
        return 2
    added = []
    for raw in args.paths:
        path = Path(raw).expanduser().resolve()
        if not path.exists():
            print(f"gatehouse: no such file or folder: {raw}", file=sys.stderr)
            return 2
        pattern = str(path) + ("/**" if path.is_dir() else "")
        if pattern not in current and pattern not in added:
            added.append(pattern)
    if not added:
        print("Already on the allow list.")
        return 0
    items = ", ".join(json.dumps(p) for p in [*current, *added])
    allow_line = re.compile(r"(?ms)^(\[read_guard\][^\[]*?^allow\s*=\s*)\[.*?\]")
    if allow_line.search(text):
        updated = allow_line.sub(lambda m: m.group(1) + f"[{items}]", text, count=1)
    elif re.search(r"(?m)^\[read_guard\]\s*$", text):
        updated = re.sub(r"(?m)^\[read_guard\]\s*$", f"[read_guard]\nallow = [{items}]", text,
                         count=1)
    else:
        updated = text + ("\n" if text and not text.endswith("\n") else "") + \
            f"\n[read_guard]\nallow = [{items}]\n"
    if tomllib.loads(updated).get("read_guard", {}).get("allow") != [*current, *added]:
        print("gatehouse: could not update the allow list safely; nothing changed.",
              file=sys.stderr)
        return 1
    _write_private(policy, updated)
    for pattern in added:
        print(f"Allowed: {_shown(Path(pattern.removesuffix('/**')), Path.home())}"
              + (" (and everything in it)" if pattern.endswith("/**") else ""))
    print("The read guard no longer steps in for these. Undo by removing them from "
          f"{_shown(policy, Path.home())}.")
    return 0


def _parser(verb: str) -> argparse.ArgumentParser:
    description, epilog = HELP[verb]
    import textwrap

    parser = argparse.ArgumentParser(prog=f"gatehouse {verb}",
                                     description=textwrap.fill(description, 79),
                                     epilog=epilog,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    if verb in ("setup", "uninstall"):
        parser.add_argument("--client", choices=["claude-code", "claude-desktop", "cursor"],
                            help="Only this agent (default: every agent found)")
        consent = parser.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true", help="Apply without asking")
        consent.add_argument("--dry-run", action="store_true",
                             help="Only show the plan" + (" (starts no server)"
                                                          if verb == "setup" else ""))
    if verb == "setup":
        parser.add_argument("--skip-scan", action="store_true",
                            help="Do not vet MCP servers before routing them")
    if verb == "mode":
        parser.add_argument("mode", choices=["observe", "enforce"])
    if verb == "allow":
        parser.add_argument("paths", nargs="*", metavar="PATH", help="File or folder to allow")
        parser.add_argument("--list", action="store_true", help="Show the allow list")
    return parser


COMMANDS = {"setup": cmd_setup, "uninstall": cmd_uninstall, "status": cmd_status,
            "mode": cmd_mode, "allow": cmd_allow}


def main(verb: str, argv: list[str]) -> int:
    args = _parser(verb).parse_args(argv)
    return COMMANDS[verb](args)


def scan_all(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gatehouse scan --all",
        description="Vet every MCP server of every detected agent. Starts each server "
                    "(sandboxed on macOS). A server that changed since it was vetted keeps "
                    "its old baseline until you accept the change.",
        epilog="examples:\n  gatehouse scan --all\n"
               "  gatehouse scan --all --accept-changes cursor/notes\n"
               "  gatehouse scan --all --accept-changes      accept every change",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--accept-changes", nargs="*", metavar="SERVER", default=None,
                        help="Make the current definitions the new baseline — for the named "
                             "servers (agent/name, as shown), or for every changed server")
    parser.add_argument("--keep", nargs="+", metavar="SERVER", default=None,
                        help="You reviewed these failed servers and keep them: stop flagging "
                             "them until their definitions change")
    parser.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.accept_changes == []:
        args.accept_changes = True
    return cmd_scan_all(args)


def verify_all(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gatehouse verify --all",
        description="Check whether any vetted server has changed since it was vetted "
                    "(a rug-pull). Changes nothing.")
    parser.add_argument("--quiet", action="store_true", help=argparse.SUPPRESS)
    return cmd_verify_all(parser.parse_args(argv))
