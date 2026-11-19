"""The vetter's command line: `gatehouse scan` and `gatehouse verify`."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import sys
from pathlib import Path

from gatehouse.frisk import __version__
from gatehouse.frisk.connector import (
    NOT_FOUND,
    PROTOCOL,
    ConnectorError,
    RemoteTarget,
    StdioTarget,
    Target,
    enumerate_target,
)
from gatehouse.frisk.core.baseline import (
    Baseline,
    BaselineError,
    apply_baseline,
    load_baseline,
    render_baseline,
)
from gatehouse.frisk.core.clientconfig import ConfigError, ConfiguredServer, parse_client_config
from gatehouse.frisk.core.detectors import ALL_DETECTORS
from gatehouse.frisk.core.engine import run_detectors
from gatehouse.frisk.core.models import Finding, Inventory, Severity
from gatehouse.frisk.core.multi import (
    DISABLED,
    ERROR,
    VERIFY_DRIFT,
    VERIFY_OK,
    VERIFY_UNLOCKED,
    ServerScan,
    ServerVerify,
    config_line_of,
    render_multi_human,
    render_multi_json,
    render_verify_human,
    sarif_config_path,
)
from gatehouse.frisk.core.report import render_human, render_json
from gatehouse.frisk.core.sanitize import c0_escape
from gatehouse.frisk.core.sarif import render_multi_sarif, render_sarif
from gatehouse.frisk.core.score import Assessment, assess, exit_code, parse_fail_on
from gatehouse.frisk.lockfile import (
    LockError,
    LockTarget,
    diff_lock,
    lock_name,
    lock_target,
    read_config_lock,
    read_lock,
    read_lock_target,
    render_diff,
    write_config_lock,
    write_lock,
)
from gatehouse.frisk.sandbox import SandboxOptions, inspect_decoys, prepare_stdio, scan_for_canary

DEFAULT_LOCK = "gatehouse.lock"
LEGACY_LOCK = "frisk.lock"  # the default name before the rename; still read by verify
DEFAULT_AUTH_ENV = "GATEHOUSE_AUTH_TOKEN"
LEGACY_AUTH_ENV = "FRISK_AUTH_TOKEN"  # still honoured when the new name is unset
DEFAULT_TIMEOUT = 30.0
EXIT_OPERATIONAL_ERROR = 2

log = logging.getLogger(__name__)

SCAN_EPILOG = """\
examples:
  gatehouse scan npx -y @modelcontextprotocol/server-filesystem ~/notes
      check one server before you add it to an agent
  gatehouse scan https://mcp.example.com/mcp
      check a remote server (set GATEHOUSE_AUTH_TOKEN if it needs a token)
  gatehouse scan --all
      check every server of every agent on this machine; add --accept-changes
      (optionally followed by server names) to accept servers that changed
      since the last scan

Options go BEFORE the server command; everything after it is passed to the server.
"""

VERIFY_EPILOG = """\
examples:
  gatehouse verify npx -y @modelcontextprotocol/server-filesystem ~/notes
      has this server changed since `gatehouse scan` wrote gatehouse.lock?
  gatehouse verify --lock notes.lock https://mcp.example.com/mcp
      the same, against a lockfile you named at scan time
  gatehouse verify --all
      check every server of every agent against what was last accepted

Exit code 0 means nothing changed; 2 means something changed or could not be checked.
"""


def build_parser(prog: str = "gatehouse") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Vet a third-party MCP server before you trust it.",
    )
    parser.add_argument("--version", action="version", version=f"gatehouse {__version__}")
    sub = parser.add_subparsers(dest="command")

    for name, help_text, epilog in (
        (
            "scan",
            "start an MCP server in a sandbox, read what it tells your AI, and rate the risk",
            SCAN_EPILOG,
        ),
        (
            "verify",
            "check whether a server changed since it was scanned (compares with the lockfile)",
            VERIFY_EPILOG,
        ),
    ):
        p = sub.add_parser(
            name,
            help=help_text,
            description=help_text[0].upper() + help_text[1:] + ".",
            epilog=epilog,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        p.add_argument(
            "target",
            nargs="?",
            help="stdio command, or an http(s):// URL for a remote server",
        )
        p.add_argument(
            "args",
            nargs=argparse.REMAINDER,
            help="arguments passed to the stdio command (after the command name)",
        )
        p.add_argument(
            "--no-sandbox",
            action="store_true",
            help=(
                "run the server without the macOS sandbox, so it can use the network and "
                "read your files — only for a server you already trust"
            ),
        )
        p.add_argument(
            "--transport",
            choices=["auto", "http", "sse"],
            default="auto",
            help="remote transport (default: auto)",
        )
        p.add_argument(
            "--auth-env",
            default=None,
            help=(
                "environment variable holding the access token for a remote server "
                f"(default: {DEFAULT_AUTH_ENV})"
            ),
        )
        p.add_argument(
            "--timeout",
            type=float,
            default=DEFAULT_TIMEOUT,
            help=f"seconds to wait for the server before giving up (default: {DEFAULT_TIMEOUT:g})",
        )
        p.add_argument(
            "--lock", default=None, help=f"lockfile path (default: {DEFAULT_LOCK})"
        )

        p.add_argument(
            "--quiet",
            action="store_true",
            help="suppress warnings on stderr; the report and exit code are unchanged",
        )
        p.add_argument(
            "--config",
            metavar="PATH",
            help=(
                f"{name} every server declared in an MCP client config "
                "(claude_desktop_config.json / .mcp.json) instead of a single target; "
                "--lock is then one per-server lockfile for the whole config"
            ),
        )

    scan = sub.choices["scan"]
    scan.add_argument("--format", choices=["human", "json", "sarif"], default="human")
    scan.add_argument("--no-lock", action="store_true", help="do not write a lockfile")
    scan.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        default="high",
        help=(
            "lowest severity that exits 2 (default: high). Moves the exit code only — "
            "every finding is still reported"
        ),
    )
    scan.add_argument(
        "--baseline",
        metavar="PATH",
        help="accepted-finding baseline; matching findings are reported but do not gate",
    )
    scan.add_argument(
        "--write-baseline",
        metavar="PATH",
        help="record this scan's findings as an accepted baseline, then exit 0",
    )

    return parser


class UsageError(Exception):
    """The command line is not what the user meant. Loud, with the fix in the message."""


def _known_option_strings(parser: argparse.ArgumentParser) -> set[str]:
    """Every option string the vetter itself defines, subcommands included.

    Derived from the parser rather than listed, so adding a flag cannot leave the check
    behind (Pattern 26). The top-level parser only owns ``-h``; the real flags live on the
    subparsers, which hang off the subparsers action's ``choices``.
    """
    options: set[str] = set()
    stack = [parser]
    while stack:
        current = stack.pop()
        for action in current._actions:  # noqa: SLF001 — argparse exposes no public accessor
            options.update(action.option_strings)
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict):
                stack.extend(
                    p for p in choices.values() if isinstance(p, argparse.ArgumentParser)
                )
    return options


def _reject_swallowed_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Refuse our own flags when they appear AFTER the target (R6 applied to argv).

    `args.args` is `argparse.REMAINDER`, so everything after the target goes to the child.
    That is what lets `gatehouse scan npx -y pkg --verbose` work, but it also meant
    `gatehouse scan srv --format json` silently produced a HUMAN report: a CI job parsing
    that output gets prose and no error. Anything that looks like one of ours is a mistake
    worth stopping for.

    `--` is the escape hatch, with the usual meaning: everything after it is the child's,
    even if it collides with one of our flags.
    """
    passthrough = args.args.index("--") if "--" in args.args else len(args.args)
    ours = _known_option_strings(parser)
    for stray in (a for a in args.args[:passthrough] if a.split("=", 1)[0] in ours):
        raise UsageError(
            f"{stray!r} came after the server command, so it would be passed to the "
            f"server instead of gatehouse. Put gatehouse's options BEFORE it: "
            f"gatehouse {args.command} {stray} … <target> [server args]. "
            f"If {stray!r} really is meant for the server, put it after a bare --."
        )


def _auth_token(args: argparse.Namespace) -> tuple[str | None, str | None]:
    """(variable name, token) for a remote server, or (None, None).

    With no --auth-env the new default is read first and the pre-rename name second, so a
    setup that exports the old one keeps working. An explicit --auth-env means exactly that
    variable. `auth_env == ""` is how --config mode says "send nothing".
    """
    if args.auth_env is not None:
        names: tuple[str, ...] = (args.auth_env,) if args.auth_env else ()
    else:
        names = (DEFAULT_AUTH_ENV, LEGACY_AUTH_ENV)
    for name in names:
        if os.environ.get(name):
            return name, os.environ[name]
    return None, None


def _stdio_args(args: argparse.Namespace) -> list[str]:
    return [a for a in args.args if a != "--"]


def _lock_target(args: argparse.Namespace) -> LockTarget:
    """Which server this run's lockfile is for: the URL, or the command and its arguments."""
    if args.target.startswith(("http://", "https://")):
        return lock_target(args.target)
    return lock_target(args.target, _stdio_args(args))


def _build_target(args: argparse.Namespace) -> Target:
    target = args.target
    if target.startswith(("http://", "https://")):
        auth_env, token = _auth_token(args)
        if token and target.startswith("http://"):
            _warn(
                args,
                f"sending the {auth_env} bearer token over plaintext http:// — it is "
                "readable by anything on the path. Use https:// unless this is a loopback "
                "address you control.",
            )
        return RemoteTarget(url=target, auth_token=token, transport=args.transport)
    stdio_args = _stdio_args(args)
    # env is empty for a hand-typed target: the sandbox layers a benign allowlist on top and
    # forces a fake HOME, so the untrusted server never inherits our own secrets (S3).
    # A --config entry is different — its `env` is exactly what the CLIENT would pass, so
    # withholding it would scan a server in a state it never actually runs in.
    declared = getattr(args, "declared_env", None) or {}
    return StdioTarget(command=target, args=stdio_args, env=declared, cwd=os.getcwd())


# Warnings and notes already printed in this run. A config with ten servers would otherwise
# repeat the same platform caveat ten times, which trains the reader to skip all of them.
_warned: set[str] = set()


def _warn(args: argparse.Namespace, message: str, *, label: str = "warning") -> None:
    """Warnings go to stderr unless `--quiet` (R35), each distinct one once per run.

    `--quiet` never touches stdout or the exit code: silencing the diagnosis of a degraded
    sandbox is a choice a piping caller can make, silencing the VERDICT is not.
    """
    line = f"{label}: {message}"
    if getattr(args, "quiet", False) or line in _warned:
        return
    _warned.add(line)
    print(line, file=sys.stderr)


def _note(args: argparse.Namespace, message: str) -> None:
    _warn(args, message, label="note")


def _why(exc: OSError) -> str:
    """The operating system's own words for a file error ("No such file or directory")."""
    return exc.strerror or "it could not be opened"


def _resolve_lock(args: argparse.Namespace) -> None:
    """Settle `args.lock` when --lock was not given.

    The default is gatehouse.lock. `verify` falls back to a frisk.lock left by an earlier
    version when there is no gatehouse.lock beside it, and says so; `scan` always writes
    the new name.
    """
    if args.lock is not None:
        return
    args.lock = DEFAULT_LOCK
    if (
        args.command == "verify"
        and not Path(DEFAULT_LOCK).exists()
        and Path(LEGACY_LOCK).exists()
    ):
        args.lock = LEGACY_LOCK
        _note(
            args,
            f"reading {LEGACY_LOCK} (the old default name); the next scan writes {DEFAULT_LOCK}",
        )


def _enumerate(args: argparse.Namespace) -> tuple[Inventory, list[Finding]]:
    """Sandbox (for stdio) then enumerate; returns the Inventory plus honeypot findings
    (R24). Raises ConnectorError on any failure (R6). Remote targets have no sandbox and
    therefore no honeypot — their findings list is always empty."""
    target = _build_target(args)
    if isinstance(target, StdioTarget):
        options = SandboxOptions(enabled=not args.no_sandbox, timeout_seconds=args.timeout)
        sandboxed = prepare_stdio(target, options)
        for warning in sandboxed.warnings:
            _warn(args, warning)
        if shutil.which(target.command, path=sandboxed.target.env.get("PATH")) is None:
            # The sandbox wrapper is what gets spawned, so a missing command would surface
            # as "the server exited". Say the true thing, and start nothing.
            _cleanup(sandboxed)
            raise ConnectorError(f"command not found: {c0_escape(target.command)}", NOT_FOUND)
        if target.env and sandboxed.mode != "seatbelt":
            # Only a --config entry has declared env. Names only — the values are the
            # user's live credentials and never reach a log line (S3).
            names = ", ".join(sorted(c0_escape(k) for k in target.env))
            label = c0_escape(getattr(args, "server_name", None) or target.command)
            _warn(
                args,
                f"server {label!r}: {len(target.env)} environment value(s) declared in the "
                f"config ({names}) are passed to it WITHOUT the macOS sandbox — nothing "
                "stops this server reading them and sending them over the network",
            )
        if sandboxed.decoys is not None and not sandboxed.decoys.atime_reliable:
            # Degraded, not disabled: tamper + canary-exfiltration detection still work.
            _warn(
                args,
                "filesystem does not update atime on read — honeypot decoy-read detection "
                "is degraded (tamper and exfiltration detection still active)",
            )
        try:
            inventory = enumerate_target(sandboxed.target, timeout=sandboxed.timeout_seconds)
            # Inspect decoys BEFORE the fake HOME is cleaned up, and only after the child
            # has exited (enumerate_target returns with the transport closed).
            honeypot_findings = inspect_decoys(sandboxed.decoys) + scan_for_canary(
                inventory, sandboxed.decoys
            )
            return inventory, honeypot_findings
        finally:
            _cleanup(sandboxed)
    return enumerate_target(target, timeout=args.timeout), []


def _cleanup(sandboxed) -> None:
    sandboxed.cleanup()


def _load_baseline(path: str) -> Baseline:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        # Fail loudly: a baseline that quietly reads as empty turns the gate off without
        # saying so, which is the worst outcome available here (R6).
        raise UsageError(f"cannot read baseline {path}: {_why(exc)}") from None
    return load_baseline(text)


def _target_args_for(args: argparse.Namespace, server: ConfiguredServer) -> argparse.Namespace:
    """A per-server copy of the parsed args, so one config entry scans exactly like a
    single target would — same sandbox, same timeout, same honeypot."""
    per = argparse.Namespace(**vars(args))
    per.target = server.url if server.is_remote else server.command
    per.args = list(server.args)
    per.declared_env = dict(server.env)
    per.server_name = server.name
    per.config = None
    # One bearer token is ONE server's credential. A config declares many servers, any of
    # which may be the malicious one under test, so the shared --auth-env token is never
    # forwarded here — it would hand server A's credential to server B.
    per.auth_env = ""
    return per


def _scan_config(args: argparse.Namespace) -> int:
    """Scan every server a client config declares (R36).

    One server failing to enumerate does NOT abort the others: the point of this mode is a
    picture of the whole setup, and a single broken entry must not hide the state of the
    rest. A failure is reported as a failed entry and gates the exit code (R6) — it is never
    quietly treated as clean.
    """
    try:
        text = Path(args.config).read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"cannot read config {args.config}: {_why(exc)}") from None
    servers = parse_client_config(text)
    auth_env, _token = _auth_token(args)
    if auth_env and any(x.is_remote for x in servers):
        _warn(
            args,
            f"{auth_env} is set but is not sent in --config mode: one token belongs to one "
            "server, and every server in the config would receive it. Remote servers are "
            "scanned unauthenticated; scan one with `gatehouse scan <url>` to use the token.",
        )
    # What goes INTO the document, which may be uploaded — never the raw path the user typed.
    published_path, in_workspace = sarif_config_path(args.config, os.getcwd())
    if args.format == "sarif" and not in_workspace:
        _warn(
            args,
            f"{args.config} is outside the working directory, so GitHub cannot resolve it "
            f"against your checkout — the annotation will not land on a line. Published as "
            f"{published_path!r} to keep the absolute path (and your username) out of the "
            "uploaded file. Point --config at a committed config for CI.",
        )

    baseline = _load_baseline(args.baseline) if args.baseline else None
    fail_on = parse_fail_on(args.fail_on)
    scans: list[ServerScan] = []
    collected: list[tuple[str, Finding]] = []
    lockable: list[tuple[str, Inventory]] = []
    worst = 0

    for server in servers:
        scan = ServerScan(name=server.name, config_line=config_line_of(text, server.name))
        scans.append(scan)
        if server.disabled:
            scan.status = DISABLED
            continue
        try:
            inventory, honeypot = _enumerate(_target_args_for(args, server))
        except ConnectorError as exc:
            scan.status = ERROR
            scan.error, scan.error_kind = str(exc), exc.kind
            worst = max(worst, EXIT_OPERATIONAL_ERROR)
            continue
        findings = run_detectors(inventory, ALL_DETECTORS) + honeypot
        collected.extend((server.name, f) for f in findings)
        if baseline is not None:
            # Scoped to THIS server: accepting a poisoned `search` on one entry must not
            # accept the identical finding on another, since they are two installations
            # fixed by uninstalling two different servers.
            split = apply_baseline(findings, baseline, server=server.name)
            scan.gating, scan.accepted, scan.stale = split.gating, split.accepted, split.stale
        else:
            scan.gating = findings
        scan.inventory = inventory
        lockable.append((server.name, inventory))
        scan.assessment = assess(scan.gating)
        worst = max(worst, exit_code(scan.assessment, fail_on))

    if args.write_baseline:
        _write_baseline(args, collected)
        return 0

    if args.format == "sarif":
        sys.stdout.write(render_multi_sarif(scans, published_path, fail_on=args.fail_on))
    elif args.format == "json":
        sys.stdout.write(render_multi_json(scans, args.config, fail_on=args.fail_on))
    else:
        sys.stdout.write(render_multi_human(scans, args.config, fail_on=args.fail_on))
    if not args.no_lock:
        # One lockfile, a section per server that enumerated (R14). A server that failed or
        # is disabled gets no section, so a later `verify --config` reports it as never
        # vetted instead of comparing it against nothing.
        try:
            write_config_lock(args.lock, lockable)
            if args.format == "human" and not args.quiet:
                print(
                    f"\nwrote lockfile: {args.lock} ({len(lockable)} of {len(servers)} "
                    "servers locked)",
                    file=sys.stderr,
                )
        except (OSError, LockError) as exc:
            reason = _why(exc) if isinstance(exc, OSError) else str(exc)
            _warn(args, f"could not write lockfile {args.lock}: {reason}")
    return worst


def _write_baseline(args: argparse.Namespace, findings) -> None:
    try:
        Path(args.write_baseline).write_text(render_baseline(findings), encoding="utf-8")
    except OSError as exc:
        raise UsageError(
            f"cannot write baseline {args.write_baseline}: {_why(exc)}"
        ) from None
    count = len(load_baseline(Path(args.write_baseline).read_text(encoding="utf-8")).keys)
    print(
        f"wrote baseline: {args.write_baseline} "
        f"({count} accepted finding{'' if count == 1 else 's'})",
        file=sys.stderr,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.config:
        if args.target:
            raise UsageError(
                "give either a target or --config, not both — --config already says which "
                "servers to scan"
            )
        return _scan_config(args)
    if not args.target:
        raise UsageError(
            "no target given: gatehouse scan <command-or-url>, or --config <path>, or --all "
            "for every server of every agent"
        )

    inventory, honeypot_findings = _enumerate(args)
    all_findings = run_detectors(inventory, ALL_DETECTORS) + honeypot_findings

    if args.write_baseline:
        # Writing a baseline is an explicit act of acceptance, so it reports what it accepted
        # and exits 0 rather than also gating on the very findings it just recorded.
        _write_baseline(args, all_findings)
        return 0

    baseline = _load_baseline(args.baseline) if args.baseline else None
    if baseline is not None:
        split = apply_baseline(all_findings, baseline)
        gating, accepted, stale = split.gating, split.accepted, split.stale
    else:
        gating, accepted, stale = all_findings, [], []

    assessment: Assessment = assess(gating)
    fail_on = parse_fail_on(args.fail_on)
    extra = {"location_path": args.lock} if args.format == "sarif" else {}
    renderer = {"json": render_json, "sarif": render_sarif}.get(args.format, render_human)
    sys.stdout.write(
        renderer(
            inventory,
            gating,
            assessment,
            accepted=accepted,
            stale=stale,
            fail_on=args.fail_on,
            **extra,
        )
    )
    if not args.no_lock:
        this = _lock_target(args)
        try:
            previous = read_lock_target(args.lock)
        except LockError:  # no lock yet, or not one of ours: nothing to say about it
            previous = None
        try:
            write_lock(args.lock, inventory, this)
            if args.format == "human" and not args.quiet:
                print(f"\nwrote lockfile: {args.lock}", file=sys.stderr)
            if previous is not None and previous != this:
                _note(
                    args,
                    f"{args.lock} held the baseline for a different server "
                    f"({previous.display}); it now holds this one. Use --lock <file> to "
                    "keep one lockfile per server.",
                )
        except OSError as exc:
            # The verdict is the primary output; a failed lockfile write is a warning, not a
            # crash — and must not mask the risk exit code.
            _warn(args, f"could not write lockfile {args.lock}: {_why(exc)}")
    return exit_code(assessment, fail_on)


def _honeypot_line(f: Finding) -> str:
    """One stderr line per honeypot finding. item_ref can embed a server-controlled tool
    name (canary-in-raw-bytes branch), so everything is C0-escaped before hitting the
    terminal (R15) — this is the only Finding sink outside the core renderers."""
    return f"honeypot: [{f.severity.name}] {c0_escape(f.item_ref)} — {c0_escape(f.message)}"


def _truncated_message(inventory: Inventory) -> str:
    """Why a verify cannot answer: an enumeration cut off at the page cap proves nothing about
    the definitions past it, so "no drift" would be a claim about items never fetched (R10)."""
    return (
        f"its list of {', '.join(inventory.truncated)} is too long to read in full, so it "
        "cannot be compared with the lockfile"
    )


def _verify_config(args: argparse.Namespace) -> int:
    """Check every server a client config declares against the per-server lock (R14).

    Exit contract is verify's own: 0 only when every enabled server was enumerated and
    matches; 2 for drift, for a server that could not be checked, and for a server the lock
    has never seen. The last is not started at all — verify exists to confirm what was
    vetted, and running an unvetted command to compare it against nothing confirms nothing.
    """
    try:
        text = Path(args.config).read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"cannot read config {args.config}: {_why(exc)}") from None
    servers = parse_client_config(text)
    locked = read_config_lock(args.lock)

    results: list[ServerVerify] = []
    honeypot_failed = False
    for server in servers:
        if server.disabled:
            results.append(ServerVerify(server.name, DISABLED))
            continue
        entries = locked.get(lock_name(server.name))
        if entries is None:
            results.append(ServerVerify(server.name, VERIFY_UNLOCKED))
            continue
        try:
            inventory, honeypot = _enumerate(_target_args_for(args, server))
            if inventory.truncated:
                raise ConnectorError(_truncated_message(inventory), PROTOCOL)
        except ConnectorError as exc:
            results.append(ServerVerify(server.name, ERROR, error=str(exc)))
            continue
        diff = diff_lock(entries, inventory)
        results.append(
            ServerVerify(
                server.name, VERIFY_DRIFT if diff.changed else VERIFY_OK, render_diff(diff)
            )
        )
        for f in honeypot:
            print(f"{c0_escape(server.name)}: {_honeypot_line(f)}", file=sys.stderr)
        honeypot_failed = honeypot_failed or any(f.severity >= Severity.HIGH for f in honeypot)

    enabled = {lock_name(s.name) for s in servers if not s.disabled}
    stale = [name for name in locked if name not in enabled]
    sys.stdout.write(render_verify_human(results, args.config, args.lock, stale))
    failed = honeypot_failed or any(r.failed for r in results)
    return EXIT_OPERATIONAL_ERROR if failed else 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.config:
        if args.target:
            raise UsageError(
                "give either a target or --config, not both — --config already says which "
                "servers to verify"
            )
        return _verify_config(args)
    if not args.target:
        raise UsageError(
            "no target given: gatehouse verify <command-or-url>, or --config <path>, or "
            "--all for every server of every agent"
        )
    locked = read_lock(args.lock)
    # Before anything is started: comparing this server with another server's baseline
    # would report every definition as changed, which is true of the file and no use at all.
    written_for, this = read_lock_target(args.lock), _lock_target(args)
    if written_for is not None and written_for != this:
        raise UsageError(
            f"{args.lock} was written for a different server ({written_for.display}), not "
            f"{this.display}. Run `gatehouse scan` on this server first, or point --lock at "
            "its own lockfile."
        )
    inventory, honeypot_findings = _enumerate(args)
    if inventory.truncated:
        raise ConnectorError(_truncated_message(inventory), PROTOCOL)
    diff = diff_lock(locked, inventory)
    sys.stdout.write(render_diff(diff))
    # A verify run that catches the server stealing decoy credentials must not exit 0,
    # even when the definitions themselves have not drifted (R24, R18). INFO-level
    # honeypot notes (e.g. an inspection error) are reported but do not gate.
    for f in honeypot_findings:
        print(_honeypot_line(f), file=sys.stderr)
    if any(f.severity >= Severity.HIGH for f in honeypot_findings):
        return EXIT_OPERATIONAL_ERROR
    return EXIT_OPERATIONAL_ERROR if diff.changed else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    _warned.clear()
    try:
        _reject_swallowed_options(parser, args)
        _resolve_lock(args)
        if args.command == "scan":
            return _cmd_scan(args)
        return _cmd_verify(args)
    except ConnectorError as exc:
        # Fail loud, never "clean": the reason, and a non-zero exit (R6).
        print(f"error: could not check this server — {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
    except (LockError, UsageError, BaselineError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
    except Exception as exc:  # noqa: BLE001 — last line of the CI contract, see below
        # An uncaught exception would exit 1, and 1 is the code for "warnings" (R18) — a
        # crash would read to CI as a soft pass. Nothing from the exception is printed:
        # its text and traceback can carry target bytes (Pattern 11). The type goes to the
        # debug log for whoever has to find the bug.
        log.debug("unexpected failure: %s", type(exc).__name__)
        print(
            "error: gatehouse hit an unexpected problem — the server was NOT checked; "
            "treat this as a failed scan, not a clean one",
            file=sys.stderr,
        )
        return EXIT_OPERATIONAL_ERROR


if __name__ == "__main__":
    sys.exit(main())
