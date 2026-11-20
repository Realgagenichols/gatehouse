"""tollbooth -- security gateway for AI agent tool traffic."""

import argparse
import json
import logging
import os
import sys
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from gatehouse.tollbooth.audit import (
    AuditError,
    AuditLogger,
    AuditUnreadable,
    audit_key_from_env,
    query_events,
    replay_session,
    verify_chain,
)
from gatehouse.tollbooth.config import (
    ConfigError,
    GatewayConfig,
    HttpUpstreamConfig,
    config_digest,
    default_audit_log,
    default_config_dir,
    display_path,
    emit_client_config,
    gateway_version,
    import_client_config,
    last_good_path,
    load_config,
    load_config_or_last_good,
    render_starter_yaml,
    shell_path,
)
from gatehouse.tollbooth.hook import emit_hooks_config, run_hook
from gatehouse.tollbooth.pipeline import Pipeline
from gatehouse.tollbooth.plugins import build_interceptors, load_plugins

# The MCP SDK (and anyio/httpx under it) is imported lazily, inside the
# commands that use it: `tollbooth hook` runs as a fresh process twice per
# Claude Code tool call and must not pay ~110 ms for an SDK it never touches
# (R20). Module-level imports here are restricted to the hook path's needs.
if TYPE_CHECKING:
    from gatehouse.tollbooth.proxy import Gateway

log = logging.getLogger(__name__)

DESCRIPTION = (
    "The gatehouse firewall: checks every tool call and result against your rules, "
    "masks secrets, and records what happened."
)


CONFIG_HELP = "Path to the firewall config (YAML)"
LOG_HELP = "Audit log to read (default: gatehouse's own, {})"

# `gatehouse gateway <command>`: what each one is for. One source for the
# parser's help and for `gateway_usage()`.
GATEWAY_COMMANDS = {
    "run": "Start the gateway: the MCP server your app talks to instead of its own servers",
    "validate": "Check that a firewall config loads, and summarize what it does",
    "emit-config": "Print the settings that point an app at the gateway, or Claude Code's hooks",
    "import": "Write a starter firewall config from an app's existing MCP server list",
    "auth": "Sign in to (or out of) a remote MCP server that uses OAuth",
}


def gateway_usage() -> str:
    """The `gatehouse gateway --help` text: every command with what it does."""
    width = max(len(name) for name in GATEWAY_COMMANDS)
    rows = "\n".join(f"  {name.ljust(width)}  {text}" for name, text in GATEWAY_COMMANDS.items())
    return (
        "usage: gatehouse gateway <command> [options]\n\n"
        "Run and manage the firewall for apps that use MCP servers (Claude Desktop, "
        "Cursor).\n`gatehouse setup` does all of this for you; these are the pieces.\n\n"
        f"{rows}\n\n"
        "Run `gatehouse gateway <command> --help` for a command's options.\n"
    )


def build_parser(prog: str = "gatehouse") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=DESCRIPTION)
    subparsers = parser.add_subparsers(dest="command", required=True)
    log_help = LOG_HELP.format(display_path(default_audit_log()))

    def command(parent, name: str, text: str, **kwargs) -> argparse.ArgumentParser:
        # The one-line summary doubles as the command's own --help description.
        return parent.add_parser(name, help=text, description=text, **kwargs)

    run_parser = command(subparsers, "run", GATEWAY_COMMANDS["run"])
    run_parser.add_argument("-c", "--config", required=True, help=CONFIG_HELP)

    validate_parser = command(subparsers, "validate", GATEWAY_COMMANDS["validate"])
    validate_parser.add_argument("-c", "--config", required=True, help=CONFIG_HELP)

    emit_parser = command(subparsers, "emit-config", GATEWAY_COMMANDS["emit-config"])
    emit_parser.add_argument("-c", "--config", required=True, help=CONFIG_HELP)
    emit_parser.add_argument(
        "--claude-hooks",
        action="store_true",
        help="Print the hooks block for Claude Code's settings.json instead",
    )

    hook_parser = command(
        subparsers, "hook", "Check one Claude Code tool call or result (run by Claude Code)"
    )
    hook_sub = hook_parser.add_subparsers(dest="hook_command", required=True)
    for kind, event_name in (("pre", "PreToolUse"), ("post", "PostToolUse")):
        kind_parser = command(hook_sub, kind, f"Handle a {event_name} event (JSON on stdin)")
        kind_parser.add_argument(
            "-c", "--config", required=True, help=CONFIG_HELP
        )

    import_parser = command(subparsers, "import", GATEWAY_COMMANDS["import"])
    import_parser.add_argument(
        "client_config", help="Path to mcp.json / claude_desktop_config.json"
    )
    import_parser.add_argument(
        "-o", "--output", default="gateway.yaml",
        help="Where to write the firewall config (default: gateway.yaml)",
    )

    audit_parser = command(
        subparsers, "audit", "Inspect the audit log: check it is intact, search it, replay it"
    )
    audit_sub = audit_parser.add_subparsers(dest="audit_command", required=True)

    verify_parser = command(
        audit_sub, "verify",
        "Check that nothing in the audit log was changed, removed or reordered "
        "(uses GATEHOUSE_AUDIT_KEY if set)",
    )
    verify_parser.add_argument("--log", help=log_help)

    query_parser = command(
        audit_sub, "query", "Search the audit log; matching events are printed one per line (JSON)"
    )
    query_parser.add_argument("--log", help=log_help)
    query_parser.add_argument(
        "--server", help="Exact server name (`claude` for Claude Code's own tools)"
    )
    query_parser.add_argument("--tool", help="Exact tool name, without the server prefix")
    query_parser.add_argument(
        "--decision", choices=["allow", "deny", "require-approval"]
    )
    query_parser.add_argument("--session", help="Session id")
    query_parser.add_argument(
        "--since", type=datetime.fromisoformat, metavar="ISO8601",
        help="Inclusive lower bound (naive = UTC)",
    )
    query_parser.add_argument(
        "--until", type=datetime.fromisoformat, metavar="ISO8601",
        help="Inclusive upper bound (naive = UTC)",
    )

    replay_parser = command(
        audit_sub, "replay", "Show one session's calls and results in order"
    )
    replay_parser.add_argument("session", help="Session id to replay")
    replay_parser.add_argument("--log", help=log_help)

    for name, help_text in (
        ("init", "Protect your installed agents: Claude Code, Claude Desktop, Cursor"),
        ("uninstall", "Undo `gatehouse setup` (keeps your configs and audit log)"),
    ):
        onboard_parser = command(subparsers, name, help_text)
        onboard_parser.add_argument(
            "--client", choices=["claude-code", "claude-desktop", "cursor"],
            help="Only this client",
        )
        consent = onboard_parser.add_mutually_exclusive_group()
        consent.add_argument("--yes", action="store_true", help="Apply without asking")
        consent.add_argument("--dry-run", action="store_true", help="Only show the plan")

    report_parser = command(
        subparsers, "report",
        "Summarize what gatehouse saw: what it stopped, asked about, or would have stopped",
    )
    source = report_parser.add_mutually_exclusive_group()
    source.add_argument("--log", help=log_help)
    source.add_argument("-c", "--config", help="Report on the audit log this firewall config uses")
    report_parser.add_argument("--json", action="store_true", help="Emit one JSON object")

    auth_parser = command(subparsers, "auth", GATEWAY_COMMANDS["auth"])
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True)

    login_parser = command(
        auth_sub, "login", "Sign in to a remote MCP server in your browser"
    )
    login_parser.add_argument("server", help="Server name declared in the config")
    login_parser.add_argument("-c", "--config", required=True, help=CONFIG_HELP)

    status_parser = command(
        auth_sub, "status", "Show which remote servers are signed in (never the tokens)"
    )
    status_parser.add_argument("-c", "--config", required=True, help=CONFIG_HELP)

    logout_parser = command(auth_sub, "logout", "Delete the saved sign-in for a server")
    logout_parser.add_argument("server", help="Server name")

    return parser


def build_gateway(
    config: GatewayConfig,
    audit_stream: TextIO,
    *,
    audit_key: bytes | None = None,
    audit_resume: tuple[int, str] | None = None,
    config_path: str | Path | None = None,
) -> "Gateway":
    """Wire config into the runtime object graph (pipeline, upstreams, gateway).

    Stage order lives in build_interceptors — shared with the hook adapter.
    A broken plugin raises ConfigError here, before any upstream starts (R13).
    """
    from gatehouse.tollbooth.proxy import Gateway
    from gatehouse.tollbooth.upstream import build_upstream

    request_interceptors, result_interceptors = build_interceptors(
        config, surface="gateway", config_path=config_path
    )
    pipeline = Pipeline(
        request_interceptors=request_interceptors,
        result_interceptors=result_interceptors,
        fail_open=(config.policy.failure_mode == "open"),
        observe=(config.mode == "observe"),
        audit=AuditLogger(
            audit_stream,
            key=audit_key,
            resume=audit_resume,
            record=config.audit.record,
            # File-aware mode: re-seed under flock if hook processes (R15)
            # appended since our last write, so one log stays one chain.
            path=config.audit.log,
        ),
    )
    upstreams = {
        name: build_upstream(name, spec, str(config_path) if config_path else None)
        for name, spec in config.servers.items()
    }
    return Gateway(upstreams=upstreams, pipeline=pipeline)


async def _serve(
    config: GatewayConfig,
    audit_stream: TextIO,
    audit_key: bytes | None,
    audit_resume: tuple[int, str] | None,
    config_path: str | Path | None = None,
) -> None:
    gateway = build_gateway(
        config, audit_stream, audit_key=audit_key, audit_resume=audit_resume,
        config_path=config_path,
    )
    gateway.pipeline.audit.session_start(
        gateway_version=gateway_version(), config_digest=config_digest(config)
    )
    try:
        await gateway.start_upstreams()
        log.info("gateway up: %d of %d server(s) started, %d rule(s)",
                 len(gateway.upstreams), len(config.servers), len(config.policy.rules))
        if config.mode == "observe":
            # R16: never let an observe-mode deploy pass for an enforcing one.
            log.warning(
                "observe mode: nothing is blocked or redacted — decisions are only recorded"
            )
        # Make a misconfigured deploy visible: keyed vs unkeyed chain (key
        # itself is never logged).
        log.info(
            "audit chain mode: %s",
            "keyed (hmac-sha256)" if audit_key else "unkeyed (sha256)",
        )
        await gateway.run_stdio()
    finally:
        await gateway.aclose()


def _open_audit_stream(config: GatewayConfig, stack: ExitStack) -> TextIO:
    """Audit destination: append-mode JSONL file, or stderr when unset."""
    if config.audit.log is None:
        return sys.stderr
    try:
        return stack.enter_context(open(config.audit.log, "a", encoding="utf-8"))  # noqa: SIM115
    except OSError as exc:
        # Path-only message; OSError on open never echoes file contents.
        raise ConfigError(
            f"the audit log {display_path(config.audit.log)} cannot be opened "
            f"({(exc.strerror or 'unknown error').lower()})"
        ) from exc


def _stop_cleanly_on_ctrl_c() -> None:
    """Ctrl-C ends the gateway the way SIGTERM from a client does: at once.

    The MCP SDK reads stdin in a worker thread that cancellation cannot interrupt, so a
    KeyboardInterrupt left `gateway run` hanging until stdin closed, then printed a traceback.
    Upstream servers read their stdin from this process, see EOF when it exits, and stop; each
    audit event is already written when it happens, so nothing is lost by not unwinding."""
    import signal

    def stop(_signum, _frame) -> None:
        sys.stderr.write("gatehouse: gateway stopped (interrupted).\n")
        sys.stderr.flush()
        os._exit(130)

    signal.signal(signal.SIGINT, stop)


def cmd_run(config_path: str) -> int:
    import anyio

    from gatehouse.tollbooth.upstream import UpstreamError

    # Suite R49: a config that stops loading must not take every server away.
    config, stale = load_config_or_last_good(config_path)
    if stale is not None:
        log.warning(
            "%s, so the last version that worked is in use. Check it with "
            "`gatehouse gateway validate -c %s`.", stale, shell_path(config_path),
        )
    # The chain spans gateway restarts (R8): with a log file the logger seeds
    # itself from the file's tail on its first write — and recovers from a
    # damaged tail there (suite R16) instead of refusing to start.
    audit_resume = None
    _stop_cleanly_on_ctrl_c()
    with ExitStack() as stack:
        audit_stream = _open_audit_stream(config, stack)
        try:
            anyio.run(
                _serve, config, audit_stream, audit_key_from_env(), audit_resume, config_path
            )
        except UpstreamError as exc:
            print(f"gatehouse: {exc}", file=sys.stderr)
            return 1
    return 0


def cmd_validate(config_path: str) -> int:
    config = load_config(config_path)
    # Validation covers plugins too: a config that imports is one that runs.
    load_plugins(config.plugins)
    dlp_state = (
        f"on ({len(config.dlp.overrides)} override(s))" if config.dlp.enabled else "off"
    )
    print(
        f"OK: mode={config.mode}, {len(config.servers)} server(s), "
        f"{len(config.policy.rules)} rule(s), default={config.policy.default}, "
        f"failure_mode={config.policy.failure_mode}, "
        f"dlp={dlp_state}, plugins={len(config.plugins)}"
    )
    return 0


def cmd_emit_config(config_path: str, claude_hooks: bool = False) -> int:
    emitted = emit_hooks_config(config_path) if claude_hooks else emit_client_config(config_path)
    print(json.dumps(emitted, indent=2))
    return 0


def cmd_import(client_config_path: str, output: str) -> int:
    out_path = Path(output)
    if out_path.exists():
        # Never clobber an existing gateway config — it IS the security boundary.
        raise ConfigError(f"{out_path} already exists — move it, or pick another name with -o")
    config, skipped = import_client_config(client_config_path)
    try:
        # O_EXCL closes the check-then-write race; 0600 because the file may
        # carry env-block secrets copied from the client config.
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_starter_yaml(config))
    except OSError as exc:
        # Path-only message; OSError on open/write never echoes file contents.
        raise ConfigError(
            f"cannot write {out_path} ({(exc.strerror or 'unknown error').lower()})"
        ) from exc
    print(f"wrote {out_path}: {len(config.servers)} server(s) behind the firewall, "
          "secret detection on")
    for name in skipped:
        print(f"skipped {name!r}: entry has neither 'command' nor 'url'", file=sys.stderr)
    return 0


def _audit_log_path(log: str | None) -> Path:
    """--log, else the suite's own audit log (suite R54)."""
    return Path(log) if log else default_audit_log()


def cmd_audit_verify(log: str | None) -> int:
    log_path = _audit_log_path(log)
    shown = display_path(log_path)
    if log is None and not log_path.exists():
        print(f"Nothing recorded yet — there is no audit log at {shown}.")
        return 0
    key = audit_key_from_env()
    try:
        head = verify_chain(log_path, key=key)
    except AuditUnreadable as exc:
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 1
    except AuditError as exc:
        # Tampered log is a finding (exit 1), not a usage error (2).
        print(
            f"Audit log damaged: {exc}.\nThe log can no longer prove what happened: "
            "events were changed, removed or reordered after they were written.",
            file=sys.stderr,
        )
        if key:
            print(
                "(If GATEHOUSE_AUDIT_KEY changed since the log was written, that alone "
                "causes this.)",
                file=sys.stderr,
            )
        return 1
    if head.recovered:
        # Suite R16: the links hold, but the log was damaged and restarted —
        # events may be missing at each point. A finding (exit 1), never an OK.
        for run in head.recovered:
            print(
                f"Audit log has a gap: {run.skipped_lines} damaged line(s) at line "
                f"{run.line} of {shown} were skipped and logging carried on. Anything "
                "recorded in them is lost.",
                file=sys.stderr,
            )
        print(
            f"The other {head.events} events are intact. To start a clean log, move "
            "this file aside.",
            file=sys.stderr,
        )
        return 1
    count = "1 event" if head.events == 1 else f"{head.events} events"
    print(f"Audit log intact: {count} ({shown}).")
    if head.seq is not None:
        protection = "keyed with GATEHOUSE_AUDIT_KEY" if key else "not keyed"
        print(f"Last event: #{head.seq}, fingerprint {head.digest} ({protection}).")
        print(
            "Note: a log cut short at its end still checks out. To catch that, keep the "
            "last event number and fingerprint somewhere else.",
            file=sys.stderr,
        )
    return 0


def cmd_audit_query(args: argparse.Namespace) -> int:
    try:
        matched = query_events(
            _audit_log_path(args.log),
            server=args.server,
            tool=args.tool,
            decision=args.decision,
            session=args.session,
            since=args.since,
            until=args.until,
        )
    except AuditError as exc:
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 1
    for event in matched:
        print(json.dumps(event, ensure_ascii=False))
    return 0


def cmd_audit_replay(args: argparse.Namespace) -> int:
    try:
        print(replay_session(_audit_log_path(args.log), args.session))
    except AuditError as exc:
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 1
    return 0


def _report_log_path(args: argparse.Namespace) -> Path:
    """--log, else the config's audit.log, else the shared default (R18)."""
    if args.log:
        return Path(args.log)
    if args.config:
        log_path = load_config(args.config).audit.log
        if log_path is None:
            raise ConfigError(
                f"{display_path(args.config)} sets no `audit.log`, so nothing was saved "
                "to report on"
            )
        return Path(log_path)
    return default_audit_log()


def _report_config_hint(
    args: argparse.Namespace, digests: tuple[str, ...]
) -> tuple[str | None, bool, bool]:
    """(config path(s) to name, whether to show the enforce hint at all,
    whether a still-observing config belongs to a gateway app — which reads its
    config once at start, so switching modes needs that app restarted).

    With -c: that config, hinted only while it is still in observe mode — once
    the user flips to enforce, the log's observe-era findings are history.
    Without: configs in the default dir whose digest matches a session that had
    observed findings (the log records digests, never paths); failing a match,
    any config there still in observe mode. If every config there already
    enforces, no hint. With no configs there at all, a generic hint."""
    from gatehouse.tollbooth.onboard import show

    if args.config:
        path = Path(args.config)
        config = load_config(path)
        observing_now = config.mode == "observe"
        return show(path.resolve(), Path.home()), observing_now, (
            observing_now and bool(config.servers)
        )
    matches, observing, loadable = [], [], 0
    gateway_observing = False
    for candidate in sorted(default_config_dir().glob("*.yaml")):
        if not candidate.is_file():
            continue  # a FIFO/dir named *.yaml would block or fail the read
        try:
            config = load_config(candidate)
        except ConfigError:
            try:  # the hook is running on the last version that loaded (suite R49)
                config = load_config(last_good_path(candidate))
            except ConfigError:
                continue  # nothing loadable can't be what produced the events
        loadable += 1
        if config.mode == "observe":
            observing.append(show(candidate, Path.home()))
            gateway_observing = gateway_observing or bool(config.servers)
            if config_digest(config) in digests:
                matches.append(show(candidate, Path.home()))
    # Falling back to "whatever observes" is only a fair guess when the log is
    # the shared default one those configs write to (Opus I3).
    using_default_log = not args.log or Path(args.log).resolve() == default_audit_log().resolve()
    named = matches or (observing if using_default_log else [])
    if named:
        return ", ".join(named), True, gateway_observing
    if not using_default_log:
        return None, True, False  # a foreign log: generic hint, no guessing
    return None, loadable == 0, False


def cmd_report(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from gatehouse.tollbooth.report import (
        NOTHING_YET,
        Integrity,
        read_events_tolerant,
        render_json,
        render_text,
        summarize,
    )

    log_path = _report_log_path(args)
    if not log_path.exists():
        if args.log:  # a path the user typed: say it is not there
            raise AuditError(f"there is no audit log at {display_path(log_path)}")
        # Suite R54: right after setup there is nothing to report — not an error.
        if args.json:
            print(render_json(summarize([]), Integrity(ok=True, detail="0 events"), None,
                              show_hint=False))
        else:
            print(NOTHING_YET)
        return 0
    try:
        head = verify_chain(log_path, key=audit_key_from_env())
        lost = sum(run.skipped_lines for run in head.recovered)
        integrity = Integrity(
            ok=not head.recovered,
            detail="1 event" if head.events == 1 else f"{head.events} events",
            recovered_lines=lost,
        )
    except AuditError as exc:
        # Location-only message (path/line/seq) — never event contents.
        integrity = Integrity(ok=False, detail=str(exc))
    # Tolerant read: a corrupted log is exactly when the report must still
    # speak (R18) — skipped lines are counted into the integrity section.
    events, unparsed = read_events_tolerant(log_path)
    integrity = replace(integrity, unparsed_lines=unparsed)
    summary = summarize(events)
    hint, show_hint, restart_apps = _report_config_hint(args, summary.observed_digests)
    rendered = (render_json if args.json else render_text)(
        summary, integrity, hint, show_hint=show_hint, restart_apps=restart_apps
    )
    sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    return 0 if integrity.ok else 1


def _consent(args: argparse.Namespace, question: str) -> bool | None:
    """True to apply; False if declined; None for a non-interactive refusal.
    These commands edit files outside the project, so the user always sees the
    plan first and must agree (or pass --yes)."""
    if args.yes:
        return True
    sys.stdout.flush()  # the plan must appear before any prompt or refusal
    if not sys.stdin.isatty():
        print("Re-run with --yes to apply (or --dry-run to only preview).", file=sys.stderr)
        return None
    answer = input(f"{question} [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def cmd_init(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.onboard import (
        OnboardError,
        apply_plan,
        build_init_plan,
        render_plan,
        resolve_binary,
    )

    try:
        binary, install = resolve_binary(version=gateway_version())
        plan = build_init_plan(
            Path.home(), os.environ, binary=binary, install_cmd=install, only=args.client
        )
        print(render_plan(plan), end="")
        todo = [cp for cp in plan.clients if cp.status == "install"]
        # A refused client is something the user asked for that didn't happen:
        # the run exits 1 so scripts notice, even when other clients succeed.
        refused = any(cp.status in ("refuse", "broken") for cp in plan.clients)
        if not todo:
            print("Nothing to do.")
            return 1 if refused else 0
        if args.dry_run:
            return 0
        agreed = _consent(args, "Apply these changes?")
        if not agreed:
            if agreed is False:
                print("Nothing changed.")
            return 1
        for message in apply_plan(plan):
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)  # these clients WERE changed — never hide that
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 2
    names = ", ".join(cp.client.name for cp in todo)
    print(
        f"\nNext: restart {names} so the change takes effect. Everything runs in "
        "observe mode — nothing is blocked yet.\nUse your agent for a while, then run "
        "`gatehouse report` to see what gatehouse would have caught."
    )
    return 1 if refused else 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    from gatehouse.tollbooth.onboard import (
        OnboardError,
        apply_uninstall,
        build_uninstall_plan,
        render_uninstall_plan,
    )

    try:
        plan = build_uninstall_plan(Path.home(), os.environ, only=args.client)
        print(render_uninstall_plan(plan), end="")
        # Exit 1 whenever tollbooth may still be wired: a refused client, or
        # stale hooks from an earlier init that this run couldn't remove.
        refused = any(
            cp.status == "refuse" or cp.leftover_stale for cp in plan.clients
        )
        if not any(cp.status == "remove" for cp in plan.clients):
            print("Nothing to remove.")
            return 1 if refused else 0
        if args.dry_run:
            return 0
        agreed = _consent(args, "Remove gatehouse from these clients?")
        if not agreed:
            if agreed is False:
                print("Nothing changed.")
            return 1
        for message in apply_uninstall(plan):
            print(message)
    except OnboardError as exc:
        for message in getattr(exc, "done", []):
            print(message)
        print(f"gatehouse: {exc}", file=sys.stderr)
        return 2
    print("Restart those clients so the change takes effect.")
    return 1 if refused else 0


def _oauth_upstream(config: GatewayConfig, server: str) -> HttpUpstreamConfig:
    """Resolve an OAuth-configured HTTP upstream by name, or raise ConfigError."""
    spec = config.servers.get(server)
    if spec is None:
        raise ConfigError(f"no server named {server!r} in the config")
    if not isinstance(spec, HttpUpstreamConfig) or spec.auth is None:
        raise ConfigError(f"server {server!r} is not an OAuth HTTP upstream")
    return spec


def cmd_auth_login(server: str, config_path: str) -> int:
    import anyio

    from gatehouse.tollbooth.oauth import OAuthFlowError, perform_login

    config = load_config(config_path)
    spec = _oauth_upstream(config, server)
    try:
        anyio.run(perform_login, server, spec.url, spec.auth)
    except OAuthFlowError as exc:
        # OAuthFlowError messages are sanitized (no codes/tokens) — safe to show.
        print(f"gatehouse: sign-in to {server!r} failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - never echo a raw error; type to the log
        log.error("login for %r raised %s", server, type(exc).__name__)
        print(
            f"gatehouse: sign-in to {server!r} failed with an unexpected error; try again",
            file=sys.stderr,
        )
        return 1
    print(f"gatehouse: signed in to {server!r}; the token is saved.")
    return 0


def cmd_auth_status(config_path: str) -> int:
    from gatehouse.tollbooth.oauth import FileTokenStorage

    config = load_config(config_path)
    oauth_servers = [
        name
        for name, spec in config.servers.items()
        if isinstance(spec, HttpUpstreamConfig) and spec.auth is not None
    ]
    if not oauth_servers:
        print("No OAuth-configured upstreams.")
        return 0
    for name in oauth_servers:
        info = FileTokenStorage(name, strict=False).describe()
        if info is None:
            print(
                f"{name}: not signed in (run `gatehouse gateway auth login {name} "
                f"-c {shell_path(config_path)}`)"
            )
        else:
            refresh = "yes" if info["has_refresh_token"] else "no"
            print(
                f"{name}: token stored (obtained {info['obtained_at']}, "
                f"expires_in {info['expires_in']}s, refresh: {refresh})"
            )
    return 0


def cmd_auth_logout(server: str) -> int:
    from gatehouse.tollbooth.oauth import FileTokenStorage

    removed = FileTokenStorage(server, strict=False).delete()
    if removed:
        print(f"gatehouse: removed stored credentials for {server!r}.")
    else:
        print(f"gatehouse: no stored credentials for {server!r}.")
    return 0


def main(argv: list[str] | None = None, prog: str = "gatehouse") -> None:
    parser = build_parser(prog)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        # Gateway logs go to stderr: stdout is the MCP transport.
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        if args.command == "import":
            code = cmd_import(args.client_config, args.output)
        elif args.command == "hook":
            # run_hook handles its own failures: any error becomes a blocking
            # JSON verdict on stdout (fail-closed), never a bare exit code.
            code = run_hook(args.hook_command, args.config, sys.stdin, sys.stdout)
        elif args.command == "emit-config":
            code = cmd_emit_config(args.config, claude_hooks=args.claude_hooks)
        elif args.command == "audit":
            audit_commands = {
                "verify": lambda a: cmd_audit_verify(a.log),
                "query": cmd_audit_query,
                "replay": cmd_audit_replay,
            }
            code = audit_commands[args.audit_command](args)
        elif args.command == "init":
            code = cmd_init(args)
        elif args.command == "uninstall":
            code = cmd_uninstall(args)
        elif args.command == "report":
            code = cmd_report(args)
        elif args.command == "auth":
            auth_commands = {
                "login": lambda a: cmd_auth_login(a.server, a.config),
                "status": lambda a: cmd_auth_status(a.config),
                "logout": lambda a: cmd_auth_logout(a.server),
            }
            code = auth_commands[args.auth_command](args)
        else:
            commands = {"run": cmd_run, "validate": cmd_validate}
            code = commands[args.command](args.config)
    except (ConfigError, AuditError) as exc:
        print(f"gatehouse: {exc}", file=sys.stderr)
        sys.exit(2)
    sys.exit(code)


if __name__ == "__main__":
    main()
