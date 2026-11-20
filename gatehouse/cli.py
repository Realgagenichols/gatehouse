"""The ``gatehouse`` command: one entry point that routes to the suite's components.

Each verb hands the rest of argv, unchanged, to the component that owns it, so every
component flag keeps working as documented in ``docs/components/``. ``main`` always
returns an exit code; it never lets a component's ``SystemExit`` escape.

Imports of component code are deferred into each route: ``gatehouse hook`` runs as a fresh
process twice per Claude Code tool call and must not pay for the MCP SDK (SPEC N2).
"""

from __future__ import annotations

import sys
from collections.abc import Callable

from gatehouse import __version__

GATEWAY_VERBS = ("run", "validate", "emit-config", "import", "auth")
GATEWAY_USAGE = f"usage: gatehouse gateway {{{','.join(GATEWAY_VERBS)}}} [args...]"

USAGE = f"""\
gatehouse {__version__} — security suite for AI agents

usage: gatehouse <command> [args...]

Get started
  setup                 protect Claude Code, Claude Desktop and Cursor (shows a plan first)
  status                is everything wired, which mode, last vet results, audit health
  mode {{observe,enforce}}
                        observe: log only (the default after setup); enforce: block
  allow <path...>       let agents read these files/folders without the read guard
  uninstall             remove everything setup added and restore your configs

Vet MCP servers before you trust them
  scan --all            vet every MCP server of every detected agent
  scan <server...>      sandboxed scan of one MCP server's tool definitions
  verify --all          re-check every vetted server for changes (rug-pull detection)
  verify <server...>    re-check one server against its lockfile

Firewall tool traffic
  gateway {{{",".join(GATEWAY_VERBS)}}}
                        run or manage the MCP security gateway
  audit {{verify,query,replay}}
                        inspect the tamper-evident audit log
  report                summarise what the firewall saw

Guard sensitive reads
  classify <file...>    classify files the way the read guard would

Internal
  hook {{pre,post}}       Claude Code hook entry point

Run `gatehouse <command> --help` for a command's options.
"""


def _call(entry: Callable[[], object]) -> int:
    """Run a component entry point and normalise how it reports its exit status."""
    try:
        result = entry()
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(code, file=sys.stderr)
        return 1
    return result if isinstance(result, int) else 0


def _frisk(argv: list[str]) -> int:
    from gatehouse.frisk.cli import main

    return _call(lambda: main(argv))


def _tollbooth(argv: list[str], prog: str = "gatehouse") -> int:
    from gatehouse.tollbooth.main import main

    return _call(lambda: main(argv, prog=prog))


def _dlpguard(argv: list[str]) -> int:
    from gatehouse.dlpguard.cli import main

    return _call(lambda: main(argv))


def _gateway(argv: list[str]) -> int:
    if argv and argv[0] in ("-h", "--help"):
        from gatehouse.tollbooth.main import gateway_usage

        print(gateway_usage())
        return 0
    if not argv or argv[0] not in GATEWAY_VERBS:
        print(GATEWAY_USAGE, file=sys.stderr)
        if argv:
            print(f"gatehouse gateway: unknown command {argv[0]!r}", file=sys.stderr)
        return 2
    return _tollbooth(argv, prog="gatehouse gateway")


def _hook(argv: list[str]) -> int:
    from gatehouse.dispatch import main

    return _call(lambda: main(argv))


def _suite(verb: str) -> Callable[[list[str]], int]:
    def route(argv: list[str]) -> int:
        from gatehouse import setup

        return _call(lambda: setup.main(verb, argv))

    return route


def _vet(verb: str) -> Callable[[list[str]], int]:
    """`scan`/`verify` go to the vetter; with `--all` they cover every configured server."""

    def route(argv: list[str]) -> int:
        if "--all" in argv:
            from gatehouse import setup

            rest = [a for a in argv if a != "--all"]
            fn = setup.scan_all if verb == "scan" else setup.verify_all
            return _call(lambda: fn(rest))
        return _frisk([verb, *argv])

    return route


ROUTES: dict[str, Callable[[list[str]], int]] = {
    "setup": _suite("setup"),
    "uninstall": _suite("uninstall"),
    "status": _suite("status"),
    "mode": _suite("mode"),
    "allow": _suite("allow"),
    "scan": _vet("scan"),
    "verify": _vet("verify"),
    "gateway": _gateway,
    "audit": lambda a: _tollbooth(["audit", *a]),
    "report": lambda a: _tollbooth(["report", *a]),
    "classify": _dlpguard,
    "hook": _hook,
}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"gatehouse {__version__}")
        return 0
    route = ROUTES.get(argv[0])
    if route is None:
        print(USAGE, end="", file=sys.stderr)
        print(f"\ngatehouse: unknown command {argv[0]!r}", file=sys.stderr)
        return 2
    try:
        return route(argv[1:])
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
