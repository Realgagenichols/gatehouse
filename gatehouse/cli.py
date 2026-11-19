"""The ``gatehouse`` command: one entry point that routes to the suite's components.

Each verb hands the rest of argv, unchanged, to the component that owns it, so every
component flag keeps working exactly as documented in ``docs/components/``.
"""

from __future__ import annotations

import sys

from gatehouse import __version__

GATEWAY_VERBS = ("run", "validate", "emit-config", "import", "auth")

USAGE = f"""\
gatehouse {__version__} — security suite for AI agents

usage: gatehouse <command> [args...]

Vet MCP servers before you trust them  (frisk)
  scan <server...>      sandboxed scan of an MCP server's tool definitions
  verify <server...>    re-check a server against its lockfile (rug-pull detection)

Firewall tool traffic  (tollbooth)
  gateway {{{",".join(GATEWAY_VERBS)}}}
                        run or manage the MCP security gateway
  audit {{verify,query,replay}}
                        inspect the tamper-evident audit log
  report                summarise what the firewall saw

Guard sensitive reads  (dlpguard)
  classify <file...>    classify files the way the read guard would

Internal
  hook {{pre,post}}       Claude Code hook entry point (written by `gatehouse setup`)

Run `gatehouse <command> --help` for a command's options.
"""


def _frisk(argv: list[str]) -> int:
    from gatehouse.frisk.cli import main

    return main(argv)


def _tollbooth(argv: list[str]) -> int:
    from gatehouse.tollbooth.main import main

    try:
        main(argv)
    except SystemExit as exc:
        return _exit_code(exc)
    return 0


def _dlpguard(argv: list[str]) -> int:
    from gatehouse.dlpguard.cli import main

    try:
        main(argv)
    except SystemExit as exc:
        return _exit_code(exc)
    return 0


def _exit_code(exc: SystemExit) -> int:
    code = exc.code
    if code is None:
        return 0
    if isinstance(code, int):
        return code
    print(code, file=sys.stderr)
    return 1


def _gateway(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(f"usage: gatehouse gateway {{{','.join(GATEWAY_VERBS)}}} [args...]")
        return 0 if argv else 2
    if argv[0] not in GATEWAY_VERBS:
        print(f"gatehouse gateway: unknown command {argv[0]!r}", file=sys.stderr)
        return 2
    return _tollbooth(argv)


ROUTES = {
    "scan": lambda a: _frisk(["scan", *a]),
    "verify": lambda a: _frisk(["verify", *a]),
    "gateway": _gateway,
    "audit": lambda a: _tollbooth(["audit", *a]),
    "report": lambda a: _tollbooth(["report", *a]),
    "classify": _dlpguard,
    "hook": lambda a: _tollbooth(["hook", *a]),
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
    return route(argv[1:])


if __name__ == "__main__":
    sys.exit(main())
