"""`gatehouse hook pre|post` — the one Claude Code hook that runs the whole suite (SPEC R33–R35).

Pre-tool order, each stage independent of the others:

1. **self-protection** (:mod:`gatehouse.selfprotect`) — the agent cannot edit or switch off
   gatehouse itself. Applies in every firewall mode.
2. **read guard** (:func:`gatehouse.dlpguard.evaluate_read`) — a ``Read`` (or ``Grep`` of one
   file) of a Restricted file returns ``ask``: the human decides, with a summary of what kinds
   of data the file holds. Applies in every firewall mode; ``ask`` is consent, not a block.
3. **firewall** (tollbooth) — policy + DLP + audit, run through its own hook contract (event
   JSON in, verdict JSON out) so the dispatcher never depends on its internals.

The most severe answer wins: deny > ask > allow. Claude Code applies the same order across
hooks (docs/design/claude-code-hooks-facts.md §1), so this is also what it would do if the
stages were three separate hooks — one process is just cheaper.

Failure semantics (R35): a read-guard failure allows (logged); a firewall failure follows the
firewall's mode — observe allows, enforce (or an unreadable mode) denies. Reasons and logs name
rules, kinds and paths, never matched values.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO

from gatehouse import selfprotect

log = logging.getLogger(__name__)

_SEVERITY = {"allow": 0, "ask": 1, "deny": 2}
_READ_TARGET = {"Read": "file_path", "Grep": "path"}


def _decision_output(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": decision,
                                   "permissionDecisionReason": reason}}


def _firewall(kind: str, config_path: str, raw: str) -> dict | None:
    """Run the firewall's hook on the raw event; its JSON verdict, or None for no opinion."""
    from gatehouse.tollbooth.hook import run_hook

    out = io.StringIO()
    run_hook(kind, config_path, io.StringIO(raw), out)
    text = out.getvalue().strip()
    return json.loads(text) if text else None


def _firewall_mode(config_path: str) -> str | None:
    try:
        from gatehouse.tollbooth.config import load_config

        return load_config(Path(config_path)).mode
    except Exception:  # noqa: BLE001 — an unreadable mode is handled as enforce by the caller
        return None


def _firewall_failed(kind: str, config_path: str, exc: BaseException) -> dict | None:
    log.error("gatehouse firewall %s hook failed: %s", kind, type(exc).__name__)
    if _firewall_mode(config_path) == "observe":
        return None
    reason = (f"gatehouse: the firewall failed ({type(exc).__name__}) and is in enforce mode, so "
              "the call is blocked. Run `gatehouse status` to diagnose.")
    if kind == "pre":
        return _decision_output("deny", reason)
    return {"decision": "block", "reason": reason}


def _read_guard(event: Mapping[str, object]) -> selfprotect.Verdict | None:
    tool = event.get("tool_name")
    tool_input = event.get("tool_input")
    if tool not in _READ_TARGET or not isinstance(tool_input, Mapping):
        return None
    raw = tool_input.get(_READ_TARGET[tool])
    if not isinstance(raw, str) or not raw:
        return None
    path = Path(os.path.expanduser(raw))
    cwd = event.get("cwd")
    if not path.is_absolute() and isinstance(cwd, str):
        path = Path(cwd) / path
    if not path.is_file():  # Grep over a directory, or a path that does not exist
        return None
    from gatehouse.dlpguard import evaluate_read

    verdict = evaluate_read(path)
    if verdict.tier != "restricted":
        return None
    return selfprotect.Verdict(
        "ask",
        f"gatehouse read guard: {path.name} looks like restricted data "
        f"({verdict.summary}). Allow the agent to read it?",
    )


def _stage(name: str, fn, *args) -> selfprotect.Verdict | None:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 — R35: a guard stage failing must not break the call
        log.error("gatehouse %s failed: %s", name, type(exc).__name__)
        return None


def run_pre(config_path: str, raw: str, home: Path, env: Mapping[str, str]) -> dict | None:
    try:
        event = json.loads(raw)
    except (ValueError, RecursionError):  # RecursionError: an agent-built, absurdly deep event
        event = None
    ours: list[selfprotect.Verdict] = []
    if isinstance(event, dict):
        for name, fn, args in (("self-protection", selfprotect.check, (event, home, env)),
                               ("read guard", _read_guard, (event,))):
            verdict = _stage(name, fn, *args)
            if verdict is not None:
                ours.append(verdict)

    try:
        firewall = _firewall("pre", config_path, raw)
    except Exception as exc:  # noqa: BLE001 — R35
        firewall = _firewall_failed("pre", config_path, exc)

    fw_decision = None
    if isinstance(firewall, dict):
        fw_decision = (firewall.get("hookSpecificOutput") or {}).get("permissionDecision")
    worst = max(ours, key=lambda v: _SEVERITY[v.decision], default=None)
    if worst is None or _SEVERITY.get(fw_decision, -1) >= _SEVERITY[worst.decision]:
        return firewall  # the firewall's own answer is at least as severe: keep its wording
    reasons = [v.reason for v in ours if v.decision == worst.decision]
    output = _decision_output(worst.decision, " ".join(reasons))
    if isinstance(firewall, dict) and isinstance(firewall.get("systemMessage"), str):
        output["systemMessage"] = firewall["systemMessage"]  # e.g. observe-mode health notice
    return output


def run_post(config_path: str, raw: str) -> dict | None:
    try:
        return _firewall("post", config_path, raw)
    except Exception as exc:  # noqa: BLE001 — R35
        return _firewall_failed("post", config_path, exc)


def run(kind: str, config_path: str, stdin: TextIO, stdout: TextIO,
        home: Path | None = None, env: Mapping[str, str] | None = None) -> int:
    """One hook invocation. Always exits 0: the verdict is the JSON on stdout."""
    home = Path.home() if home is None else home
    env = os.environ if env is None else env
    try:
        raw = stdin.read()
        output = (run_pre(config_path, raw, home, env) if kind == "pre"
                  else run_post(config_path, raw))
    except BaseException as exc:  # noqa: BLE001
        # Claude Code treats any exit other than 0-with-a-verdict or 2 as a non-blocking error
        # and RUNS the call (hooks facts §4), so a crash here would be a silent fail-open of
        # every guard. Whatever happened becomes a verdict that follows the firewall's mode.
        if isinstance(exc, KeyboardInterrupt):
            raise
        output = _firewall_failed(kind, config_path, exc)
    if output is not None:
        json.dump(output, stdout)
        stdout.write("\n")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="gatehouse hook",
        description="Claude Code hook entry point (written into settings.json by `gatehouse "
                    "setup`). Reads one hook event on stdin, writes one verdict on stdout.",
    )
    parser.add_argument("kind", choices=("pre", "post"))
    parser.add_argument("-c", "--config", required=True, help="Path to the firewall config")
    args = parser.parse_args(argv)
    return run(args.kind, args.config, sys.stdin, sys.stdout)
