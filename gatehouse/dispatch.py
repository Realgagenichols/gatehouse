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
import contextlib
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
# Permission modes in which Claude Code settles an "ask" without showing the user anything.
NO_PROMPT_MODES = {"auto", "dontAsk", "bypassPermissions"}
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
    reason = ("gatehouse could not check this call because of an internal error, and it is in "
              "enforce mode, so the call was blocked. Run `gatehouse status` in a terminal.")
    if kind == "pre":
        return _decision_output("deny", reason)
    return {"decision": "block", "reason": reason}


def _read_target(event: Mapping[str, object]) -> Path | None:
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
    # Grep over a directory, or a path that does not exist, is not a single-file read.
    return path.resolve() if path.is_file() else None


# -- per-session memory of reads the user let through (R42) -----------------------------------
# The pre-hook notes "asked about this file"; Claude Code fires the post-hook only when the
# read actually ran — i.e. the user said yes — and that promotes it to "approved". Approval is
# keyed to the session and to the file's size+mtime, so a changed file is asked about again and
# a declined one is never let through on retry.

_STATE_TTL = 7 * 24 * 3600


def _state_file(home: Path, env: Mapping[str, str], session: object) -> Path | None:
    if not isinstance(session, str) or not session:
        return None
    import hashlib

    digest = hashlib.sha256(session.encode()).hexdigest()[:24]
    return selfprotect.config_dir(home, env) / "state" / "reads" / f"{digest}.json"


def _stamp(path: Path) -> list[int]:
    st = path.stat()
    return [st.st_size, st.st_mtime_ns]


def _load_state(state: Path) -> dict:
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state: Path, data: dict) -> None:
    import tempfile
    import time

    state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=state.parent, prefix=".reads.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, state)
    cutoff = time.time() - _STATE_TTL
    for old in state.parent.glob("*.json"):
        with contextlib.suppress(OSError):
            if old.stat().st_mtime < cutoff:
                old.unlink()


def _approved(state: Path | None, path: Path) -> bool:
    return state is not None and _load_state(state).get("approved", {}).get(str(path)) \
        == _stamp(path)


def _note(state: Path | None, path: Path, bucket: str) -> None:
    if state is None:
        return
    data = _load_state(state)
    data.setdefault(bucket, {})[str(path)] = _stamp(path)
    if bucket == "approved":
        data.get("pending", {}).pop(str(path), None)
    _save_state(state, data)


def _record_approval(event: Mapping[str, object], home: Path, env: Mapping[str, str]) -> None:
    path = _read_target(event)
    state = _state_file(home, env, event.get("session_id"))
    if path is None or state is None:
        return
    pending = _load_state(state).get("pending", {})
    if pending.get(str(path)) == _stamp(path):
        _note(state, path, "approved")


def _read_guard(event: Mapping[str, object], home: Path,
                env: Mapping[str, str]) -> selfprotect.Verdict | None:
    path = _read_target(event)
    if path is None:
        return None
    state = _state_file(home, env, event.get("session_id"))
    if _approved(state, path):
        return None
    from gatehouse.dlpguard import evaluate_read

    verdict = evaluate_read(path)
    # Ask only on actual values (R41) and never for an allow-listed path (R42). The getattr
    # defaults keep the strict behaviour for a read guard that predates those fields.
    if (verdict.tier != "restricted" or getattr(verdict, "allowed", False)
            or not getattr(verdict, "restricted_by_values", True)):
        return None
    _note(state, path, "pending")
    return selfprotect.Verdict(
        "ask",
        f"gatehouse read guard: {path.name} looks like restricted data "
        f"({verdict.summary}). Allow the agent to read it?",
    )


def _audit_decision(config_path: str, event: Mapping[str, object], stage: str,
                    verdict: selfprotect.Verdict) -> None:
    """Record the suite's own answer in the audit log, so `gatehouse report` counts read-guard
    asks and self-protection blocks (the firewall's record of the same call says allow)."""
    from gatehouse.tollbooth.hook import record_suite_decision

    reason_id = "settings-file" if "settings" in verdict.reason else (
        "gatehouse-config" if stage == "self-protection" else "sensitive-file")
    # Record what happened, not what the stage wanted: where Claude Code cannot ask, an ask is
    # turned into a block (see _cannot_ask), and the report must count it as a block.
    decision = verdict.decision
    if decision == "ask" and event.get("permission_mode") in NO_PROMPT_MODES:
        decision = "deny"
    record_suite_decision(config_path, dict(event),
                          stage="self-protection" if stage == "self-protection" else "read-guard",
                          decision=decision, reason_id=reason_id)


def _stage(name: str, fn, *args) -> selfprotect.Verdict | None:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 — R35: a guard stage failing must not break the call
        log.error("gatehouse %s failed: %s", name, type(exc).__name__)
        if name == "self-protection":
            # Never silently off: an input that crashes the check would otherwise be a way
            # past it (cold review C1). The user decides; where Claude Code cannot ask, the
            # ask becomes a block like every other.
            return selfprotect.Verdict(
                "ask", "gatehouse could not finish checking whether this call touches gatehouse "
                       "itself (an internal error, logged). Allow it?")
        return None


def run_pre(config_path: str, raw: str, home: Path, env: Mapping[str, str]) -> dict | None:
    try:
        event = json.loads(raw)
    except (ValueError, RecursionError):  # RecursionError: an agent-built, absurdly deep event
        event = None
    ours: list[selfprotect.Verdict] = []
    if isinstance(event, dict):
        for name, fn, args in (("self-protection", selfprotect.check, (event, home, env)),
                               ("read guard", _read_guard, (event, home, env))):
            verdict = _stage(name, fn, *args)
            if verdict is not None:
                ours.append(verdict)
                _stage("audit", _audit_decision, config_path, event, name, verdict)

    try:
        firewall = _firewall("pre", config_path, raw)
    except Exception as exc:  # noqa: BLE001 — R35
        firewall = _firewall_failed("pre", config_path, exc)

    fw_decision = None
    if isinstance(firewall, dict):
        fw_decision = (firewall.get("hookSpecificOutput") or {}).get("permissionDecision")
    worst = max(ours, key=lambda v: _SEVERITY[v.decision], default=None)
    if worst is None or _SEVERITY.get(fw_decision, -1) > _SEVERITY[worst.decision]:
        # The firewall's answer is more severe: keep its wording.
        return _cannot_ask(event, firewall)
    reasons = [v.reason for v in ours if v.decision == worst.decision]
    if fw_decision == worst.decision:
        # Same answer from both (e.g. reading `.env` asks twice): show the user both reasons,
        # the more specific one — what the file contains — first.
        reasons.append((firewall.get("hookSpecificOutput") or {}).get(
            "permissionDecisionReason", ""))
    output = _decision_output(worst.decision, " ".join(reasons))
    if isinstance(firewall, dict) and isinstance(firewall.get("systemMessage"), str):
        output["systemMessage"] = firewall["systemMessage"]  # e.g. observe-mode health notice
    return _cannot_ask(event, output)


def _cannot_ask(event: object, output: dict | None) -> dict | None:
    """Turn an "ask" into a deny where Claude Code would approve it without asking (live trial:
    in auto mode the read guard's ask was approved silently — asking protected nobody)."""
    if not isinstance(event, dict) or not isinstance(output, dict):
        return output
    mode = event.get("permission_mode")
    spec = output.get("hookSpecificOutput") or {}
    if mode not in NO_PROMPT_MODES or spec.get("permissionDecision") != "ask":
        return output
    import shlex

    target = _read_target(event)
    if target is not None:
        how = f"To let agents read it, run `gatehouse allow {shlex.quote(str(target))}` yourself."
    else:
        how = "To allow calls like this, change that rule in your firewall config yourself."
    import re

    # The ask's own question ("Allow the agent to read it?") no longer applies to a block.
    asked = re.sub(r"\s*[^.?!]*\?\s*$", "", str(spec.get("permissionDecisionReason", "")))
    asked = asked.rstrip(" .")
    reason = (f"{asked} — blocked instead of asking: Claude Code is in {mode} mode, where it "
              f"would approve this without asking you. {how}")
    return {**output, "hookSpecificOutput": {**spec, "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}


def run_post(config_path: str, raw: str, home: Path | None = None,
             env: Mapping[str, str] | None = None) -> dict | None:
    try:
        event = json.loads(raw)
    except (ValueError, RecursionError):
        event = None
    if isinstance(event, dict):
        _stage("read memory", _record_approval, event,
               Path.home() if home is None else home, os.environ if env is None else env)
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
                  else run_post(config_path, raw, home, env))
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
    _log_to_file()
    return run(args.kind, args.config, sys.stdin, sys.stdout)


def _log_to_file() -> None:
    """Hook diagnostics go to a private log, never to stderr: Claude Code shows a hook's stderr
    to the user, and a line like `hook pre failed closed: HookInputError` explains nothing
    there (UX review U6). The verdict on stdout already says what the user needs to know."""
    import logging.handlers

    root = logging.getLogger()
    if root.handlers:
        return
    try:
        gdir = selfprotect.config_dir(Path.home(), os.environ)
        gdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        handler: logging.Handler = logging.handlers.RotatingFileHandler(
            gdir / "hook.log", maxBytes=2_000_000, backupCount=1, encoding="utf-8")
        os.chmod(gdir / "hook.log", 0o600)
    except OSError:
        handler = logging.NullHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.WARNING)
