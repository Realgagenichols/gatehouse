"""Claude Code hook adapter (R15): policy + DLP for the client's own tools.

`tollbooth hook pre|post` is wired into Claude Code's PreToolUse/PostToolUse
hooks: it reads the hook event JSON from stdin, runs the SAME pipeline the
gateway uses (policy → DLP → plugins), and answers in hook JSON on stdout —
pre: deny / ask, or silence to defer to the client's native permission flow
(tollbooth never auto-approves); post: redacted output via
`updatedToolOutput`, or a withholding message when a result is blocked.

Fail-closed (R4): in enforce mode ANY internal error — malformed stdin, broken
config, pipeline crash — emits a blocking response. Hook stdin is external
input: tool arguments and results may carry secrets, so errors name only the
exception type, or a file path and its fix, never values (Patterns 11, 13).

Observe mode never blocks (suite R16): the same errors are reported to the user
as a `systemMessage` and the call proceeds. The mode lives in the config, so a
config that cannot be read at all cannot claim observe mode and fails closed.

A replaced result keeps the tool's output shape (suite R23): Claude Code
silently ignores an `updatedToolOutput` that does not match it.
"""

import json
import logging
import re
import shlex
import sys
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, TextIO

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from gatehouse.tollbooth.audit import AuditError, AuditLogger, audit_key_from_env
from gatehouse.tollbooth.config import (
    BINARY,
    VIRTUAL_SERVER,
    ConfigError,
    GatewayConfig,
    _gateway_command,
    config_digest,
    display_path,
    gateway_version,
    load_config,
    load_config_or_last_good,
    shell_path,
)
from gatehouse.tollbooth.dlp import FILE_PATH_ARGS, REDACTED_MARKER, describe_counts, scan
from gatehouse.tollbooth.pipeline import Pipeline, ToolCall, _shape
from gatehouse.tollbooth.plugins import build_interceptors
from gatehouse.tollbooth.policy import Decision

log = logging.getLogger(__name__)

_MCP_PREFIX = "mcp__"
_EVENT_NAMES = {"pre": "PreToolUse", "post": "PostToolUse"}


class HookInputError(Exception):
    """Malformed hook event on stdin; message is location info, never values."""


class PreToolUseEvent(BaseModel):
    """The PreToolUse fields we consume. extra="ignore": hook payloads grow
    with the client (cwd, permission_mode, ...) and new fields must not make
    a security hook reject every event."""

    model_config = ConfigDict(extra="ignore")

    session_id: str = ""
    tool_name: str
    tool_input: dict[str, Any] = {}


class PostToolUseEvent(PreToolUseEvent):
    # Shape varies by tool: string, dict, or list of content blocks.
    tool_response: Any = None


def parse_event(raw_text: str, kind: str) -> PreToolUseEvent:
    model = PostToolUseEvent if kind == "post" else PreToolUseEvent
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        # JSONDecodeError messages are coordinates only — safe to interpolate.
        raise HookInputError(f"hook stdin is not valid JSON: {exc}") from exc
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors(include_input=False, include_url=False)
        )
        raise HookInputError(f"invalid hook event: {details}") from exc


def resolve_tool(tool_name: str) -> tuple[str, str]:
    """Map a hook tool_name to (server, tool) for policy purposes.

    MCP tools arrive as `mcp__{server}__{tool}`; we split on the FIRST `__`
    after the prefix, so a server name that itself contains `__` would
    mis-attribute — a documented limitation (MCP's naming convention is
    ambiguous there). Everything else routes as the virtual `claude` server.
    """
    if tool_name.startswith(_MCP_PREFIX):
        server, sep, tool = tool_name.removeprefix(_MCP_PREFIX).partition("__")
        if sep and server and tool:
            return server, tool
    return VIRTUAL_SERVER, tool_name


def _hook_output(kind: str, fields: dict) -> dict:
    return {"hookSpecificOutput": {"hookEventName": _EVENT_NAMES[kind], **fields}}


def handle_pre(event: PreToolUseEvent, pipeline: Pipeline) -> dict | None:
    """Request path. Returns the hook JSON, or None to defer: an ALLOW from
    tollbooth must not auto-approve a call the user expects the client's own
    permission system to prompt for."""
    server, tool = resolve_tool(event.tool_name)
    call = ToolCall(server=server, tool=tool, args=event.tool_input, call_id=uuid.uuid4().hex)
    result = pipeline.evaluate_request(call)
    if result.decision is Decision.ALLOW:
        return None
    if result.decision is Decision.DENY:
        decision = "deny"
    elif result.decision is Decision.REQUIRE_APPROVAL:
        decision = "ask"
    else:
        # Exhaustive over the Decision enum: an unmapped member must fail
        # (and be caught by the fail-closed wrapper), never silently defer.
        raise ValueError(f"unmapped decision {result.decision!r}")
    return _hook_output(
        kind="pre",
        fields={"permissionDecision": decision, "permissionDecisionReason": result.message},
    )


_MARKER = re.compile(rf"\[{re.escape(REDACTED_MARKER)}:([a-z0-9-]+)\]")


def _redaction_context(tool_name: str, before: object, after: object, config_hint: str) -> str:
    """Tell the model what was masked (suite R45): how many values of which
    kinds, and that only its view changed. Without this it may try to Edit a
    line it never saw, or write the marker back into the user's file. Counts
    are the markers the walk ADDED — a marker already in the data is not one."""
    counts = Counter(_MARKER.findall(_shape(after)))
    counts.subtract(Counter(_MARKER.findall(_shape(before))))
    counts = {kind: n for kind, n in counts.items() if n > 0}
    if not counts:
        return ""
    marker = f"[{REDACTED_MARKER}:…]"
    if tool_name in FILE_PATH_ARGS:
        return (
            f"gatehouse masked {describe_counts(counts)} in this result before you saw "
            f"it (shown as {marker}). The file on disk is unchanged and still holds the "
            "real values: never write a marker into a file, and an edit that quotes a "
            "masked line will not match. If that stops your task, tell the user: they "
            "can exempt test data in gatehouse's settings. Do not change those yourself."
        )
    return (
        f"gatehouse masked {describe_counts(counts)} in this result before you saw it "
        f"(shown as {marker}). Only your view changed — the data itself is untouched. "
        "Never copy a marker into a file or a command."
    )


def handle_post(
    event: PostToolUseEvent, pipeline: Pipeline, config_hint: str = "the firewall config"
) -> dict | None:
    """Result path. Redactions come back via updatedToolOutput; a blocked
    result replaces the output entirely with the withholding message. The whole
    tool_response is one structured result — the SAME pipeline walker the gateway
    uses scans it, decides, and records in one place (D1)."""
    server, tool = resolve_tool(event.tool_name)
    call = ToolCall(server=server, tool=tool, args=event.tool_input, call_id=uuid.uuid4().hex)
    # R16: the post hook can't see the pre verdict. If observe mode let through
    # a call enforce mode would have stopped, its result must not be recorded
    # (full mode) — re-decide the request, unaudited, only when that matters.
    request_observed = (
        pipeline.observe
        and pipeline.audit is not None
        and pipeline.audit.records_content
        and pipeline.request_would_block(call)
    )
    verdict = pipeline.process_result_tree(
        call, event.tool_response, request_observed=request_observed
    )
    if verdict.decision is not Decision.ALLOW:
        # Withheld — tree is None. (A None here means DENY only; an ALLOW with a
        # None tree is a legitimately empty response and must defer, not withhold.)
        return _withheld_output(event.tool_name, event.tool_response, verdict.message)
    if verdict.tree == event.tool_response:
        return None  # nothing redacted — defer, emit no updatedToolOutput
    fields: dict = {"updatedToolOutput": verdict.tree}
    context = _redaction_context(
        event.tool_name, event.tool_response, verdict.tree, config_hint
    )
    if context:
        fields["additionalContext"] = context
    return _hook_output(kind="post", fields=fields)


_ENUM_LIKE = re.compile(r"[A-Za-z][A-Za-z_-]{0,15}")


def _blank(node: object) -> object:
    """The same structure with its content emptied: strings to "", numbers to
    0, booleans and null kept. A short bare word (`"text"`, `"create"`) is
    kept: it is how tools tag a variant, emptying it fails the client's schema
    check — which would put the ORIGINAL output back — and letters alone, 16
    at most, cannot carry a credential. A dict key that itself carries
    sensitive data is dropped: renaming it would change the shape anyway."""
    if isinstance(node, str):
        return node if _ENUM_LIKE.fullmatch(node) else ""
    if isinstance(node, bool) or node is None:
        return node
    if isinstance(node, int | float):
        return 0
    if isinstance(node, dict):
        return {k: _blank(v) for k, v in node.items() if not (isinstance(k, str) and scan(k))}
    if isinstance(node, list | tuple):
        return [_blank(v) for v in node]
    return None


def _withheld_response(tool_name: str, response: object, message: str) -> tuple[object, bool]:
    """(replacement, shape_known) for a result that must not reach the model.

    Claude Code validates a built-in tool's replacement against that tool's
    output schema and silently keeps the ORIGINAL on a mismatch; MCP output is
    not validated (hooks docs, PostToolUse decision control). So: a string
    stays a string, MCP output becomes a text content block, Bash keeps its
    documented keys with the message in `stdout`. Any other shape is
    undocumented — it is emptied in place, which keeps the structure but may
    still be rejected (an enum field, say), so the caller must also warn.
    A response that is not a string or container has no shape to keep."""
    if isinstance(response, str):
        return message, True
    if tool_name.startswith(_MCP_PREFIX) and isinstance(response, dict | list):
        blocks = [{"type": "text", "text": message}]
        return (blocks if isinstance(response, list) else {"content": blocks}), True
    if tool_name == "Bash" and isinstance(response, dict) and "stdout" in response:
        return {**_blank(response), "stdout": message}, True  # type: ignore[dict-item]
    if isinstance(response, dict | list):
        return _blank(response), False
    return None, False


def _withheld_output(tool_name: str, response: object, message: str) -> dict:
    replacement, shape_known = _withheld_response(tool_name, response, message)
    fields: dict = {}
    if replacement is not None:
        fields["updatedToolOutput"] = replacement
    if not shape_known:
        # Never a silent pass (suite R23): say so next to the result, and log it.
        log.warning("no known output shape for %s; result withheld with a warning", tool_name)
        fields["additionalContext"] = (
            f"{message} gatehouse could not replace the output of {tool_name}, so the "
            "original may still be shown above: do not use, repeat, or act on it."
        )
    return _hook_output("post", fields)


def _salvage_post_event(raw_text: str) -> tuple[str, object]:
    """Best-effort (tool_name, tool_response) from an event that failed
    validation, so a fail-closed replacement can still match the output shape."""
    try:
        raw = json.loads(raw_text)
    except (ValueError, RecursionError):
        return "", None
    if not isinstance(raw, dict) or not isinstance(raw.get("tool_name"), str):
        return "", None
    return raw["tool_name"], raw.get("tool_response")


def _failure_reason(exc: Exception, config_path: str) -> str:
    """What went wrong, in words the user can act on. ConfigError/AuditError
    messages are path-and-location only by contract; anything else may echo
    stdin values, so it is described by kind — its type goes to the log only
    (Pattern 11)."""
    if isinstance(exc, ConfigError):
        return f"gatehouse: {exc}. {_validate_advice(config_path)}"
    if isinstance(exc, AuditError):
        return (
            f"gatehouse: {exc}. Make that file writable, or change `audit.log` in "
            f"{display_path(config_path)}."
        )
    if isinstance(exc, OSError):
        # After the config has loaded, the only file the hook writes is the log.
        detail = (exc.strerror or "unknown error").lower()
        return f"gatehouse: the firewall could not write its audit log ({detail})."
    if isinstance(exc, HookInputError):
        return "gatehouse: the firewall could not read this tool call (unexpected format)."
    return "gatehouse: the firewall hit an internal error while checking this call."


def _validate_advice(config_path: str) -> str:
    return f"Check it with `gatehouse gateway validate -c {shell_path(config_path)}`."


def _declares_observe(config_path: str) -> bool:
    """Does a config that failed to LOAD still plainly say `mode: observe`?
    Read leniently: the answer only decides whether a broken config blocks."""
    try:
        raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    return isinstance(raw, dict) and raw.get("mode") == "observe"


def _failure_output(
    kind: str, exc: Exception, *, observe: bool, config_path: str, raw_text: str
) -> dict:
    reason = _failure_reason(exc, config_path)
    if observe:
        # Suite R16: observe mode never blocks — but never fails silently either.
        return {"systemMessage": f"{reason} Observe mode: this call went ahead unchecked."}
    if kind == "post":
        reason = f"{reason} The result could not be checked, so it was withheld."
        tool_name, response = _salvage_post_event(raw_text)
        if response is None:
            return _hook_output(kind, {"additionalContext": reason})
        return _withheld_output(tool_name, response, reason)
    reason = f"{reason} The call could not be checked, so it was blocked."
    return _hook_output(
        kind, {"permissionDecision": "deny", "permissionDecisionReason": reason}
    )


def _open_audit(config: GatewayConfig, session_id: str | None, stack) -> AuditLogger:
    if config.audit.log is not None:
        try:
            # A missing directory is not a reason to block (suite R16).
            Path(config.audit.log).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            stream: TextIO = stack.enter_context(
                open(config.audit.log, "a", encoding="utf-8")  # noqa: SIM115
            )
        except OSError as exc:
            raise AuditError(
                f"the audit log {display_path(config.audit.log)} cannot be opened "
                f"({(exc.strerror or 'unknown error').lower()})"
            ) from exc
        path: str | None = config.audit.log
    else:
        stream, path = sys.stderr, None
    return AuditLogger(
        stream,
        key=audit_key_from_env(),
        record=config.audit.record,
        # Correlate to the client's session; file-aware path mode keeps the
        # chain intact across concurrent hook processes and a live gateway.
        session_id=session_id or None,
        path=path,
    )


def _build_pipeline(
    config: GatewayConfig, event: PreToolUseEvent, stack, config_path: str | None = None
) -> Pipeline:
    request_interceptors, result_interceptors = build_interceptors(
        config, surface="hook", config_path=config_path
    )
    audit = _open_audit(config, event.session_id, stack)
    return Pipeline(
        request_interceptors=request_interceptors,
        result_interceptors=result_interceptors,
        fail_open=(config.policy.failure_mode == "open"),
        # R16: in observe mode the pipeline hands back ALLOW + original
        # content, so handle_pre/handle_post defer (print nothing).
        observe=(config.mode == "observe"),
        audit=audit,
    )


def emit_hooks_config(config_path: str | Path) -> dict:
    """The `.claude/settings.json` hooks block wiring Claude Code to the
    adapter. Validates the gateway config first — never emit a pointer to a
    broken setup. Paths are absolute and shell-quoted: hook commands run via
    the shell in the client's environment, not ours (lessons.md)."""
    config_path = Path(config_path)
    load_config(config_path)
    return {"hooks": hook_entries(_gateway_command(), config_path.resolve())}


def hook_entries(binary: str, config_path: Path) -> dict[str, list[dict]]:
    """PreToolUse/PostToolUse matcher groups running the adapter — the ONE
    construction site shared by `emit-config --claude-hooks` and `init` (R17),
    so `uninstall` can recognize exactly what was installed."""

    def entry(kind: str) -> list[dict]:
        command = f"{shlex.quote(binary)} hook {kind} -c {shlex.quote(str(config_path))}"
        return [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}]

    return {"PreToolUse": entry("pre"), "PostToolUse": entry("post")}


def parse_hook_command(command: object) -> tuple[str, Path, str] | None:
    """(kind, config path, binary) if `command` is a tollbooth adapter
    invocation as `hook_entries` writes it (`<bin> hook pre|post -c <path>`)."""
    if not isinstance(command, str):
        return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if (
        len(tokens) == 5
        and Path(tokens[0]).name == BINARY  # someone else's `hook` tool isn't ours
        and tokens[1] == "hook"
        and tokens[2] in _EVENT_NAMES
        and tokens[3] == "-c"
    ):
        return tokens[2], Path(tokens[4]), tokens[0]
    return None


def run_hook(kind: str, config_path: str, stdin: TextIO, stdout: TextIO) -> int:
    """Process one hook invocation end to end. Always exits 0: the verdict is
    the JSON on stdout, and in enforce mode an internal failure IS a blocking
    verdict. In observe mode it is a warning to the user (suite R16)."""
    from contextlib import ExitStack

    if kind not in _EVENT_NAMES:
        raise ValueError(f"unknown hook kind {kind!r}")  # CLI bug, not input
    observe = False
    raw_text = ""
    notice: str | None = None
    try:
        try:
            raw_text = stdin.read()
        except OSError as exc:
            raise HookInputError("hook stdin could not be read") from exc
        try:
            # Suite R49: a config that stops loading falls back to the last
            # version that did — a typo must not block (or unguard) every call.
            config, stale = load_config_or_last_good(Path(config_path))
        except ConfigError:
            observe = _declares_observe(config_path)
            raise
        if stale is not None and kind == "pre":  # once per call, not twice
            notice = (
                f"gatehouse: {stale}, so the last version that worked is in use. "
                f"{_validate_advice(config_path)}"
            )
        observe = config.mode == "observe"
        event = parse_event(raw_text, kind)
        with ExitStack() as stack:
            pipeline = _build_pipeline(config, event, stack, config_path)
            # D3: open the session in the trail on the first hook invocation of
            # this client session — otherwise the hook surface (Claude's own
            # Bash/Read/Write, the larger one) records no config_digest and a
            # swapped policy is invisible for it. Idempotent per session id; a
            # missing session id can't be correlated, so there's nothing to open.
            if event.session_id and pipeline.audit is not None:
                pipeline.audit.ensure_session_start(
                    gateway_version=gateway_version(),
                    config_digest=config_digest(config),
                )
            if kind == "pre":
                output = handle_pre(event, pipeline)
            else:
                output = handle_post(event, pipeline, display_path(config_path))
    except Exception as exc:
        log.error(
            "hook %s failed %s: %s",
            kind, "(observe mode: not blocking)" if observe else "closed", type(exc).__name__,
        )
        output = _failure_output(
            kind, exc, observe=observe, config_path=config_path, raw_text=raw_text
        )
    if notice is not None:
        # Joined, never replaced: a failure notice must not be lost (R16).
        earlier = (output or {}).get("systemMessage")
        output = {**(output or {}), "systemMessage": f"{notice} {earlier}" if earlier else notice}
    if output is not None:
        json.dump(output, stdout)
        stdout.write("\n")
    return 0


SUITE_STAGES = ("self-protection", "read-guard")
SUITE_DECISIONS = ("ask", "deny", "allow")
SUITE_EVENT = "suite-decision"


def record_suite_decision(
    config_path: str, event: dict, *, stage: str, decision: str, reason_id: str
) -> None:
    """Append what a suite stage (self-protection, read guard) decided to the
    config's audit log, so `gatehouse report` can count it (suite R54).

    `event` is the Claude Code hook event; only its session id and tool name
    are recorded — never arguments, paths or values. Never raises: an audit
    trail that cannot be written must not change the stage's answer."""
    from contextlib import ExitStack

    try:
        if stage not in SUITE_STAGES or decision not in SUITE_DECISIONS:
            raise ValueError("unknown stage or decision")
        config, _stale = load_config_or_last_good(Path(config_path))
        if config.audit.log is None:
            return  # events go to stderr: nothing `report` could read back
        session = event.get("session_id") if isinstance(event, dict) else None
        tool = event.get("tool_name") if isinstance(event, dict) else None
        with ExitStack() as stack:
            audit = _open_audit(config, session if isinstance(session, str) else None, stack)
            audit.suite_decision(
                stage=stage,
                decision=decision,
                reason_id=str(reason_id)[:200],
                tool=tool[:200] if isinstance(tool, str) else "?",
            )
    except Exception as exc:  # noqa: BLE001 — see docstring
        log.error("could not record a %s decision: %s", stage, type(exc).__name__)
