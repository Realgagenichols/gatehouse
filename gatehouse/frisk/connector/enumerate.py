"""Connect, handshake, enumerate, normalize — with loud, token-safe failure (R1–R6, S3)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from gatehouse.frisk.connector.target import RemoteTarget, StdioTarget, Target
from gatehouse.frisk.core import ingest
from gatehouse.frisk.core.models import Inventory, Item
from gatehouse.frisk.core.sanitize import c0_escape

# Page cap per list kind (R10). MCP lists are paginated by an opaque server-chosen
# `nextCursor`, so a hostile server can hand out cursors forever; the cap is what ends that.
# 100 pages is far above anything honest (SDK servers page at 50–100 items, so this is
# thousands of definitions) and small enough to finish inside the wall-clock timeout.
# Reaching it is never silent: the kind is recorded in `Inventory.truncated`, which D7
# turns into a HIGH finding.
MAX_PAGES = 100

log = logging.getLogger(__name__)

# Why a server could not be checked. Stable machine names: they go into JSON as `error_kind`
# next to the sentence a person reads, and callers branch on them.
NOT_FOUND = "not-found"  # the command does not exist
EXITED = "exited"  # the server process ended before it answered
TIMEOUT = "timeout"  # nothing came back within the time allowed
AUTH_REQUIRED = "auth-required"  # HTTP 401
FORBIDDEN = "forbidden"  # HTTP 403
CONNECT = "connect"  # the host could not be reached
PROTOCOL = "protocol"  # it answered, but not with a usable MCP reply
OTHER = "other"
ERROR_KINDS = (NOT_FOUND, EXITED, TIMEOUT, AUTH_REQUIRED, FORBIDDEN, CONNECT, PROTOCOL, OTHER)


class ConnectorError(Exception):
    """A server could not be checked. The message is one plain reason, safe to print: it is
    built from the target's label and fixed wording only — never target bytes, exception
    text, exception type names, or auth tokens (cross-cutting Pattern 11, S3). ``kind`` is
    one of ERROR_KINDS."""

    def __init__(self, message: str, kind: str = OTHER) -> None:
        super().__init__(message)
        self.kind = kind


def enumerate_target(target: Target, *, timeout: float | None = None) -> Inventory:
    """Synchronously enumerate a target into an Inventory. Fails loudly (R6): on any error it
    raises ConnectorError — it never returns a partial or empty Inventory that a caller might
    mistake for a clean 'no findings' result. ``timeout`` is a hard wall-clock bound on the
    whole handshake+enumeration (the sandbox's outer containment, R4)."""
    import anyio

    try:
        return anyio.run(_enumerate, target, timeout)
    except ConnectorError:
        raise
    except BaseException as exc:  # noqa: BLE001 — boundary: convert to a safe, loud error
        raise _explain(exc, target, timeout) from None


def _causes(exc: BaseException, depth: int = 0) -> list[BaseException]:
    """The concrete exceptions inside (possibly nested) ExceptionGroups."""
    if isinstance(exc, BaseExceptionGroup) and depth < 10:
        return [cause for inner in exc.exceptions for cause in _causes(inner, depth + 1)]
    return [exc]


def _name(target: Target) -> str:
    """What to call the target in a sentence: the command as typed, or host[:port]."""
    name = target.label.split(":", 1)[1].removeprefix("http://").removeprefix("https://")
    return c0_escape(name)


def _explain(
    exc: BaseException,
    target: Target,
    timeout: float | None,
    fallback: str = "it could not be checked (unexpected error)",
) -> ConnectorError:
    """Turn whatever went wrong into one plain reason and a stable kind.

    Decided from the exception's TYPE and, for HTTP, its status code. Its text is never
    used: it can carry the URL, and the URL can carry a credential (S3). The type name goes
    to the debug log only.
    """
    causes = _causes(exc)
    log.debug("connector failure: %s", ", ".join(type(c).__name__ for c in causes))
    for cause in causes:  # a reason someone already worked out wins
        if isinstance(cause, ConnectorError):
            return cause
    remote = isinstance(target, RemoteTarget)
    for cause in causes:
        status = getattr(getattr(cause, "response", None), "status_code", None)
        if status == 401:
            return ConnectorError("needs sign-in (HTTP 401)", AUTH_REQUIRED)
        if status == 403:
            return ConnectorError("access denied (HTTP 403)", FORBIDDEN)
        if isinstance(status, int):
            return ConnectorError(f"the server answered HTTP {status}", PROTOCOL)
    for cause in causes:
        if isinstance(cause, FileNotFoundError) and not remote:
            return ConnectorError(f"command not found: {_name(target)}", NOT_FOUND)
        if remote and (
            isinstance(cause, ConnectionError) or type(cause).__name__.startswith("Connect")
        ):
            return ConnectorError(f"could not connect to {_name(target)}", CONNECT)
        if isinstance(cause, TimeoutError) or type(cause).__name__.endswith("Timeout"):
            within = f"within {timeout:g}s" if timeout is not None else "in time"
            return ConnectorError(f"no response {within}", TIMEOUT)
        if type(cause).__name__ == "McpError":
            # The SDK reports a closed pipe as an error on the pending request.
            if not remote and getattr(getattr(cause, "error", None), "code", None) == -32000:
                return ConnectorError("the server exited before it answered", EXITED)
            return ConnectorError(fallback, PROTOCOL)
    return ConnectorError(fallback, OTHER)


# Time the MCP SDK needs to shut a server down after the deadline: close stdin and wait, then
# SIGTERM the server's process group and wait, then SIGKILL it (2 s + 2 s in mcp 1.27).
SHUTDOWN_GRACE = 10.0


async def _enumerate(target: Target, timeout: float | None = None) -> Inventory:
    import anyio

    if timeout is None:
        return await _enumerate_inner(target)
    # The deadline applies INSIDE the connection (see _enumerate_inner), so on expiry the SDK's
    # shutdown still runs and kills the server's whole process group. Wrapping the connection
    # itself in the deadline cancelled that shutdown and orphaned any server that ignored
    # SIGTERM — an untrusted process left running after the scan. The outer bound only stops
    # a shutdown that itself hangs.
    with anyio.fail_after(timeout + SHUTDOWN_GRACE):
        return await _enumerate_inner(target, timeout)


async def _enumerate_inner(target: Target, timeout: float | None = None) -> Inventory:
    import anyio

    async with _open_transport(target) as (read_stream, write_stream):
        with anyio.fail_after(timeout):
            return await _enumerate_session(target, read_stream, write_stream)


async def _enumerate_session(target: Target, read_stream, write_stream) -> Inventory:
    from mcp import ClientSession

    async with ClientSession(read_stream, write_stream) as session:
        try:
            init = await session.initialize()
        except Exception as exc:
            raise _explain(
                exc, target, None, "the server did not complete the MCP handshake"
            ) from None

        caps = init.capabilities
        items: list[Item] = []
        truncated: list[str] = []
        for kind, list_page, convert in (
            ("tools", session.list_tools, _tool_item),
            ("resources", session.list_resources, _resource_item),
            ("prompts", session.list_prompts, _prompt_item),
        ):
            if getattr(caps, kind, None) is None:
                continue
            entries, complete = await _list_all(list_page, kind, target)
            items.extend(convert(entry) for entry in entries)
            if not complete:
                truncated.append(kind)

        return Inventory(items=items, server_info=_server_info(init), truncated=truncated)


async def _list_all(list_page: Any, kind: str, target: Target) -> tuple[list[Any], bool]:
    """Follow `nextCursor` until the server stops sending one, or MAX_PAGES (R10).

    Returns the entries and whether the listing is COMPLETE. Stopping at page 1 left every
    later definition unscanned and unlocked — the cheapest full bypass there was: put the
    payload on page 2.
    """
    entries: list[Any] = []
    cursor: str | None = None
    for _ in range(MAX_PAGES):
        result = await _guard(list_page(cursor), f"list {kind}", target)
        entries.extend(getattr(result, kind))
        cursor = getattr(result, "nextCursor", None)
        if not cursor:
            return entries, True
    return entries, False


async def _guard(coro: Any, phase: str, target: Target) -> Any:
    try:
        return await coro
    except Exception as exc:
        raise _explain(exc, target, None, f"the server failed to {phase}") from None


def _errlog() -> Any:
    """Where the server's stderr goes: ours, as it is NOW.

    The SDK's default is `sys.stderr` captured when its module was first imported. If that
    stream has since been replaced and closed (an embedding program, a test harness), every
    spawn fails before the server starts — which read as "could not be checked" for a server
    that was never tried.
    """
    import subprocess
    import sys

    for stream in (sys.stderr, sys.__stderr__):
        try:
            stream.fileno()
        except (AttributeError, ValueError, OSError):
            continue
        return stream
    return subprocess.DEVNULL


@asynccontextmanager
async def _open_transport(target: Target):
    if isinstance(target, StdioTarget):
        from mcp import StdioServerParameters
        from mcp.client.stdio import stdio_client

        params = StdioServerParameters(
            command=target.command,
            args=list(target.args),
            env=dict(target.env),
            cwd=target.cwd,
        )
        async with stdio_client(params, errlog=_errlog()) as (read_stream, write_stream):
            yield read_stream, write_stream
    elif isinstance(target, RemoteTarget):
        headers = (
            {"Authorization": f"Bearer {target.auth_token}"} if target.auth_token else None
        )
        transport = target.transport
        if transport in ("auto", "http"):
            import mcp.client.streamable_http as sh

            # The SDK renamed streamablehttp_client → streamable_http_client and moved
            # header injection onto a caller-supplied httpx client; support both APIs.
            new_client = getattr(sh, "streamable_http_client", None)
            if new_client is not None:
                import httpx

                # Mirror the SDK's own defaults (30s request / 300s SSE read).
                async with httpx.AsyncClient(
                    follow_redirects=True,
                    headers=headers,
                    timeout=httpx.Timeout(30.0, read=300.0),
                ) as client, new_client(target.url, http_client=client) as streams:
                    # streamable-http yields (read, write, get_session_id)
                    yield streams[0], streams[1]
            else:
                async with sh.streamablehttp_client(target.url, headers=headers) as streams:
                    yield streams[0], streams[1]
        elif transport == "sse":
            from mcp.client.sse import sse_client

            async with sse_client(target.url, headers=headers) as (read_stream, write_stream):
                yield read_stream, write_stream
        else:
            raise ConnectorError(f"unknown transport {transport!r}")
    else:  # pragma: no cover — exhaustive
        raise ConnectorError("unsupported kind of server")


# Normalization + canonical bytes live in frisk.core.ingest — the single source of truth
# shared with the playground (R23). The connector only converts SDK models to plain dicts.


def _tool_item(tool: Any) -> Item:
    return ingest.tool_item(_payload(tool))


def _resource_item(resource: Any) -> Item:
    return ingest.resource_item(_payload(resource))


def _prompt_item(prompt: Any) -> Item:
    return ingest.prompt_item(_payload(prompt))


def _payload(model: Any) -> dict[str, Any]:
    return model.model_dump(mode="json", exclude_none=True)


def _server_info(init: Any) -> dict[str, Any]:
    info: dict[str, Any] = {}
    server = getattr(init, "serverInfo", None)
    if server is not None:
        info["name"] = getattr(server, "name", None)
        info["version"] = getattr(server, "version", None)
    instructions = getattr(init, "instructions", None)
    if instructions:
        info["instructions"] = instructions
    return {k: v for k, v in info.items() if v is not None}
