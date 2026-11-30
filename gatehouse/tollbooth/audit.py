"""Structured audit logging: one JSONL event per gateway decision (S1).

Events record WHAT was decided (server, tool, decision, rule/pattern id) and
never WHY-payloads (argument or content values). M3 makes the log tamper-
evident (R8): every event carries a monotonic `seq` and a `prev` field holding
the SHA-256 hash of the preceding event line, so edits, deletions, and
reordering break the chain.
"""

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from gatehouse.tollbooth.paths import display_path

# v3 (R16): decision events may carry `observed` — what enforce mode WOULD have
# done when the gateway ran in observe mode. `decision` still records what
# actually happened (allow), so the record never disagrees with enforcement.
SCHEMA_VERSION = 3
OBSERVED_OUTCOMES = ("deny", "require-approval", "redact", "withhold")
# `prev` of the first event in a file. A chain truncated back to its first
# event still verifies — end-truncation is detected by comparing the chain
# head reported by `verify` against an externally recorded head.
GENESIS = "genesis"


# json.loads on a hostile line raises more than JSONDecodeError: ValueError for
# an integer over 4300 digits, RecursionError for deep nesting. Every reader of
# a log catches (ValueError, RecursionError) — JSONDecodeError is a ValueError.


def _read_lines(path: Path) -> list[str | None]:
    """Every line of a log, framed exactly as the writer's tail reader frames
    it: split the BYTES on '\n', decode each line on its own. None marks a
    line that is not UTF-8 — damage to report, not a reason to crash — and
    nothing is translated (a '\r' stays in the line the chain hashes)."""
    try:
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise AuditUnreadable(f"there is no audit log at {display_path(path)}") from exc
    except OSError as exc:
        raise AuditUnreadable(
            f"the audit log {display_path(path)} cannot be read "
            f"({(exc.strerror or 'unknown error').lower()})"
        ) from exc
    raw = data.split(b"\n")
    if raw and raw[-1] == b"":
        raw.pop()  # trailing newline, not an empty record
    lines: list[str | None] = []
    for chunk in raw:
        try:
            lines.append(chunk.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(None)
    return lines


def _split_lines(text: str) -> list[str]:
    """Frame events on '\\n' ONLY — the writer's framing. str.splitlines()
    also splits on U+2028/U+2029/U+0085, which json.dumps(ensure_ascii=False)
    leaves raw inside strings, so an upstream-controlled value containing one
    would make a self-written log unverifiable (section-2 review finding)."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # trailing newline, not an empty record
    return lines


class AuditError(Exception):
    """Audit trail problem (unreadable/invalid log). Messages carry the path
    and location, never line contents — a log fed back to us is external
    input that may embed payloads (Pattern 11)."""


class AuditUnreadable(AuditError):
    """The log is missing or cannot be opened — which says nothing about
    whether its contents are intact."""


# Bytes read from the END of the log to find the chain head (R18). One window
# holds hundreds of metadata events; it grows only when a single line (a
# full-mode payload) or a run of damage is longer than the window.
TAIL_CHUNK = 64 * 1024
# Written by a logger that found damage at the tail and started a new chain
# segment after it (R16). `verify_chain` accepts unparseable lines ONLY when
# such an event follows them and links to the last valid event — and reports
# them, so a recovery is never a silent repair.
RECOVERY_EVENT = "chain-recovery"
CONFIG_CHANGE_EVENT = "config-change"


def _event_seq(line: str) -> int | None:
    """The seq of a resumable event line, or None if the line is not one.
    The SAME test `verify_chain` applies to a line (an object with `seq` and
    `prev`): a line the verifier would call damage must never be linked to."""
    try:
        event = json.loads(line)
        seq = event["seq"]
        _ = event["prev"], event.get
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return None
    # bool is an int subclass — a tampered `"seq": true` must not resume.
    return seq if isinstance(seq, int) and not isinstance(seq, bool) else None


@dataclass(frozen=True)
class _Tail:
    """What the end of a non-empty log looks like to a writer about to append."""

    seq: int | None  # last valid event; None when the log holds no valid event
    line: str | None
    corrupt: int  # unparseable lines after that event
    unterminated: bool  # the file does not end in a newline (torn write)


def _read_tail(path: Path) -> _Tail | None:
    """Find the last valid event by reading BACKWARDS from the end of the log,
    so the cost does not grow with the log (R18). None: missing or empty."""
    try:
        with open(path, "rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            if size == 0:
                return None
            window = TAIL_CHUNK
            while True:
                start = max(0, size - window)
                handle.seek(start)
                data = handle.read(size - start)
                unterminated = not data.endswith(b"\n")
                if start > 0:
                    # The window opens mid-line: drop that partial first line.
                    _, newline, data = data.partition(b"\n")
                    if not newline:
                        window *= 4
                        continue
                lines = data.split(b"\n")
                if not unterminated:
                    lines.pop()  # trailing newline, not an empty record
                for corrupt, raw in enumerate(reversed(lines)):
                    try:
                        line = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    seq = _event_seq(line)
                    if seq is not None:
                        return _Tail(seq, line, corrupt, unterminated)
                if start == 0:
                    return _Tail(None, None, len(lines), unterminated)
                window *= 4
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AuditUnreadable(
            f"the audit log {display_path(path)} cannot be read "
            f"({(exc.strerror or 'unknown error').lower()})"
        ) from exc


def tail_state(path: str | Path) -> tuple[int, str] | None:
    """(seq, raw line) of the last event in an existing log, or None if the
    file is missing or empty. Strict: raises when the log does not END in a
    valid event (a file-aware AuditLogger recovers from that by itself)."""
    path = Path(path)
    tail = _read_tail(path)
    if tail is None:
        return None
    if tail.seq is None or tail.line is None or tail.corrupt:
        # Path only — never the line itself (Pattern 11).
        raise AuditError(
            f"the last line of {display_path(path)} is not a readable audit event, so "
            "logging cannot carry on from it"
        )
    return tail.seq, tail.line


@dataclass(frozen=True)
class Recovery:
    """A run of unparseable lines the chain was restarted after (R16)."""

    line: int  # 1-based line number of the first unparseable line
    skipped_lines: int


@dataclass(frozen=True)
class ChainHead:
    """Where a verified chain ends. Record (seq, digest) externally to detect
    end-truncation — a chain cut back to any earlier event still verifies."""

    events: int
    seq: int | None  # None for an empty log
    digest: str
    # Damage the chain was restarted after. The links hold, but events may be
    # missing where each run sits — callers must surface these, never hide them.
    recovered: tuple[Recovery, ...] = ()


def verify_chain(path: str | Path, key: bytes | None = None) -> ChainHead:
    """Validate the audit chain (R8): every line parses, seq is gapless, and
    each `prev` matches the digest of the preceding line. Raises AuditError at
    the first break — naming path/line/seq only, never event contents.

    Unparseable lines are tolerated only when a `chain-recovery` event follows
    them and continues seq/prev from the last valid event (R16); each such run
    is returned in `ChainHead.recovered`.
    """
    path = Path(path)
    shown = display_path(path)
    prev = GENESIS
    expected_seq = 0
    lines = _read_lines(path)
    events = 0
    recovered: list[Recovery] = []
    damaged: list[int] = []  # line numbers of a run not (yet) followed by a recovery

    def invalid(lineno: int) -> AuditError:
        return AuditError(f"line {lineno} of {shown} is not a readable audit event")

    for lineno, line in enumerate(lines, start=1):
        try:
            event = json.loads(line)  # a None (undecodable) line raises TypeError
            seq = event["seq"]
            claimed_prev = event["prev"]
            kind = event.get("event")
        except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
            damaged.append(lineno)
            continue
        assert line is not None
        if damaged:
            if kind != RECOVERY_EVENT:
                raise invalid(damaged[0])
            recovered.append(Recovery(line=damaged[0], skipped_lines=len(damaged)))
            damaged = []
        events += 1
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise AuditError(f"line {lineno} of {shown} has no valid position number")
        if seq != expected_seq:
            raise AuditError(
                f"line {lineno} of {shown} is out of order (an event before it was "
                "removed or moved)"
            )
        if claimed_prev != prev:
            raise AuditError(
                f"line {lineno} of {shown} does not follow from the line before it (an "
                "earlier event was changed, removed or moved)"
            )
        if key is not None and not _mac_ok(line, key):
            raise AuditError(
                f"line {lineno} of {shown} is not signed with this key, or was changed after "
                "it was written (a log kept with a key from before gatehouse signed each "
                "event will not verify: archive it and start a new one)"
            )
        prev = _line_digest(line, key)
        expected_seq = seq + 1

    if damaged:
        raise invalid(damaged[0])
    if not lines:
        return ChainHead(events=0, seq=None, digest=GENESIS)
    return ChainHead(
        events=events,
        seq=expected_seq - 1 if events else None,
        digest=prev,
        recovered=tuple(recovered),
    )


def _read_events(path: str | Path) -> list[dict]:
    """Parse a JSONL audit log. Loud on malformed lines — line number only,
    never content (Pattern 11). Does NOT verify the chain; use verify_chain."""
    path = Path(path)
    parsed: list[dict] = []
    damaged: int | None = None  # first unparseable line not yet followed by a recovery
    for lineno, line in enumerate(_read_lines(path), start=1):
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise TypeError("not an object")
        except (ValueError, RecursionError, TypeError):
            damaged = damaged or lineno
            continue
        if damaged is not None and event.get("event") != RECOVERY_EVENT:
            break
        damaged = None  # damage a writer recovered from (R16) is skipped
        parsed.append(event)
    if damaged is not None:
        raise AuditError(
            f"line {damaged} of {display_path(path)} is not a readable audit event"
        )
    return parsed


def _event_ts(event: dict) -> datetime | None:
    """Best-effort event timestamp. The log is external input even though we
    wrote it: a naive ts (foreign tool, tampering) is normalized to UTC so
    time filters can't crash; unparseable ts → None (excluded by filters —
    verify_chain is the integrity backstop)."""
    try:
        ts = datetime.fromisoformat(event["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


def _as_utc(bound: datetime) -> datetime:
    # Naive bounds are operator shorthand for UTC; event ts are always aware.
    return bound if bound.tzinfo is not None else bound.replace(tzinfo=UTC)


def query_events(
    path: str | Path,
    *,
    server: str | None = None,
    tool: str | None = None,
    decision: str | None = None,
    session: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[dict]:
    """Filter audit events (R11). Field filters are exact matches; events
    lacking a filtered field (e.g. session-start has no decision) are excluded
    by that filter. since/until are inclusive; events without a parseable ts
    are excluded by time filters — run `audit verify` for integrity."""
    matched = []
    for event in _read_events(path):
        if server is not None and event.get("server") != server:
            continue
        if tool is not None and event.get("tool") != tool:
            continue
        if decision is not None and event.get("decision") != decision:
            continue
        if session is not None and event.get("session") != session:
            continue
        if since is not None or until is not None:
            ts = _event_ts(event)
            if ts is None:
                continue
            if since is not None and ts < _as_utc(since):
                continue
            if until is not None and ts > _as_utc(until):
                continue
        matched.append(event)
    return matched


# Escape C0 controls + DEL in rendered fields: tool names and (full-mode)
# content are upstream-controlled, and replay is read mid-incident — raw
# ANSI/newlines could fabricate or hide timeline lines (section-4 review).
_CONTROL_ESCAPES = {c: f"\\x{c:02x}" for c in (*range(0x20), *range(0x7F, 0xA0))}
# Bidi embeddings/overrides/isolates and directional marks can visually reorder
# a rendered line (a finding next to the wrong tool name) — escape them too.
_CONTROL_ESCAPES.update(
    {c: f"\\u{c:04x}" for c in (0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))}
)


def _safe(value: object) -> str:
    return str(value).translate(_CONTROL_ESCAPES)


def _render_event(event: dict) -> list[str]:
    ts = _safe(event.get("ts", "?"))
    kind = event.get("event", "?")
    if kind == "session-start":
        version = _safe(event.get("gateway_version", "?"))
        digest = _safe(event.get("config_digest", "?"))
        return [f"{ts}  session started — gateway {version}, config {digest[:12]}…"]
    if kind == CONFIG_CHANGE_EVENT:
        digest = _safe(event.get("config_digest", "?"))
        return [f"{ts}  config changed mid-session — now {digest[:12]}…"]
    target = f"{_safe(event.get('server', '?'))}/{_safe(event.get('tool', '?'))}"
    reason = event.get("reason_id")
    suffix = f" ({_safe(reason)})" if reason else ""
    call_id = event.get("call_id")
    call = f" [call {_safe(str(call_id)[:8])}]" if call_id else ""
    lines = [
        f"{ts}  {_safe(event.get('path', '?')):7s} {target} → "
        f"{_safe(event.get('decision', '?'))}{suffix}{call}"
    ]
    if "args" in event:
        # json.dumps escapes all C0 controls on its own.
        lines.append(f"        args: {json.dumps(event['args'], ensure_ascii=False)}")
    if "content" in event:
        lines.append(f"        content: {_safe(event['content'])}")
    return lines


def replay_session(path: str | Path, session_id: str) -> str:
    """Chronological timeline of one session (R11). Renders recorded payloads
    when present; a metadata-only session renders as a decision timeline."""
    events = query_events(path, session=session_id)
    if not events:
        raise AuditError(
            f"nothing is recorded for session {session_id!r} in {display_path(path)}"
        )
    lines = [f"session {session_id} — {len(events)} event(s)"]
    for event in events:
        lines.extend(_render_event(event))
    return "\n".join(lines)


def audit_key_from_env() -> bytes | None:
    """Chain key from GATEHOUSE_AUDIT_KEY (env, never a CLI flag); the older
    TOLLBOOTH_AUDIT_KEY is still read when that is unset. With a key, chain
    hashes are HMAC-SHA-256 — a rewritten file can't forge a valid chain
    without it. The key itself is never logged or echoed."""
    raw = os.environ.get("GATEHOUSE_AUDIT_KEY") or os.environ.get("TOLLBOOTH_AUDIT_KEY")
    return raw.encode("utf-8") if raw else None


_MAC_SUFFIX = re.compile(r',"mac":"([0-9a-f]{64})"\}$')


def _mac_key(key: bytes) -> bytes:
    """A key of its own for per-line signatures, derived from the audit key, so the two uses
    (chain links, line signatures) never share one."""
    return hmac.new(key, b"gatehouse audit line signature", hashlib.sha256).digest()


def _sign(line: str, key: bytes | None) -> str:
    """With a key, append the line's own HMAC as its last field. The chain authenticates a line
    only through the NEXT line's `prev`, so without this the newest event could be rewritten
    and the log would still verify (review W4)."""
    if key is None:
        return line
    mac = hmac.new(_mac_key(key), line.encode("utf-8"), hashlib.sha256).hexdigest()
    return f'{line[:-1]},"mac":"{mac}"}}'


def _mac_ok(line: str, key: bytes) -> bool:
    """Whether the line ends in a signature that matches it. A missing or malformed signature
    is a failure: with a key, every line is signed (cold review W5 — accepting unsigned lines
    let the newest one be rewritten without its signature)."""
    match = _MAC_SUFFIX.search(line)
    if match is None:
        return False
    body = line[: match.start()] + "}"
    expected = hmac.new(_mac_key(key), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, match.group(1))


def _line_digest(line: str, key: bytes | None) -> str:
    """Chain hash of one event line (no trailing newline), over UTF-8 bytes."""
    data = line.encode("utf-8")
    if key is not None:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


class AuditLogger:
    """Writes one JSON object per line to a text stream; lines form a hash
    chain (R8). seq/prev state is guarded by the same lock that serializes
    writes — concurrent tool calls share one stream (Pattern 8).

    With `path` set (M4/R15), the logger is file-aware: every emit takes an
    exclusive flock and re-seeds seq/prev from the file tail when another
    writer appended since our last write — so a long-running gateway and
    short-lived `tollbooth hook` processes can share one log without breaking
    the chain. POSIX-only (flock); tollbooth targets macOS/Linux.
    """

    def __init__(
        self,
        stream: TextIO,
        *,
        key: bytes | None = None,
        resume: tuple[int, str] | None = None,
        record: str = "metadata",
        session_id: str | None = None,
        path: str | Path | None = None,
    ):
        if record not in ("metadata", "full"):
            # Enum-like options raise on unknown values at construction —
            # a typo'd mode must not silently fall back.
            raise ValueError(f"unknown audit record mode {record!r}")
        self._stream = stream
        self._lock = threading.Lock()
        self._key = key  # read once here; never logged (R8)
        self._record = record
        self._path = Path(path) if path is not None else None
        # Byte size of the file after our last write; None = never written,
        # which forces a tail re-seed on the first file-aware emit.
        self._offset: int | None = None
        # One logger per gateway run, so this IS the session id (R9) — unless
        # the caller correlates to an external session (hook adapter, R15).
        self.session_id = session_id or uuid.uuid4().hex
        if resume is None:
            self._seq = 0
            self._prev = GENESIS
        else:
            last_seq, last_line = resume
            self._seq = last_seq + 1
            self._prev = _line_digest(last_line, key)

    def _write_event(self, fields: dict) -> None:
        # Chain/identity keys are spread LAST so no caller-supplied field
        # can ever shadow them (matters once M4 plugins emit events).
        event = {
            **fields,
            "v": SCHEMA_VERSION,
            "ts": datetime.now(UTC).isoformat(),
            "seq": self._seq,
            "prev": self._prev,
            "session": self.session_id,
        }
        # default=str: a payload value that isn't JSON-native must not
        # crash the trail (full mode records arbitrary tool args).
        line = _sign(json.dumps(event, ensure_ascii=False, default=str), self._key)
        self._stream.write(line + "\n")
        self._stream.flush()
        self._prev = _line_digest(line, self._key)
        self._seq += 1

    def _reseed_from_tail(self) -> None:
        """Re-seed seq/prev from the log's tail. If the tail is damaged (a torn
        or foreign line), start a new segment instead of failing every call
        (R16): keep the damage, terminate it, and write a `chain-recovery`
        event that links to the last VALID event — which `audit verify` reports.
        """
        tail = _read_tail(self._path)
        if tail is None or tail.line is None or tail.seq is None:
            self._seq, self._prev = 0, GENESIS
        else:
            self._seq = tail.seq + 1
            self._prev = _line_digest(tail.line, self._key)
        if tail is None:
            return
        if tail.unterminated:
            # Never append an event onto a torn line — that would lose it too.
            self._stream.write("\n")
        if tail.corrupt:
            self._write_event({"event": RECOVERY_EVENT, "skipped_lines": tail.corrupt})

    def _emit(
        self,
        fields: dict,
        *,
        only_if: Callable[[], bool] | None = None,
        then: Callable[[], None] | None = None,
    ) -> None:
        # `then` runs after the write, still under the flock (file-aware mode).
        # only_if (used by ensure_session_start) is evaluated under the write
        # lock — and, in file-aware mode, under the flock and AFTER re-seed — so
        # a check-then-write stays atomic against concurrent hook processes.
        with self._lock:
            if self._path is None:
                if only_if is not None and not only_if():
                    return
                self._write_event(fields)
                return
            import fcntl  # POSIX-only; deferred so import of this module isn't

            fd = self._stream.fileno()
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                if os.fstat(fd).st_size != self._offset:
                    # Another writer appended (or this is our first write):
                    # cached seq/prev are stale — re-seed from the tail (R8).
                    self._reseed_from_tail()
                if only_if is not None and not only_if():
                    return
                self._write_event(fields)
                self._offset = os.fstat(fd).st_size
                if then is not None:
                    then()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)

    def session_start(self, *, gateway_version: str, config_digest: str) -> None:
        """Open a session in the trail (R9): which gateway, under WHICH config
        — recorded as a digest so env-block secrets never reach the log."""
        self._emit(
            {
                "event": "session-start",
                "gateway_version": gateway_version,
                "config_digest": config_digest,
            }
        )

    def _session_marker(self) -> Path:
        """Where this session's "session-start written" marker lives: a
        directory beside the log, one empty file per session. The name is a
        hash — a session id is external input and never a path component."""
        name = hashlib.sha256(self.session_id.encode("utf-8")).hexdigest()
        return Path(f"{self._path}.sessions") / name

    def _mark_session_started(self, config_digest: str = "") -> None:
        """The marker holds the config digest the session last recorded (empty in markers
        written before config changes were tracked)."""
        marker = self._session_marker()
        try:
            marker.parent.mkdir(mode=0o700, exist_ok=True)
            marker.touch(mode=0o600)
            if config_digest:
                # Atomic: a hook process reading the marker outside the lock must see the
                # old digest or the new one, never an emptied file (cold review I1).
                tmp = marker.with_name(f".{marker.name}.{os.getpid()}")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as handle:
                    handle.write(config_digest)
                os.replace(tmp, marker)
        except OSError:
            pass  # no index: the next call falls back to scanning the log

    def _recorded_digest(self) -> str | None:
        try:
            return self._session_marker().read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            return None

    def _session_started(self) -> bool:
        """True if this session id already has a session-start in the log.

        File-aware mode only; called under the write lock+flock so concurrent
        hook processes serialize on the check and exactly one wins the write.

        O(1) via the session index (R18): the index is the answer whenever it
        exists or can be created. A log that predates the index therefore gets
        one extra session-start per live session — harmless, and cheaper than
        scanning it. Only when the index directory cannot be created is the
        log itself scanned, so an unindexable log is slow rather than flooded
        with a session-start per call."""
        if self._path is None:
            return False
        marker = self._session_marker()
        try:
            if self._path.stat().st_size == 0:
                return False  # a new (or archived-and-restarted) log: stale index
        except OSError:
            return False
        if marker.exists():
            return True
        try:
            marker.parent.mkdir(mode=0o700, exist_ok=True)
            return False
        except OSError:
            pass
        try:
            text = self._path.read_text(encoding="utf-8")
        except (FileNotFoundError, UnicodeDecodeError):
            return False
        for line in _split_lines(text):
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue  # verify_chain is the integrity backstop, not this scan
            if (
                isinstance(event, dict)
                and event.get("event") == "session-start"
                and event.get("session") == self.session_id
            ):
                self._mark_session_started()
                return True
        return False

    def ensure_session_start(self, *, gateway_version: str, config_digest: str) -> None:
        """Emit session-start once per session id (R15 hook path).

        The gateway generates a fresh session id per run and calls
        session_start() directly. The hook adapter instead runs as N short-lived
        processes that share one client session id and one log (backlog D3:
        Bash/Read/Write traffic recorded no config_digest at all). Idempotent:
        writes only if this session has no session-start yet — the check runs
        inside the same flock as the write, so parallel hooks emit exactly one."""
        self._emit(
            {
                "event": "session-start",
                "gateway_version": gateway_version,
                "config_digest": config_digest,
            },
            only_if=lambda: not self._session_started(),
            # After the write and before the lock is released: an index entry
            # never exists for a session-start that did not reach the log, and
            # the next process to take the lock always sees it.
            then=(lambda: self._mark_session_started(config_digest))
            if self._path is not None else None,
        )
        if self._path is None:
            return
        # A config that changes mid-session is recorded where it happens (review B1): the
        # session-start digest alone would describe a policy no longer in force. Cheap check
        # first (one small file read), then re-checked under the lock.
        recorded = self._recorded_digest()
        if recorded == "":
            self._mark_session_started(config_digest)  # an older marker: adopt, no event
        elif recorded is not None and recorded != config_digest:
            self._emit(
                {"event": CONFIG_CHANGE_EVENT, "config_digest": config_digest},
                only_if=lambda: self._recorded_digest() not in (None, "", config_digest),
                then=lambda: self._mark_session_started(config_digest),
            )

    def suite_decision(self, *, stage: str, decision: str, reason_id: str, tool: str) -> None:
        """What a suite stage outside the firewall decided about a call (suite
        R54): which stage, its answer, why (an id), and the tool's name only."""
        self._emit(
            {
                "event": "suite-decision",
                "stage": stage,
                "decision": decision,
                "reason_id": reason_id,
                "tool": tool,
            }
        )

    def upstream_failed(self, *, server: str, reason: str) -> None:
        """A configured server that did not start (suite R48). `reason` is the
        sanitized, user-facing explanation — never a command line's arguments."""
        self._emit({"event": "upstream-failed", "server": server, "reason": reason})

    @property
    def records_content(self) -> bool:
        """True in full mode (R10) — callers may emit clean-pass events too."""
        return self._record == "full"

    def decision(
        self,
        *,
        path: str,
        server: str,
        tool: str,
        decision: str,
        reason_id: str | None,
        call_id: str | None = None,
        args: dict | None = None,
        content: str | None = None,
        observed: str | None = None,
    ) -> None:
        if observed is not None:
            # Enum-like value at the trail's only writer: a typo must raise,
            # never land in the tamper-evident log. And an observed
            # event was forwarded by definition — `decision` records that.
            if observed not in OBSERVED_OUTCOMES:
                raise ValueError(
                    f"unknown observed outcome {observed!r}; expected one of {OBSERVED_OUTCOMES}"
                )
            if decision != "allow":
                raise ValueError(f"observed events must record decision 'allow', got {decision!r}")
        fields: dict = {
            "event": "decision",
            "call_id": call_id,
            "path": path,
            "server": server,
            "tool": tool,
            "decision": decision,
            "reason_id": reason_id,
        }
        if observed is not None:
            fields["observed"] = observed
        # R10: payloads land in the trail only in full mode and only for
        # post-enforcement content — enforced HERE, not just at call sites,
        # so no caller can record blocked traffic by accident. R16: an
        # observed event's payload is exactly the unblocked/unredacted value
        # enforce mode would have stopped, so it is never recorded either.
        if self._record == "full" and decision == "allow" and observed is None:
            if args is not None:
                fields["args"] = args
            if content is not None:
                fields["content"] = content
        self._emit(fields)
