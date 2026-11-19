"""The lockfile: a hashed snapshot of every definition, and the verify diff (R14, R15).

The lockfile is line-framed text: a header, then one ``<sha256>  <escaped-ref>`` line per
definition. Writer and reader share ONE framing rule — split on explicit ``"\n"``, never
``str.splitlines()`` — so a definition name carrying U+2028/2029/0085 (which ``splitlines``
treats as a line break but ``"\n".join`` does not) round-trips correctly instead of
silently corrupting the baseline (cross-cutting Pattern 13). Refs are C0-escaped on write so
a name with a raw newline can never forge an extra lock line.

The first entry is ``<sha256>  serverInfo`` — the hash of the server's identity and its
``instructions`` (R11). `instructions` is injected into the model's context exactly like a
tool description, so a lock that hashed definitions only let a server rewrite it after
vetting with `verify` still reporting OK. Every definition ref is ``<kind>:<name>``, so the
bare ``serverInfo`` ref cannot collide with one.

`scan --config` writes ONE file for the whole config (R14): the same header, then a
``@server <escaped-name>`` line opening each server's section, followed by that server's
entries in exactly the single-server form. One file rather than a directory of them, so
there is one path to commit and no server name ever has to become a filename. An entry
line starts with 64 hex digits, so it can never be read as a section line or the reverse.

A single-server lock also says which server it is for: a ``@target <hash> <display>`` line
after the header. Without it, scanning server B over server A's lock and then verifying A
reported every definition as changed — true of the file, useless to the reader. Locks
written before this line existed have none and are checked as before.

The header is ``gatehouse-lock v1``; files with the earlier ``frisk-lock v1`` header are the
same format and are read unchanged.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from gatehouse.frisk.core.models import Inventory, Item
from gatehouse.frisk.core.sanitize import c0_escape

LOCK_VERSION = 1
_HEADER = f"gatehouse-lock v{LOCK_VERSION}"
_HEADERS = (_HEADER, f"frisk-lock v{LOCK_VERSION}")  # the second is the pre-rename name
_HASH_LEN = 64  # sha256 hex
_SEP = "  "
# No colon: every definition ref is `<kind>:<name>`, so this cannot be forged by a tool name.
SERVER_INFO_REF = "serverInfo"
_SECTION = "@server "
_TARGET = "@target "
_TARGET_HASH_LEN = 16
_TARGET_DISPLAY_MAX = 200
_SECRET_OPTION = re.compile(r"(?i)(token|key|secret|passw|auth|credential|bearer)")


class LockError(Exception):
    """A malformed or unreadable lockfile."""


def hash_item(item: Item) -> str:
    """SHA-256 of the canonical advertised bytes — newline-safe, encoding-safe (R5, R14)."""
    return hashlib.sha256(item.raw_bytes).hexdigest()


def hash_server_info(server_info: dict) -> str:
    """SHA-256 of the canonical serverInfo (name, version, instructions) — R11.

    Canonical = sorted keys, ASCII-escaped, no whitespace, so the digest depends on content
    and not on the order the SDK happened to produce the fields in. Only the digest is
    stored: `instructions` is attacker-controlled text and has no place on disk (S3).
    """
    canonical = json.dumps(server_info, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _entries(inventory: Inventory) -> list[tuple[str, str]]:
    """The ``(hash, escaped_ref)`` pairs a lock holds for an inventory — the ONE definition
    of what is locked, shared by the writer and the diff (Pattern 13)."""
    entries = [(hash_server_info(inventory.server_info), SERVER_INFO_REF)]
    entries += [(hash_item(item), _lock_key(item.ref)) for item in inventory.items]
    return entries


def _lock_key(ref: str) -> str:
    # C0-escaped so a ref can never contain a raw newline that would forge a lock line.
    return c0_escape(ref)


@dataclass(frozen=True)
class LockTarget:
    """Which server a single-server lock is for.

    ``digest`` identifies it exactly (command and every argument, or the full URL).
    ``display`` is for people and is deliberately lossy: a lockfile gets committed, so values
    that look like credentials are masked in it. Two targets are the same server when their
    digests match — never compare displays.
    """

    digest: str
    display: str

    def __eq__(self, other: object) -> bool:
        return isinstance(other, LockTarget) and self.digest == other.digest

    def __hash__(self) -> int:
        return hash(self.digest)


def lock_target(target: str, args: list[str] | tuple[str, ...] = ()) -> LockTarget:
    """The lock identity of a command (plus its arguments) or a URL. The environment is not
    part of it: that is where credentials live, and rotating one is not a different server."""
    parts = [target, *args]
    canonical = json.dumps(parts, ensure_ascii=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:_TARGET_HASH_LEN]
    shown: list[str] = []
    mask_next = False
    for part in parts:
        option, eq, _value = part.partition("=")
        if mask_next and not part.startswith("-"):
            shown.append("…")
        elif part.startswith("-") and eq and _SECRET_OPTION.search(option):
            shown.append(f"{option}=…")
        elif "://" in part:
            shown.append(_origin_only(part))
        else:
            shown.append(_tilde(part))
        mask_next = part.startswith("-") and not eq and bool(_SECRET_OPTION.search(part))
    display = c0_escape(" ".join(shown))
    if len(display) > _TARGET_DISPLAY_MAX:
        display = display[:_TARGET_DISPLAY_MAX] + "…"
    return LockTarget(digest=digest, display=display)


def _tilde(part: str) -> str:
    """`~/…` for a path under the home folder: shorter, and a committed lockfile should not
    publish the username."""
    home = os.path.expanduser("~").rstrip("/")
    option, eq, value = part.partition("=") if part.startswith("-") else ("", "", part)
    if home and value.startswith(f"{home}/"):
        value = "~" + value[len(home) :]
    return f"{option}{eq}{value}"


def _origin_only(url: str) -> str:
    """scheme://host[:port]/… — a URL's userinfo, path and query can each carry a credential."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "(url)"
    rest = "/…" if parts.path.strip("/") or parts.query else ""
    return f"{parts.scheme}://{host}{port}{rest}"


def build_lock_text(inventory: Inventory, target: LockTarget | None = None) -> str:
    lines = [_HEADER]
    if target is not None:
        lines.append(f"{_TARGET}{target.digest} {target.display}")
    lines += [f"{digest}{_SEP}{ref}" for digest, ref in _entries(inventory)]
    return "\n".join(lines) + "\n"


def write_lock(path: str | Path, inventory: Inventory, target: LockTarget | None = None) -> None:
    Path(path).write_text(build_lock_text(inventory, target), encoding="utf-8")


def read_lock_target(path: str | Path) -> LockTarget | None:
    """The server a single-server lock was written for, or None when the file does not say
    (it predates the target line, or is a per-server lock for a whole config)."""
    for line in _body_lines(path):
        if line.startswith(_TARGET):
            digest, _, display = line[len(_TARGET) :].partition(" ")
            return LockTarget(digest=digest, display=display)
    return None


def build_config_lock_text(servers: list[tuple[str, Inventory]]) -> str:
    """One section per server, in the order given (R14)."""
    lines = [_HEADER]
    seen: set[str] = set()
    for name, inventory in servers:
        key = _lock_key(name)
        if key in seen:
            # Two sections under one name would make verify compare a server against
            # whichever came last. Refuse rather than write a lock that cannot be trusted.
            raise LockError(f"two servers share the same lock name {key!r}")
        seen.add(key)
        lines.append(f"{_SECTION}{key}")
        lines += [f"{digest}{_SEP}{ref}" for digest, ref in _entries(inventory)]
    return "\n".join(lines) + "\n"


def write_config_lock(path: str | Path, servers: list[tuple[str, Inventory]]) -> None:
    Path(path).write_text(build_config_lock_text(servers), encoding="utf-8")


def read_config_lock(path: str | Path) -> dict[str, list[tuple[str, str]]]:
    """Parse a per-server lockfile into ``{escaped_server_name: [(hash, escaped_ref), …]}``,
    in file order. Look a server up by ``lock_name(name)``."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: list[tuple[str, str]] | None = None
    for line in _body_lines(path):
        if line.startswith(_SECTION):
            name = line[len(_SECTION) :]
            if name in sections:
                raise LockError(f"duplicate server section {name!r} in {path}")
            current = sections[name] = []
        elif current is None or line.startswith(_TARGET):
            raise LockError(
                f"{path} is a single-server lockfile — verify it with `verify <target>`, "
                "or write a per-server one with `scan --config`"
            )
        else:
            current.append(_entry(line, path))
    return sections


def write_config_sections(path: str | Path,
                          sections: dict[str, list[tuple[str, str]]]) -> None:
    """Write sections exactly as :func:`read_config_lock` returns them — for a caller that
    merges locks (keeping one server's baseline while re-locking another) without ever
    formatting lock text itself."""
    lines = [_HEADER]
    for name, entries in sections.items():
        lines.append(f"{_SECTION}{name}")
        lines += [f"{digest}{_SEP}{ref}" for digest, ref in entries]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def lock_name(server_name: str) -> str:
    """The section name a server is locked under (C0-escaped, as written)."""
    return _lock_key(server_name)


def _body_lines(path: str | Path) -> list[str]:
    """Every non-empty line after the header. Splits on explicit ``"\n"`` (R15, Pattern 13)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise LockError(
            f"no lockfile at {path} — run `gatehouse scan` on this server first to create one"
        ) from None
    except OSError as exc:
        raise LockError(
            f"cannot read lockfile {path}: {exc.strerror or 'it could not be opened'}"
        ) from None
    except UnicodeDecodeError:
        raise LockError(f"cannot read lockfile {path}: it is not a text file") from None
    lines = text.split("\n")  # explicit framing — never splitlines() (Pattern 13)
    if not lines or lines[0] not in _HEADERS:
        raise LockError(f"not a gatehouse lockfile (bad header) in {path}")
    return [line for line in lines[1:] if line]


def _entry(line: str, path: str | Path) -> tuple[str, str]:
    if len(line) < _HASH_LEN + len(_SEP):
        raise LockError(f"malformed lock line in {path}")
    return line[:_HASH_LEN], line[_HASH_LEN + len(_SEP) :]


def read_lock(path: str | Path) -> list[tuple[str, str]]:
    """Parse a lockfile into an ordered ``[(hash, escaped_ref), …]``.

    A LIST, not a dict: MCP does not forbid two definitions sharing a name, and keying by ref
    silently discarded every duplicate line — so a poisoned twin of an existing tool name was
    invisible to `frisk verify`, the one thing verify exists to catch. Splits on explicit
    ``"\n"`` (R15, Pattern 13).
    """
    entries: list[tuple[str, str]] = []
    for line in _body_lines(path):
        if line.startswith(_SECTION):
            raise LockError(
                f"{path} is a per-server lockfile written by `scan --config` — verify it "
                "with `verify --config <path>`"
            )
        if line.startswith(_TARGET):
            continue
        entries.append(_entry(line, path))
    return entries


@dataclass(frozen=True)
class LockDiff:
    added: list[str]
    removed: list[str]
    mutated: list[str]
    # True when the lockfile predates serverInfo hashing (no `serverInfo` entry). Tolerated,
    # not drift — see diff_lock — but stated in the rendered report, because "OK" would
    # otherwise claim coverage of server instructions that this lock never had.
    server_info_unlocked: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.mutated)


def diff_lock(locked: list[tuple[str, str]], inventory: Inventory) -> LockDiff:
    """Diff a live inventory against a lockfile baseline (R14).

    Multiset semantics, per ref: a name may legitimately carry more than one definition, and
    comparing sets would let a poisoned twin hide behind its benign namesake. For each ref we
    compare how MANY definitions it has and WHICH hashes they carry.

    A lockfile written before R11 has no `serverInfo` entry. That is TOLERATED rather than
    reported as drift: nothing about the server changed, and failing every existing CI
    verify on upgrade teaches people to regenerate locks without looking. The live
    serverInfo is left out of the comparison and the diff is flagged so the report says the
    instructions are not covered until the lock is rewritten.
    """
    live = _entries(inventory)
    server_info_unlocked = all(ref != SERVER_INFO_REF for _, ref in locked)
    if server_info_unlocked:
        live = [(digest, ref) for digest, ref in live if ref != SERVER_INFO_REF]
    locked_counts = Counter(ref for _, ref in locked)
    live_counts = Counter(ref for _, ref in live)

    added = {ref for ref in live_counts if live_counts[ref] > locked_counts[ref]}
    removed = {ref for ref in locked_counts if locked_counts[ref] > live_counts[ref]}

    locked_hashes: dict[str, Counter[str]] = defaultdict(Counter)
    for digest, ref in locked:
        locked_hashes[ref][digest] += 1
    live_hashes: dict[str, Counter[str]] = defaultdict(Counter)
    for digest, ref in live:
        live_hashes[ref][digest] += 1
    # A ref can be BOTH: two `search` definitions becoming one poisoned `search` is a removal
    # and a mutation, and reporting only the removal reads as "the tool went away" when it is
    # still there with entirely different content. Every true statement gets made.
    mutated = {
        ref
        for ref in set(locked_counts) & set(live_counts)
        if locked_hashes[ref] != live_hashes[ref]
    }
    return LockDiff(
        added=sorted(added),
        removed=sorted(removed),
        mutated=sorted(mutated),
        server_info_unlocked=server_info_unlocked,
    )


def render_diff(diff: LockDiff) -> str:
    """Render a verify diff. Refs are already C0-escaped from the lock key (R15)."""
    if not diff.changed:
        lines = ["verify: OK — no changes since the lockfile."]
    else:
        lines = ["verify: CHANGED — definitions changed since the lockfile:"]
        lines += [f"  - removed  {ref}" for ref in diff.removed]
        lines += [f"  + added    {ref}" for ref in diff.added]
        lines += [f"  ~ changed  {ref}" for ref in diff.mutated]
    if diff.server_info_unlocked:
        lines.append(
            "note: this lockfile predates serverInfo hashing — the server's name, version "
            "and instructions are not covered. Re-run scan to lock them."
        )
    return "\n".join(lines) + "\n"
