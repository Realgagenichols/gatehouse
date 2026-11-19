"""frisk.lock: a hashed snapshot of every definition, and the verify diff (R14, R15).

The lockfile is line-framed text: a header, then one ``<sha256>  <escaped-ref>`` line per
definition. Writer and reader share ONE framing rule — split on explicit ``"\n"``, never
``str.splitlines()`` — so a definition name carrying U+2028/2029/0085 (which ``splitlines``
treats as a line break but ``"\n".join`` does not) round-trips correctly instead of
silently corrupting the baseline (cross-cutting Pattern 13). Refs are C0-escaped on write so
a name with a raw newline can never forge an extra lock line.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from gatehouse.frisk.core.models import Inventory, Item
from gatehouse.frisk.core.sanitize import c0_escape

LOCK_VERSION = 1
_HEADER = f"frisk-lock v{LOCK_VERSION}"
_HASH_LEN = 64  # sha256 hex
_SEP = "  "


class LockError(Exception):
    """A malformed or unreadable lockfile."""


def hash_item(item: Item) -> str:
    """SHA-256 of the canonical advertised bytes — newline-safe, encoding-safe (R5, R14)."""
    return hashlib.sha256(item.raw_bytes).hexdigest()


def _lock_key(ref: str) -> str:
    # C0-escaped so a ref can never contain a raw newline that would forge a lock line.
    return c0_escape(ref)


def build_lock_text(inventory: Inventory) -> str:
    lines = [_HEADER]
    for item in inventory.items:
        lines.append(f"{hash_item(item)}{_SEP}{_lock_key(item.ref)}")
    return "\n".join(lines) + "\n"


def write_lock(path: str | Path, inventory: Inventory) -> None:
    Path(path).write_text(build_lock_text(inventory), encoding="utf-8")


def read_lock(path: str | Path) -> list[tuple[str, str]]:
    """Parse a lockfile into an ordered ``[(hash, escaped_ref), …]``.

    A LIST, not a dict: MCP does not forbid two definitions sharing a name, and keying by ref
    silently discarded every duplicate line — so a poisoned twin of an existing tool name was
    invisible to `frisk verify`, the one thing verify exists to catch. Splits on explicit
    ``"\n"`` (R15, Pattern 13).
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise LockError(f"cannot read lockfile {path}: {type(exc).__name__}") from None
    lines = text.split("\n")  # explicit framing — never splitlines() (Pattern 13)
    if not lines or lines[0] != _HEADER:
        raise LockError(f"not a frisk lockfile (bad header) in {path}")
    entries: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if len(line) < _HASH_LEN + len(_SEP):
            raise LockError(f"malformed lock line in {path}")
        entries.append((line[:_HASH_LEN], line[_HASH_LEN + len(_SEP) :]))
    return entries


@dataclass(frozen=True)
class LockDiff:
    added: list[str]
    removed: list[str]
    mutated: list[str]

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.mutated)


def diff_lock(locked: list[tuple[str, str]], inventory: Inventory) -> LockDiff:
    """Diff a live inventory against a lockfile baseline (R14).

    Multiset semantics, per ref: a name may legitimately carry more than one definition, and
    comparing sets would let a poisoned twin hide behind its benign namesake. For each ref we
    compare how MANY definitions it has and WHICH hashes they carry.
    """
    live = [(hash_item(item), _lock_key(item.ref)) for item in inventory.items]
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
    return LockDiff(added=sorted(added), removed=sorted(removed), mutated=sorted(mutated))


def render_diff(diff: LockDiff) -> str:
    """Render a verify diff. Refs are already C0-escaped from the lock key (R15)."""
    if not diff.changed:
        return "verify: OK — no changes since the lockfile.\n"
    lines = ["verify: DRIFT — definitions changed since the lockfile:"]
    lines += [f"  - removed  {ref}" for ref in diff.removed]
    lines += [f"  + added    {ref}" for ref in diff.added]
    lines += [f"  ~ mutated  {ref}" for ref in diff.mutated]
    return "\n".join(lines) + "\n"
