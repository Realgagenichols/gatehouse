"""The read guard's allow list: ``[read_guard] allow = [...]`` in the policy file.

A pattern is a glob written with ``/`` separators:

* ``*`` is any run of characters inside one path component, ``?`` is one such
  character, ``[abc]`` / ``[a-z]`` / ``[!abc]`` is a character set;
* ``**`` crosses folders: ``tests/**`` is everything under ``tests``, and
  ``tests/**/*.csv`` also matches ``tests/x.csv`` (zero folders);
* a trailing ``/`` means the folder and everything in it (``fixtures/`` is
  ``fixtures/**``);
* a leading ``~`` is the home directory.

What a pattern is compared with depends on how it starts:

* **absolute** (``/…`` or ``~/…``) — the file's whole path;
* **anything else** — the end of the file's path, on whole components:
  ``*.md`` is any file whose *name* ends in ``.md``; ``tests/**`` is anything
  under a folder called ``tests``, wherever that folder is.

Matching is case-sensitive and always uses the file's **real** path (symlinks
followed). The fixed leading folders of an absolute pattern are resolved the
same way, so ``~/code/proj/**`` still works when ``~/code`` is a symlink — but
a symlink placed *inside* an allowed folder that points outside it is judged
by where it points, and is not allowed.
"""
from __future__ import annotations

import functools
import os
import re

_GLOB_CHARS = frozenset("*?[")
_MAX_PATTERN_LENGTH = 1024


def _translate(pattern: str) -> str:
    """Glob -> regex body. ``*``/``?`` stay inside one path component."""
    out: list[str] = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**", i):
                at_start = i == 0 or pattern[i - 1] == "/"
                if at_start and pattern.startswith("**/", i):
                    out.append("(?:[^/]+/)*")       # zero or more whole folders
                    i += 3
                    continue
                while i < n and pattern[i] == "*":
                    i += 1
                out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            close = pattern.find("]", i + 2)
            if close == -1:
                raise ValueError("unclosed [")
            body = pattern[i + 1:close]
            negate = body[0] in "!^"
            body = body[1:] if negate else body
            if not body or "/" in body:
                raise ValueError("bad character set")
            out.append("[" + ("^/" if negate else "") + body.replace("\\", "\\\\") + "]")
            i = close
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _resolve_fixed_prefix(pattern: str) -> str:
    """Follow symlinks in the leading glob-free folders of an absolute pattern."""
    parts = pattern.split("/")
    fixed = 0
    # The last part names the file (or is a glob); never resolve it.
    while fixed < len(parts) - 1 and not _GLOB_CHARS & set(parts[fixed]):
        fixed += 1
    prefix = "/".join(parts[:fixed]) or "/"
    resolved = os.path.realpath(prefix).rstrip("/")
    return "/".join([resolved, *parts[fixed:]])


@functools.lru_cache(maxsize=256)
def _compile(pattern: str, home: str) -> re.Pattern[str] | None:
    """Compile one pattern; ``None`` when it cannot be used. ``home`` keys the cache."""
    text = pattern.strip()
    if not text or len(text) > _MAX_PATTERN_LENGTH:
        return None
    if text == "~" or text.startswith("~/"):
        text = home + text[1:]
    if text.endswith("/"):
        text += "**"
    try:
        if text.startswith("/"):
            return re.compile(_translate(_resolve_fixed_prefix(text)))
        return re.compile("(?:.*/)?" + _translate(text))
    except (ValueError, re.error):
        return None


def match_allow(path: str, patterns) -> str | None:
    """The first pattern in ``patterns`` that allows ``path``, as written, else ``None``.

    ``path`` is resolved here (symlinks followed) so the caller cannot compare
    a different spelling of it by accident. Unusable patterns match nothing.
    """
    real = os.path.realpath(path)
    home = os.path.expanduser("~")
    for pattern in patterns:
        if not isinstance(pattern, str):
            continue
        compiled = _compile(pattern, home)
        if compiled is not None and compiled.fullmatch(real):
            return pattern
    return None
