"""Shared matching predicates for rules and the engine.

Every "does this keyword occur" question in dlpguard goes through this module
so that file names, prose keywords, context keywords and structure keys all
agree on what a match is: a whole term, never a substring of another word
(``ssn`` is not in ``classname``; ``.env`` is not in ``my.environment``).
"""
from __future__ import annotations

import functools
import os
import re

# Source-code extensions. In these files a file name describes the code, not
# the data (``credentials.py``), and an unquoted right-hand side is an
# expression, not a literal (``password=password``). Shell is deliberately
# absent: ``PASSWORD=hunter2`` in a script is a literal.
CODE_EXTENSIONS = frozenset({
    ".py", ".pyi", ".pyx", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".go", ".rs", ".rb", ".php",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".cs", ".swift", ".m", ".mm",
    ".lua", ".pl", ".dart", ".ex", ".exs", ".erl", ".hs", ".clj", ".vue", ".svelte",
})

# Suffixes that mark a file as a template or the public half of a key pair.
# Their names look like secret files; their contents are judged on their own.
NOT_SECRET_SUFFIXES = (".example", ".sample", ".template", ".tmpl", ".dist", ".pub")

_PLACEHOLDER_WORDS = frozenset({
    "password", "passwd", "secret", "token", "changeme", "changeit",
    "placeholder", "example", "redacted", "none", "null", "nil", "true", "false",
    "todo", "tbd", "dummy", "sample", "test", "testing", "default", "undefined",
    "empty", "required", "optional", "string", "str",
})
_PLACEHOLDER_FRAGMENTS = (
    "changeme", "change_me", "change-me", "replaceme", "replace_me", "replace-me",
    "placeholder", "example", "redacted",
)
_PLACEHOLDER_PREFIXES = ("your_", "your-", "your.")
_BRACKETS = {"<": ">", "{": "}", "[": "]"}
# References a value is resolved from at run time — never a value itself. Deliberately narrow
# (cold review): `${NAME}` only without a default (`${NAME:-literal}` carries the literal),
# `$(…)` only when it does not just print a literal, and printf-style `%s` / `%(name)s` only.
_VARIABLE_REF = re.compile(
    r"\$(?:\{\w{1,200}\}|\((?!\s*(?:echo|printf)\b).{0,200}\)|\w{1,200})|%(?:\(\w{1,200}\))?s"
)


def is_source_code(path: str) -> bool:
    """True when the path's extension is a programming-language source file."""
    return os.path.splitext(path)[1].lower() in CODE_EXTENSIONS


def is_placeholder(value: str, key: str | None = None) -> bool:
    """True when a credential *value* is a stand-in rather than a secret.

    Covers template slots (``<your-key>``, ``${VAR}``, ``{{ x }}``, ``%(pw)s``),
    filler (``xxxxxxxx``, ``********``), stock words (``changeme``, ``example``)
    and the key repeated as its own value (``password=password``).
    """
    # Backticks: a value quoted in Markdown (`password=password`,) keeps its
    # closing tick, which would make every documented placeholder a secret.
    v = value.strip().strip("'\"`").rstrip(",;)`").strip().lower()
    if not v:
        return True
    if key and v == key.strip().lower():
        return True
    if v in _PLACEHOLDER_WORDS or len(set(v)) == 1:
        return True
    if _BRACKETS.get(v[0]) == v[-1]:
        return True
    if _VARIABLE_REF.fullmatch(v):
        return True
    if v.startswith(_PLACEHOLDER_PREFIXES):
        return True
    return any(fragment in v for fragment in _PLACEHOLDER_FRAGMENTS)


@functools.lru_cache(maxsize=1024)
def _term_pattern(keyword: str) -> tuple[str, re.Pattern[str]]:
    """Compile a rule keyword into (literal, whole-term pattern).

    Lookarounds on a literal: linear, no backtracking. A trailing plural
    ("SSNs", "NDA's") still counts as the term. A keyword written with a
    trailing space (``"pan "``) asks for whitespace after it, so ``pan-x``
    does not count.
    """
    literal = keyword.lower().strip()
    after = r"(?=\s)" if keyword != keyword.rstrip() else r"(?:'?s)?(?![a-z0-9])"
    return literal, re.compile(r"(?<![a-z0-9])" + re.escape(literal) + after)


def count_term(text_lower: str, term: str) -> int:
    """Count whole-term occurrences of ``term`` in already-lowercased text."""
    literal, pattern = _term_pattern(term)
    # Substring test first: almost every keyword is absent from almost every file.
    if not literal or literal not in text_lower:
        return 0
    return sum(1 for _ in pattern.finditer(text_lower))


def has_term(text_lower: str, term: str) -> bool:
    """True when ``term`` occurs as a whole term in already-lowercased text."""
    literal, pattern = _term_pattern(term)
    if not literal or literal not in text_lower:
        return False
    return pattern.search(text_lower) is not None


_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def split_identifier(name: str) -> str:
    """``customerSsn`` -> ``customer_ssn`` so camelCase keys match as terms."""
    return _CAMEL_BOUNDARY.sub("_", name).lower()


def filename_matches(basename: str, keyword: str) -> bool:
    """True when ``keyword`` names this file, not a longer word inside it.

    ``.env`` matches ``.env``, ``.env.local`` and ``prod.env`` but not
    ``my.environment``; ``credentials`` matches ``aws_credentials.csv`` but not
    ``credentialstore``. A keyword that starts with a dot carries its own left
    boundary (``server.pem``).
    """
    name = basename.lower()
    keyword = keyword.lower()
    if not keyword:
        return False
    start = name.find(keyword)
    while start != -1:
        end = start + len(keyword)
        left_ok = keyword[0] == "." or start == 0 or not name[start - 1].isalnum()
        right_ok = end == len(name) or not name[end].isalnum()
        if left_ok and right_ok:
            return True
        start = name.find(keyword, start + 1)
    return False
