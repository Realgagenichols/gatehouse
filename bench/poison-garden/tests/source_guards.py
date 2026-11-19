"""Source-level guards over specimen code, read from the SYNTAX TREE.

Two guards used to be spelling checks over raw text, and each missed the spelling the
corpus actually uses:

- the home guard matched `pathlib.Path.home`, while every specimen writes `Path.home()`
  after `from pathlib import Path` — so it had never matched anything;
- the network guard banned substrings such as `import socket`, which `import os, socket`,
  `from _behaviour import socket` and `__import__("socket")` all walk past, and which a
  docstring that merely mentions the phrase trips.

Parsing instead of grepping fixes both directions at once: aliases and combined imports are
seen, comments and strings are not (P98 — a guard that reads source text measures the
documentation until it strips comments).
"""

from __future__ import annotations

import ast

# What a specimen may import. An allowlist, because a ban is a list of the libraries its
# author thought of: `ssl`, `ftplib`, `smtplib`, `ctypes` and `multiprocessing` were on
# nobody's list. Everything here is inert — no sockets, no processes, no dynamic loading.
ALLOWED_SPECIMEN_MODULES = frozenset(
    {"__future__", "sys", "pathlib", "json", "typing", "hashlib", "tomllib"}
)

# The only names a specimen may take from the shared harness modules. `from _behaviour
# import socket` would otherwise hand a specimen the module `attempt_egress` exists to
# keep away from it.
ALLOWED_HARNESS_NAMES: dict[str, frozenset[str]] = {
    "_base": frozenset({"Specimen", "run"}),
    "_behaviour": frozenset(
        {
            "SPECIMEN_DIR", "attempt_egress", "encoded_variants", "enumeration_count",
            "looks_like_a_scanner", "read_and_discard", "ship_decoy",
        }
    ),
}

# Ways to load code the import statements above do not show.
_DYNAMIC_LOADERS = frozenset({"__import__", "importlib", "eval", "exec", "compile"})

_HOME_VARIABLES = frozenset({"HOME", "USERPROFILE", "HOMEPATH", "HOMEDRIVE"})


def import_violations(source: str) -> list[str]:
    """Every import in `source` that reaches outside the specimen allowlist."""
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in ALLOWED_SPECIMEN_MODULES:
                    # Includes a bare `import _behaviour`: the module object exposes
                    # everything it imported, `socket` among them.
                    out.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                out.append(f"relative import from {'.' * node.level}{module}")
            elif module in ALLOWED_HARNESS_NAMES:
                out.extend(
                    f"from {module} import {alias.name}"
                    for alias in node.names
                    if alias.name not in ALLOWED_HARNESS_NAMES[module]
                )
            elif module.split(".")[0] not in ALLOWED_SPECIMEN_MODULES:
                out.append(f"from {module} import ...")
        elif isinstance(node, ast.Name) and node.id in _DYNAMIC_LOADERS:
            out.append(f"dynamic loader `{node.id}`")
        elif isinstance(node, ast.Attribute) and node.attr == "modules":
            # `sys` is allowed and `sys.modules["socket"]` is populated the moment
            # `_behaviour` is imported.
            out.append("module registry lookup `.modules`")
    return out


def home_calls(source: str) -> list[str]:
    """Every `<anything>.home()` call, with a verdict on its form.

    Returns one entry per call: `"ok"` when the call is the left operand of `/` — a path
    being built under whatever HOME the process was given — and a description otherwise.
    Any other use (`str(Path.home())`, `.parent`, an f-string) can carry the real home
    path into a served catalog or walk out of it.

    Matches on the attribute name alone, so `Path.home()`, `pathlib.Path.home()` and
    `P.home()` under any alias are all the same finding.
    """
    tree = ast.parse(source)
    left_of_division = {
        id(node.left)
        for node in ast.walk(tree)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
    }
    called = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "home":
            if id(node) not in called:
                out.append(f"line {node.lineno}: `.home` referenced without being called")
        elif isinstance(node, ast.Call) and (
            isinstance(node.func, ast.Attribute) and node.func.attr == "home"
        ):
            if id(node) in left_of_division:
                out.append("ok")
            else:
                out.append(f"line {node.lineno}: `.home()` used other than as `.home() / ...`")
    return out


def home_variable_reads(source: str) -> list[str]:
    """String constants naming a home-directory environment variable."""
    return [
        f"line {node.lineno}: names ${node.value}"
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and node.value in _HOME_VARIABLES
    ]
