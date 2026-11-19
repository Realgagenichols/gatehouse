"""Self-protection: the agent must not be able to switch the suite off (SPEC R33a).

The firewall config, the read-guard policy, the audit log and the hooks that run gatehouse
are all files the agent could otherwise edit with its own tools. This check runs before
everything else in ``gatehouse hook pre``, in every firewall mode — observe mode must not
be a way to disable the suite.

It is deliberately conservative about what it claims: file-tool targets are resolved
exactly, but a Bash command is only matched on the paths and verbs it names literally. An
agent that builds a path at runtime gets past it; the firewall and the audit log remain the
backstop, and the README says so.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

# Tools whose input names a file they will write.
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
               "NotebookEdit": "notebook_path"}
# Tools whose input names a file (or directory) they will read.
READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}

# `gatehouse setup|uninstall|mode` change what protects the session: the human runs them.
_ADMIN_VERB = re.compile(r"(?:^|[\s;&|(`$])(?:\S*/)?gatehouse\s+(setup|uninstall|mode)\b")
# Settings keys that turn every hook off without touching our entries.
_DISABLE_HOOKS = re.compile(r"disableAllHooks")


@dataclass(frozen=True)
class Verdict:
    decision: Literal["deny", "ask"]
    reason: str


def config_dir(home: Path, env: Mapping[str, str]) -> Path:
    """`$XDG_CONFIG_HOME/gatehouse`, else `~/.config/gatehouse` — the same rule the firewall's
    config loader uses (a relative XDG value is invalid per the spec and ignored)."""
    base = env.get("XDG_CONFIG_HOME") or ""
    return (Path(base) if os.path.isabs(base) else home / ".config") / "gatehouse"


def claude_dir(home: Path, env: Mapping[str, str]) -> Path:
    override = env.get("CLAUDE_CONFIG_DIR") or ""
    if override.startswith("~/"):
        return home / override[2:]
    return Path(override) if os.path.isabs(override) else home / ".claude"


def _resolve(raw: str, cwd: Path | None, home: Path) -> Path:
    path = Path(home / raw[2:]) if raw.startswith("~/") else Path(raw)
    if not path.is_absolute():
        path = (cwd or Path.cwd()) / path
    # resolve() follows symlinks, so `ln -s ~/.config/gatehouse x; edit x/…` is still caught.
    return path.resolve(strict=False)


def _is_within(path: Path, root: Path) -> bool:
    root = root.resolve(strict=False)
    return path == root or path.is_relative_to(root)


def _is_claude_settings(path: Path) -> bool:
    return path.name in ("settings.json", "settings.local.json") and path.parent.name == ".claude"


def check(event: Mapping[str, object], home: Path, env: Mapping[str, str]) -> Verdict | None:
    """The self-protection verdict for one PreToolUse event, or None when it has no opinion."""
    tool = event.get("tool_name")
    tool_input = event.get("tool_input")
    if not isinstance(tool, str) or not isinstance(tool_input, Mapping):
        return None
    cwd_raw = event.get("cwd")
    cwd = Path(cwd_raw) if isinstance(cwd_raw, str) and os.path.isabs(cwd_raw) else None
    ours = config_dir(home, env)
    user_settings_dir = claude_dir(home, env)

    if tool in WRITE_TOOLS:
        raw = tool_input.get(WRITE_TOOLS[tool])
        if not isinstance(raw, str) or not raw:
            return None
        target = _resolve(raw, cwd, home)
        if _is_within(target, ours):
            return Verdict("deny", f"gatehouse: {tool} of gatehouse's own configuration is not "
                                   "allowed from the agent; edit it yourself if you mean to.")
        if _is_claude_settings(target):
            if _is_within(target, user_settings_dir):
                return Verdict("deny", f"gatehouse: {tool} of {_show(target, home)} is not allowed "
                                       "from the agent — it carries the hooks that run gatehouse.")
            return Verdict("ask", f"gatehouse: the agent wants to change Claude Code settings in "
                                  f"{_show(target, home)}, which can add or disable hooks.")
        return None

    if tool in READ_TOOLS:
        raw = tool_input.get(READ_TOOLS[tool])
        if isinstance(raw, str) and raw and _is_within(_resolve(raw, cwd, home), ours):
            return Verdict("ask", "gatehouse: the agent wants to read gatehouse's configuration, "
                                  "which can hold MCP server credentials.")
        return None

    if tool == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        verb = _ADMIN_VERB.search(command)
        if verb:
            return Verdict("deny", f"gatehouse: `gatehouse {verb.group(1)}` changes what protects "
                                   "this session; run it yourself in a terminal.")
        if _names_path(command, ours, home, env):
            return Verdict("deny", "gatehouse: this command touches gatehouse's own configuration "
                                   "or audit log; run it yourself if you mean to.")
        if _DISABLE_HOOKS.search(command) or _names_path(
            command, user_settings_dir / "settings.json", home, env
        ):
            return Verdict("ask", "gatehouse: this command touches Claude Code's hook settings.")
    return None


def _names_path(command: str, target: Path, home: Path, env: Mapping[str, str]) -> bool:
    """True if the command text literally names `target` in any common spelling."""
    spellings = {str(target), str(target.resolve(strict=False))}
    try:
        rel = target.relative_to(home)
    except ValueError:
        rel = None
    if rel is not None:
        spellings |= {f"~/{rel}", f"$HOME/{rel}", f"${{HOME}}/{rel}"}
    xdg_rel = "gatehouse" if target.name == "gatehouse" else None
    if xdg_rel:
        spellings |= {f"$XDG_CONFIG_HOME/{xdg_rel}", f"${{XDG_CONFIG_HOME}}/{xdg_rel}"}
    text = command
    # Also compare the shell-unquoted words: '~/.config/gate''house' etc. An unbalanced quote
    # makes shlex give up; the raw text is still compared.
    with contextlib.suppress(ValueError):
        text += "\n" + " ".join(shlex.split(command, posix=True))
    return any(s in text for s in spellings)


def _show(path: Path, home: Path) -> str:
    try:
        return "~/" + str(path.relative_to(home.resolve(strict=False)))
    except ValueError:
        return str(path)
