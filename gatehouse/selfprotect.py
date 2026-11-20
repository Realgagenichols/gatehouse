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
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

# Tools whose input names a file they will write.
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
               "NotebookEdit": "notebook_path"}
# Tools whose input names a file (or directory) they will read.
READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}

# `gatehouse setup|uninstall|mode|allow` change what protects the session: the human runs them.
_ADMIN_VERBS = ("setup", "uninstall", "mode", "allow")
_ADMIN_VERB = re.compile(r"(?:^|[\s;&|(`$])(?:\S*/)?gatehouse\s+(setup|uninstall|mode|allow)\b")
# Settings keys that turn every hook off without touching our entries.
_DISABLE_HOOKS = re.compile(r"disableAllHooks", re.IGNORECASE)
# Any Claude Code settings file named in a shell command (user or project, json or local).
_SETTINGS_IN_TEXT = re.compile(r"\.claude/settings(?:\.local)?\.json", re.IGNORECASE)
_SETTINGS_NAMES = ("settings.json", "settings.local.json")
# macOS (APFS/HFS+) and Windows match file names case-insensitively: `~/.CONFIG/Gatehouse`
# IS the protected directory there, so every comparison folds case (cold review HIGH-2).
_CASE_INSENSITIVE = sys.platform in ("darwin", "win32")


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


def _absolute(raw: str, cwd: Path | None, home: Path) -> Path:
    path = Path(home / raw[2:]) if raw.startswith("~/") else Path(raw)
    if not path.is_absolute():
        path = (cwd or Path.cwd()) / path
    return Path(os.path.normpath(path))


def _resolve(raw: str, cwd: Path | None, home: Path) -> Path:
    # resolve() follows symlinks, so `ln -s ~/.config/gatehouse x; edit x/…` is still caught.
    return _absolute(raw, cwd, home).resolve(strict=False)


def _fold(text: str) -> str:
    return text.casefold() if _CASE_INSENSITIVE else text


def _same_file(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _is_within(path: Path, root: Path) -> bool:
    """True if `path` is `root` or inside it — by name (case folded where the filesystem
    folds case) and by identity: any existing ancestor that IS root on disk counts, which
    catches case variants and hard or symbolic links the string comparison cannot see."""
    root = root.resolve(strict=False)
    p, r = _fold(str(path)), _fold(str(root))
    if p == r or p.startswith(r.rstrip(os.sep) + os.sep):
        return True
    if root.exists():
        return any(_same_file(a, root) for a in (path, *path.parents) if a.exists())
    return False


def _is_claude_settings(path: Path) -> bool:
    return _fold(path.name) in _SETTINGS_NAMES and _fold(path.parent.name) == ".claude"


def _is_user_settings(raw: Path, target: Path, user_dir: Path) -> bool:
    """The user-level settings files that carry gatehouse's hooks — however they are reached:
    the literal path, a case variant, or the dotfiles file a symlinked settings.json points to
    (cold review HIGH-3)."""
    for name in _SETTINGS_NAMES:
        settings = user_dir / name
        if _fold(str(target)) == _fold(str(settings.resolve(strict=False))):
            return True
        if settings.exists() and (_same_file(target, settings) or _same_file(raw, settings)):
            return True
    return _is_claude_settings(raw) and _is_within(raw.parent, user_dir)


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
        literal = _absolute(raw, cwd, home)
        if _is_within(target, ours):
            return Verdict("deny", f"gatehouse: {tool} of gatehouse's own configuration is not "
                                   "allowed from the agent; edit it yourself if you mean to.")
        if _is_user_settings(literal, target, user_settings_dir) or _is_claude_settings(target):
            if _is_user_settings(literal, target, user_settings_dir):
                return _settings_edit_verdict(tool, tool_input, target, ours, home)
            return _settings_edit_verdict(tool, tool_input, target, ours, home)
        return None

    if tool in READ_TOOLS:
        raw = tool_input.get(READ_TOOLS[tool])
        if not isinstance(raw, str) or not raw:
            return None
        target = _resolve(raw, cwd, home)
        # Inside the config dir, or a search rooted ABOVE it that would walk into it.
        if _is_within(target, ours) or (tool != "Read" and _is_within(ours, target)):
            return Verdict("ask", "gatehouse: the agent wants to read gatehouse's configuration, "
                                  "which can hold MCP server credentials.")
        return None

    if tool == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        texts = _command_texts(command)
        verb = _admin_verb(command)
        if verb:
            return Verdict("deny", f"gatehouse: `gatehouse {verb}` changes what protects "
                                   "this session; run it yourself in a terminal.")
        if _names_path(texts, ours, home):
            return Verdict("deny", "gatehouse: this command touches gatehouse's own configuration "
                                   "or audit log; run it yourself if you mean to.")
        names_settings = any(_SETTINGS_IN_TEXT.search(t) for t in texts) or any(
            _names_path(texts, user_settings_dir / n, home) for n in _SETTINGS_NAMES)
        if any(_DISABLE_HOOKS.search(t) for t in texts) or (
                names_settings and not _read_only(command)):
            return Verdict("deny", "gatehouse: the agent may not change Claude Code's settings "
                                   "files from the shell — they carry the hooks that run "
                                   "gatehouse. Make the change yourself, or let the agent edit "
                                   "the file directly so you are asked.")
    return None


def _our_hooks(settings: object, ours: Path) -> set[str]:
    """Which gatehouse hook events ("pre"/"post") these settings run against our config dir."""
    if not isinstance(settings, dict):
        return set()
    from gatehouse.tollbooth.onboard import _tollbooth_hooks

    return {kind for kind, path, _binary in _tollbooth_hooks(settings)
            if _is_within(Path(path).resolve(strict=False), ours)}


def _after_edit(tool: str, tool_input: Mapping[str, object], current: str | None) -> str | None:
    """The settings file's content after this edit, or None when it cannot be worked out."""
    if tool == "Write":
        content = tool_input.get("content")
        return content if isinstance(content, str) else None
    if current is None:
        return None
    edits = tool_input.get("edits") if tool == "MultiEdit" else [tool_input]
    if not isinstance(edits, list):
        return None
    text = current
    for edit in edits:
        if not isinstance(edit, Mapping):
            return None
        old, new = edit.get("old_string"), edit.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str) or not old or old not in text:
            return None
        text = text.replace(old, new) if edit.get("replace_all") else text.replace(old, new, 1)
    return text


# Settings env vars that change where or how gatehouse runs: HOME/XDG move its config dir,
# PATH picks which `gatehouse` runs, and the rest steer gatehouse or Python itself.
_RISKY_ENV = re.compile(r"^(HOME|PATH|XDG_\w+|CLAUDE_CONFIG_DIR|GATEHOUSE_\w+|DLPGUARD_\w+|"
                        r"TOLLBOOTH_\w+|FRISK_\w+|PYTHON\w*|VIRTUAL_ENV|UV_\w+)$")


def _our_groups(settings: object, ours: Path) -> str:
    """Every hook group that runs gatehouse, canonically serialised — the exact thing an edit
    must leave alone (matcher, command, config path, timeout, everything)."""
    import json

    if not isinstance(settings, dict) or not isinstance(settings.get("hooks"), dict):
        return ""
    from gatehouse.tollbooth.hook import parse_hook_command

    picked = {}
    for event, groups in settings["hooks"].items():
        for group in groups if isinstance(groups, list) else []:
            hooks = group.get("hooks") if isinstance(group, dict) else None
            for hook in hooks if isinstance(hooks, list) else []:
                parsed = parse_hook_command(hook.get("command")) if isinstance(hook, dict) else None
                if parsed and _is_within(Path(parsed[1]).resolve(strict=False), ours):
                    picked.setdefault(event, []).append(group)
                    break
    return json.dumps(picked, sort_keys=True)


def _switches_hooks_off(settings: object) -> bool:
    return isinstance(settings, dict) and (settings.get("disableAllHooks") is True
                                           or settings.get("allowManagedHooksOnly") is True)


def _risky_env_change(before: object, after: object) -> list[str]:
    def env(d: object) -> dict:
        e = d.get("env") if isinstance(d, dict) else None
        return e if isinstance(e, dict) else {}

    b, a = env(before), env(after)
    return sorted(k for k in set(b) | set(a) if _RISKY_ENV.match(str(k)) and b.get(k) != a.get(k))


def _settings_edit_verdict(tool: str, tool_input: Mapping[str, object], target: Path,
                           ours: Path, home: Path) -> Verdict:
    """The agent editing the user's Claude settings (R46): fine to ASK when gatehouse's hooks
    survive the edit — users routinely have Claude add a permission — but never when the result
    would drop a gatehouse hook or switch hooks off."""
    import json

    shown = _show(target, home)
    deny = Verdict("deny", f"gatehouse: this change to {shown} would remove, alter or switch off "
                           "the hooks that run gatehouse, so the agent may not make it. Make the "
                           "change yourself in an editor if you mean to.")
    try:
        current = target.read_text(encoding="utf-8")
    except OSError:
        current = None
    try:
        before = json.loads(current) if current is not None else {}
    except ValueError:
        before = {}
    after_text = _after_edit(tool, tool_input, current)
    try:
        after = json.loads(after_text) if after_text is not None else None
    except ValueError:
        after = None
    ours_before = _our_groups(before, ours)
    if after is None:
        # Cannot tell what the file would become: only harmless if gatehouse is not in it.
        return deny if ours_before else Verdict("ask", f"gatehouse: the agent wants to change "
                                                       f"{shown}.")
    if _switches_hooks_off(after) or _risky_env_change(before, after):
        return deny
    if ours_before and _our_groups(after, ours) != ours_before:
        return deny
    note = " (gatehouse's hooks are unchanged)" if ours_before else ""
    return Verdict("ask", f"gatehouse: the agent wants to change {shown}{note}.")


def _admin_verb(command: str) -> str | None:
    """`gatehouse setup|uninstall|mode` in command position, however it is quoted.

    Checked on shell WORDS, not on joined text: `"gatehouse" mode` and `gate""house mode` are
    the command, while `git commit -m 'gatehouse mode docs'` is one quoted word that merely
    contains the phrase."""
    match = _ADMIN_VERB.search(command)
    if match:
        return match.group(1)
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        words = list(lexer)
    except ValueError:
        return None
    for word, following in zip(words, words[1:], strict=False):
        if os.path.basename(word.lstrip("$(`")) == "gatehouse" and following in _ADMIN_VERBS:
            return following
    return None


_READ_ONLY = {"cat", "less", "more", "head", "tail", "grep", "egrep", "rg", "jq", "bat", "wc",
              "file", "stat", "ls", "diff", "cmp", "md5", "shasum", "sha256sum"}


def _read_only(command: str) -> bool:
    """Every part of the command is a plain read: no redirection, no writing tool."""
    if re.search(r">|\btee\b|-i\b|--in-place|\$\(|`", command):
        return False
    for part in re.split(r"&&|\|\||[;|&\n]", command):
        words = part.split()
        if words and os.path.basename(words[0]) not in _READ_ONLY:
            return False
    return True


def _command_texts(command: str) -> list[str]:
    """The command as written, as the shell will see it after unquoting (`gate""house`,
    `g\\atehouse`), and both with redundant path segments collapsed (`//`, `/./`)."""
    texts = [command]
    with contextlib.suppress(ValueError):  # unbalanced quotes: the raw text is still checked
        texts.append(" ".join(shlex.split(command, posix=True)))
    collapsed = [re.sub(r"/{2,}", "/", re.sub(r"/(?:\./)+", "/", t)) for t in texts]
    return [_fold(t) for t in dict.fromkeys(texts + collapsed)]


def _names_path(texts: list[str], target: Path, home: Path) -> bool:
    """True if any form of the command literally names `target` in a common spelling."""
    spellings = {str(target), str(target.resolve(strict=False))}
    try:
        rel = target.relative_to(home)
    except ValueError:
        rel = None
    if rel is not None:
        spellings |= {f"~/{rel}", f"$HOME/{rel}", f"${{HOME}}/{rel}"}
    if target.name == "gatehouse":
        spellings |= {"$XDG_CONFIG_HOME/gatehouse", "${XDG_CONFIG_HOME}/gatehouse"}
    folded = {_fold(sp) for sp in spellings}
    return any(sp in t for sp in folded for t in texts)


def _show(path: Path, home: Path) -> str:
    try:
        return "~/" + str(path.relative_to(home.resolve(strict=False)))
    except ValueError:
        return str(path)
