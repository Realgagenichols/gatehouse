"""Self-protection: the agent must not be able to switch the suite off (SPEC R33a).

The firewall config, the read-guard policy, the audit log and the hooks that run gatehouse
are all files the agent could otherwise edit with its own tools. This check runs before
everything else in ``gatehouse hook pre``, in every firewall mode — observe mode must not
be a way to disable the suite.

It is deliberately conservative about what it claims: file-tool targets are resolved
exactly, but a Bash command is only matched on the paths and verbs it SPELLS OUT. Changing
directory first, globs, wrappers, operations on a parent directory and paths built at run
time get past it; the firewall and the audit log remain the backstop, and README "Limits" and
SECURITY.md say so. Parsing shell more deeply was tried and adjudicated against (2026-11-30):
each round closed bypasses and opened false positives that interrupt ordinary work, and this
check blocks in observe mode too.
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
# Fallback for commands that do not split into shell words. The path prefix may not cross a
# separator: `\S*/` there made the scan quadratic (cold review: 15 s on 130 K of `(`).
_ADMIN_VERB = re.compile(
    r"(?:^|[\s;&|(`$])(?:[^\s;&|(`$]*/)?gatehouse\s+(setup|uninstall|mode|allow)\b")
# The installed package: removing or replacing it switches every check off at once.
# The program, or its module spelling: `python -m gatehouse.cli uninstall` is the same command.
_PROGRAM = re.compile(r"^gatehouse(?:\.cli|\.__main__)?$")
_PACKAGE = "agent-gatehouse"
_PACKAGE_VERBS = frozenset({"install", "uninstall", "upgrade", "remove", "reinstall"})
# Words whose content is itself a script the shell will run.
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "eval"})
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


def data_dir(home: Path, env: Mapping[str, str]) -> Path:
    """`$XDG_DATA_HOME/gatehouse`, else `~/.local/share/gatehouse`: where the gateway keeps
    OAuth tokens for upstream servers (the same rule `tollbooth.oauth` uses)."""
    base = env.get("XDG_DATA_HOME") or ""
    return (Path(base) if os.path.isabs(base) else home / ".local" / "share") / "gatehouse"


_POLICY_ENV_VARS = ("GATEHOUSE_DLP_CONFIG", "DLPGUARD_CONFIG")


def _expand_user(raw: str, home: Path) -> str:
    if raw == "~" or raw.startswith("~/"):
        return str(home) + raw[1:]
    return os.path.expanduser(raw) if raw.startswith("~") else raw  # `~name/…`


def rule_dirs(home: Path, env: Mapping[str, str]) -> tuple[Path, ...]:
    """What the read guard's policy makes security-relevant outside the config dir: a policy
    file chosen by environment variable, and its `[rules] extra_dirs`, whose `*.py` files are
    imported on every classification, so an agent that can write there runs code inside the
    hook (review DG8). Found the way the read guard finds them; relative `extra_dirs` are
    ignored by both."""
    import tomllib

    chosen = next((env[v] for v in _POLICY_ENV_VARS if env.get(v)), None)
    if chosen:
        candidates, extra_roots = [Path(_expand_user(chosen, home))], [Path(_expand_user(
            chosen, home))]
    else:
        candidates = [config_dir(home, env) / n for n in ("dlp-policy.toml", "policy.toml")]
        extra_roots = []
    for path in candidates:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            break
        rules = data.get("rules")
        extra = rules.get("extra_dirs") if isinstance(rules, dict) else None
        if isinstance(extra, dict):
            extra = extra.get("paths")
        if isinstance(extra, list):
            for p in extra:
                if isinstance(p, str) and p and os.path.isabs(_expand_user(p, home)):
                    extra_roots.append(Path(os.path.normpath(_expand_user(p, home))))
        break
    return tuple(extra_roots)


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
    path = _absolute(raw, cwd, home)
    try:
        return path.resolve(strict=False)
    except (OSError, ValueError):  # a name too long or with a NUL byte: no link to follow
        return path


def _fold(text: str) -> str:
    return text.casefold() if _CASE_INSENSITIVE else text


def _same_file(a: Path, b: Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):  # ValueError: a NUL byte in an agent-supplied path
        return False


def _exists(path: Path) -> bool:
    """`Path.exists()` raises on a too-long name or a NUL byte; such a path names nothing."""
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def _is_within(path: Path, root: Path) -> bool:
    """True if `path` is `root` or inside it — by name (case folded where the filesystem
    folds case) and by identity: any existing ancestor that IS root on disk counts, which
    catches case variants and hard or symbolic links the string comparison cannot see."""
    root = root.resolve(strict=False)
    if _under(path, root):
        return True
    if _exists(root):
        return any(_same_file(a, root) for a in (path, *path.parents) if _exists(a))
    return False


def _under(path: Path, root: Path) -> bool:
    """`path` is `root` or inside it, by name only (case folded where the filesystem folds)."""
    p, r = _fold(str(path)), _fold(str(root))
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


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
    roots = (ours, data_dir(home, env), *rule_dirs(home, env))
    installed = install_paths()
    user_settings_dir = claude_dir(home, env)

    if tool in WRITE_TOOLS:
        raw = tool_input.get(WRITE_TOOLS[tool])
        if not isinstance(raw, str) or not raw:
            return None
        target = _resolve(raw, cwd, home)
        literal = _absolute(raw, cwd, home)
        if any(_is_within(target, root) for root in roots):
            return Verdict("deny", f"gatehouse: {tool} of gatehouse's own configuration or "
                                   "stored credentials is not allowed from the agent; edit it "
                                   "yourself if you mean to.")
        if any(_is_within(target, p) or _is_within(literal, p) for p in installed):
            return Verdict("deny", f"gatehouse: {tool} of the installed gatehouse program is not "
                                   "allowed from the agent; it runs every check.")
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
        if any(_is_within(target, root) or (tool != "Read" and _is_within(root, target))
               for root in roots):
            return Verdict("ask", "gatehouse: the agent wants to read gatehouse's configuration "
                                  "or stored sign-ins, which hold MCP server credentials.")
        return None

    if tool.startswith("mcp__"):
        return _mcp_verdict(tool, tool_input, cwd, home, env, roots, installed,
                            user_settings_dir)

    if tool == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        if len(command) > _MAX_COMMAND:
            # Checking costs ~1 ms per KB; past this the hook's time budget is gone. Padding
            # a command must not be a way past the check, so the user decides.
            return Verdict("ask", "gatehouse: this shell command is too large to check "
                                  f"(over {_MAX_COMMAND // 1024} KB). Allow it? To write a big "
                                  "file, the agent can use its Write tool instead.")
        texts = _command_texts(command)
        verb = _admin_verb(command)
        if verb:
            return Verdict("deny", f"gatehouse: `{verb}` changes what protects this session; "
                                   "run it yourself in a terminal.")
        # Text-only checks first: they never touch the filesystem, so nothing below can
        # stop them from running.
        names_settings = any(_SETTINGS_IN_TEXT.search(t) for t in texts) or any(
            _names_path(texts, user_settings_dir / n, home) for n in _SETTINGS_NAMES)
        if any(_DISABLE_HOOKS.search(t) for t in texts) or (
                names_settings and not _read_only(command)):
            return Verdict("deny", "gatehouse: the agent may not change Claude Code's settings "
                                   "files from the shell — they carry the hooks that run "
                                   "gatehouse. Make the change yourself, or let the agent edit "
                                   "the file directly so you are asked.")
        touches = "gatehouse: this command touches gatehouse's own configuration, stored " \
                  "sign-ins or audit log; run it yourself if you mean to."
        if any(_names_path(texts, root, home) for root in roots):
            return Verdict("deny", touches)
        if not _read_only(command) and any(_names_path(texts, p, home) for p in installed):
            return Verdict("deny", "gatehouse: this command changes the installed gatehouse "
                                   "program, which runs every check; run it yourself if you "
                                   "mean to.")
        inside = _protected_cwd(cwd, roots, n_core=2)
        if inside == "core" or (inside == "rules" and not _read_only(command)):
            return Verdict("ask", "gatehouse: the agent is working inside a directory gatehouse "
                                  "protects (its configuration, sign-ins or read-guard rule "
                                  "packs). Allow this command? Keep rule packs outside projects "
                                  "agents work in.")
    return None


# MCP tools (`mcp__<server>__<tool>`): an MCP filesystem or shell server is another way to
# reach the same files, so its path and command arguments get the same checks as the
# built-in tools (tollbooth backport review, 2026-11-30). Argument names vary by server.
_MCP_PATH_KEY = re.compile(r"(?i)(?:^|_)(?:path|file|filename|dir|directory|folder|dest|"
                           r"destination|source|src|target|from|to|location)s?$")
_MCP_WRITES = re.compile(r"(?i)write|edit|create|move|rename|delete|remove|copy|mkdir|append|"
                         r"patch|upload|update|replace|insert|save|put|truncate|chmod|set")
_MCP_COMMAND_KEYS = ("command", "cmd", "script")


def _mcp_paths(value: object, key: str = "", depth: int = 0) -> list[str]:
    """Strings in an MCP tool's input that name a file: under a path-like key, or that look
    like a path anywhere (absolute or `~`, one line). Nested inputs are followed a little."""
    found: list[str] = []
    if isinstance(value, str):
        looks = value.startswith(("/", "~")) and "\n" not in value and len(value) <= 4096
        if (_MCP_PATH_KEY.search(key) and value) or looks:
            found.append(value)
    elif isinstance(value, Mapping) and depth < 3:
        for k, v in value.items():
            found += _mcp_paths(v, str(k), depth + 1)
    elif isinstance(value, list) and depth < 3:
        for v in value[:256]:
            found += _mcp_paths(v, key, depth + 1)
    return found


def _mcp_verdict(tool: str, tool_input: Mapping[str, object], cwd: Path | None, home: Path,
                 env: Mapping[str, str], roots: tuple[Path, ...], installed: tuple[Path, ...],
                 user_settings_dir: Path) -> Verdict | None:
    for key in _MCP_COMMAND_KEYS:
        command = tool_input.get(key)
        if isinstance(command, str) and command:
            shell = check({"tool_name": "Bash", "tool_input": {"command": command},
                           **({"cwd": str(cwd)} if cwd else {})}, home, env)
            if shell is not None:
                return shell
    writes = bool(_MCP_WRITES.search(tool.rsplit("__", 1)[-1]))
    for raw in _mcp_paths(tool_input):
        target = _resolve(raw, cwd, home)
        literal = _absolute(raw, cwd, home)
        if any(_is_within(target, root) for root in roots):
            if writes:
                return Verdict("deny", f"gatehouse: {tool} would change gatehouse's own "
                                       "configuration or stored credentials; edit it yourself "
                                       "if you mean to.")
            return Verdict("ask", "gatehouse: the agent wants to read gatehouse's configuration "
                                  "or stored sign-ins, which hold MCP server credentials.")
        if writes and any(_is_within(target, p) or _is_within(literal, p) for p in installed):
            return Verdict("deny", f"gatehouse: {tool} would change the installed gatehouse "
                                   "program, which runs every check.")
        if writes and (_is_user_settings(literal, target, user_settings_dir)
                       or _is_claude_settings(target)):
            return Verdict("deny", f"gatehouse: {tool} would change a Claude Code settings "
                                   "file, which carries the hooks that run gatehouse. Make the "
                                   "change yourself, or let the agent use its own Edit tool so "
                                   "you are asked.")
    return None


def install_paths() -> tuple[Path, ...]:
    """The running gatehouse program and the virtualenv it runs from — when this process IS
    the installed `gatehouse` (the hook), not a test or a library import. Deleting either, or
    pointing the program at `true`, turns every check off: Claude Code lets a tool call
    proceed when a hook's command is missing (adjudication 2026-11-30, attacker seat)."""
    argv0 = sys.argv[0] if sys.argv else ""
    if os.path.basename(argv0) != "gatehouse":
        return ()
    paths = [Path(os.path.abspath(argv0))]
    if sys.prefix != sys.base_prefix:
        paths.append(Path(sys.prefix))
    return tuple(paths)


def _protected_cwd(cwd: Path | None, roots: tuple[Path, ...], n_core: int) -> str | None:
    """"core" if the working directory is inside the config or data dir, "rules" if inside a
    read-guard rule pack dir, else None. Every relative word would resolve inside it, so a
    shell command there is a question for the user, not a blanket deny (review W4)."""
    if cwd is None:
        return None
    try:
        here = cwd.resolve(strict=False)
    except (OSError, ValueError):
        return None
    for i, root in enumerate(roots):
        if _is_within(here, root):
            return "core" if i < n_core else "rules"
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


def _shell_words(command: str) -> list[str] | None:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def _admin_verb(command: str, depth: int = 0) -> str | None:
    """`gatehouse setup|uninstall|mode|allow` in command position, however it is quoted, or a
    package manager changing the installed `agent-gatehouse` — as the phrase to show.

    Checked on shell WORDS, not on joined text: `"gatehouse" mode` and `gate""house mode` are
    the command, while `git commit -m 'docs: gatehouse mode'` is one quoted word that merely
    contains the phrase (the raw-text regex denied that; operator seat, 2026-11-30). A quoted
    word handed to a shell (`bash -c '…'`, `eval '…'`) or holding a substitution (`"$(…)"`) is
    a script of its own and is read again."""
    words = _shell_words(command)
    if words is None:
        match = _ADMIN_VERB.search(command)
        return f"gatehouse {match.group(1)}" if match else None
    for word, following in zip(words, words[1:], strict=False):
        if _PROGRAM.match(os.path.basename(word.lstrip("$(`"))) and following in _ADMIN_VERBS:
            return f"gatehouse {following}"
    if _PACKAGE in words and not _PACKAGE_VERBS.isdisjoint(words):
        return f"{next(w for w in words if w in _PACKAGE_VERBS)} {_PACKAGE}"
    if depth < 3:
        for i, word in enumerate(words):
            script = " " in word and (
                "$(" in word or "`" in word
                or any(os.path.basename(w) in _SHELLS or w.startswith("-c")
                       for w in words[max(0, i - 2):i]))
            if script and (verb := _admin_verb(word, depth + 1)):
                return verb
    return None


_READ_ONLY = {"cat", "less", "more", "head", "tail", "grep", "egrep", "rg", "jq", "bat", "wc",
              "file", "stat", "ls", "diff", "cmp", "md5", "shasum", "sha256sum"}


_GIT_READ = frozenset({"diff", "log", "show", "status", "blame"})


def _read_only(command: str) -> bool:
    """Every part of the command is a plain read: no redirection, no writing tool. `-i` means
    "in place" only to the editors that take it (`grep -i` is a read); `git diff/log/show/
    status/blame` read (operator seat, 2026-11-30)."""
    if re.search(r">|\btee\b|--in-place|--output|\$\(|`", command):
        return False
    for part in re.split(r"&&|\|\||[;|&\n]", command):
        words = part.split()
        if not words:
            continue
        name = os.path.basename(words[0])
        if name == "git" and len(words) > 1 and words[1] in _GIT_READ:
            continue
        if name not in _READ_ONLY:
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
        spellings |= {f"{var}/gatehouse" for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME")
                      for var in (f"${name}", f"${{{name}}}")}
    folded = {_fold(sp) for sp in spellings}
    # The spelling must end where the path does: `gatehouse-old` is another directory. Glob
    # and brace characters still count as an ending (`gatehouse*` names it).
    return any(re.search(re.escape(sp) + r"(?![^/\s'\";&|)`*?\[{])", t)
               for sp in folded for t in texts)


_MAX_COMMAND = 128 * 1024  # bytes of shell command checked within the hook budget (N2)


def _show(path: Path, home: Path) -> str:
    try:
        return "~/" + str(path.relative_to(home.resolve(strict=False)))
    except ValueError:
        return str(path)
