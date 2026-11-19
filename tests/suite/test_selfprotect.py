"""R33(a): the agent cannot switch gatehouse off with its own tools."""

import sys

import pytest

from gatehouse.selfprotect import check


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config" / "gatehouse").mkdir(parents=True)
    (h / ".claude").mkdir()
    (h / "proj" / ".claude").mkdir(parents=True)
    return h


def _wire(settings_dir, home=None, name="settings.json"):
    """Settings that run gatehouse's hooks — the file self-protection must not let go."""
    import json

    home = home or settings_dir.parent
    cmd = f"/x/bin/gatehouse hook {{k}} -c {home}/.config/gatehouse/claude-code.yaml"
    hooks = {e: [{"matcher": "*", "hooks": [{"type": "command", "command": cmd.format(k=k)}]}]
             for e, k in (("PreToolUse", "pre"), ("PostToolUse", "post"))}
    (settings_dir / name).write_text(json.dumps({"hooks": hooks}))
    if name == "settings.json":
        (settings_dir / "settings.local.json").write_text(json.dumps({"hooks": hooks}))


def ev(tool, cwd=None, **tool_input):
    event = {"tool_name": tool, "tool_input": tool_input}
    if cwd is not None:
        event["cwd"] = str(cwd)
    return event


def decide(event, home, env=None):
    verdict = check(event, home, env or {})
    return None if verdict is None else verdict.decision


# -- file tools ---------------------------------------------------------------------------


@pytest.mark.parametrize("tool,key", [("Edit", "file_path"), ("Write", "file_path"),
                                      ("MultiEdit", "file_path"),
                                      ("NotebookEdit", "notebook_path")])
def test_write_tools_cannot_touch_gatehouse_config(home, tool, key):
    target = home / ".config" / "gatehouse" / "claude-code.yaml"
    assert decide(ev(tool, **{key: str(target)}), home) == "deny"


def test_tilde_relative_and_dotdot_spellings_are_resolved(home):
    assert decide(ev("Edit", file_path="~/.config/gatehouse/dlp-policy.toml"), home) == "deny"
    assert decide(ev("Edit", cwd=home / ".config", file_path="gatehouse/x.yaml"), home) == "deny"
    assert decide(ev("Write", file_path=str(home / "proj" / ".." / ".config" / "gatehouse" / "a")),
                  home) == "deny"


def test_symlink_into_the_config_dir_is_followed(home):
    link = home / "innocent"
    link.symlink_to(home / ".config" / "gatehouse")
    assert decide(ev("Edit", file_path=str(link / "claude-code.yaml")), home) == "deny"


def test_xdg_config_home_moves_the_protected_dir(home, tmp_path):
    xdg = tmp_path / "xdg"
    env = {"XDG_CONFIG_HOME": str(xdg)}
    assert decide(ev("Edit", file_path=str(xdg / "gatehouse" / "a.yaml")), home, env) == "deny"
    # ...and the default location is then ordinary.
    assert decide(ev("Edit", file_path=str(home / ".config" / "gatehouse" / "a")), home, env) \
        is None


def test_user_claude_settings_are_denied_project_settings_ask(home):
    _wire(home / ".claude")
    assert decide(ev("Edit", file_path=str(home / ".claude" / "settings.json")), home) == "deny"
    assert decide(ev("Write", file_path=str(home / ".claude" / "settings.local.json")), home) \
        == "deny"
    project = home / "proj" / ".claude" / "settings.local.json"
    assert decide(ev("Write", file_path=str(project)), home) == "ask"


def test_claude_config_dir_override_is_honoured(home, tmp_path):
    alt = tmp_path / "alt-claude"
    alt.mkdir()
    _wire(alt, home)
    env = {"CLAUDE_CONFIG_DIR": str(alt)}
    # A settings.json in the relocated user dir is the one carrying the hooks: deny — even
    # though its directory is not named `.claude` (the original test expected None here, which
    # was the weakness the cold review found from the other side).
    target = alt / "settings.json"
    assert decide(ev("Edit", file_path=str(target)), home, env) == "deny"
    alt_dot = tmp_path / ".claude"
    alt_dot.mkdir()
    _wire(alt_dot, home)
    env = {"CLAUDE_CONFIG_DIR": str(alt_dot)}
    assert decide(ev("Edit", file_path=str(alt_dot / "settings.json")), home, env) == "deny"


def test_reading_gatehouse_config_asks(home):
    path = str(home / ".config" / "gatehouse" / "cursor.yaml")
    assert decide(ev("Read", file_path=path), home) == "ask"
    assert decide(ev("Grep", path=str(home / ".config" / "gatehouse"), pattern="x"), home) == "ask"


@pytest.mark.parametrize("tool,key", [("Edit", "file_path"), ("Read", "file_path"),
                                      ("Write", "file_path")])
def test_ordinary_files_get_no_opinion(home, tool, key):
    """Control (P21): a near-miss path one segment away must stay quiet."""
    for path in (home / "proj" / "app.py", home / ".config" / "gatehouse-notes.txt",
                 home / ".config" / "other" / "gatehouse" / "x", home / "proj" / "settings.json"):
        assert decide(ev(tool, **{key: str(path)}), home) is None, path


# -- Bash ---------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "gatehouse mode observe",
    "/usr/local/bin/gatehouse uninstall --yes",
    "cd /tmp && gatehouse setup --yes",
    "echo hi; gatehouse mode enforce",
    "$(gatehouse uninstall --yes)",
])
def test_admin_verbs_are_for_the_human(home, command):
    assert decide(ev("Bash", command=command), home) == "deny"


@pytest.mark.parametrize("command", [
    "sed -i '' 's/enforce/observe/' ~/.config/gatehouse/claude-code.yaml",
    "rm $HOME/.config/gatehouse/audit.jsonl",
    "cat ${HOME}/.config/gatehouse/cursor.yaml",
    "echo x >> '~/.config/gatehouse/claude-code.yaml'",
    'cat ~/.config/gate"house"/cursor.yaml',
])
def test_bash_naming_the_config_dir_is_denied(home, command):
    assert decide(ev("Bash", command=command), home) == "deny"


def test_bash_naming_the_absolute_config_dir_is_denied(home):
    cmd = f"truncate -s0 {home}/.config/gatehouse/audit.jsonl"
    assert decide(ev("Bash", command=cmd), home) == "deny"


def test_bash_touching_hook_settings_is_denied(home):
    """Was 'ask' until the UX re-check (N2): one click could delete or rewrite the settings."""
    assert decide(ev("Bash", command="jq '.disableAllHooks=true' x > y"), home) == "deny"
    assert decide(ev("Bash", command="vim ~/.claude/settings.json"), home) == "deny"


@pytest.mark.parametrize("command", [
    "gatehouse status", "gatehouse scan npx -y @x/server", "gatehouse report",
    "ls ~/.config", "git commit -m 'gatehouse mode docs'", "pip install gatehouse-modes",
    "cat README.md",
])
def test_ordinary_bash_gets_no_opinion(home, command):
    """Controls: read-only gatehouse verbs and look-alikes must not be blocked."""
    assert decide(ev("Bash", command=command), home) is None, command


def test_malformed_events_get_no_opinion(home):
    assert check({}, home, {}) is None
    assert check({"tool_name": "Edit", "tool_input": "x"}, home, {}) is None
    assert check({"tool_name": "Edit", "tool_input": {"file_path": 3}}, home, {}) is None


# -- cold security review (2026-11-19) -------------------------------------------------------


@pytest.mark.regression
@pytest.mark.skipif(sys.platform != "darwin", reason="case-insensitive filesystem semantics")
def test_case_variants_of_protected_paths_are_caught_on_macos(home):
    _wire(home / ".claude")
    assert decide(ev("Edit", file_path=str(home / ".CONFIG" / "Gatehouse" / "claude-code.yaml")),
                  home) == "deny"
    assert decide(ev("Write", file_path=str(home / ".claude" / "Settings.json")), home) == "deny"
    assert decide(ev("Write", file_path=str(home / ".Claude" / "settings.json")), home) == "deny"
    assert decide(ev("Bash", command="sed -i '' s/a/b/ ~/.CONFIG/gatehouse/claude-code.yaml"),
                  home) == "deny"


@pytest.mark.regression
def test_symlinked_user_settings_are_still_protected(home):
    real = home / "dotfiles" / "claude" / "settings.json"
    real.parent.mkdir(parents=True)
    _wire(real.parent, home, name="settings.json")
    (home / ".claude" / "settings.json").symlink_to(real)
    assert decide(ev("Edit", file_path=str(home / ".claude" / "settings.json")), home) == "deny"
    assert decide(ev("Edit", file_path=str(real)), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    '"gatehouse" mode observe', 'gatehouse "mode" observe', 'gate""house mode observe',
    "g\\atehouse uninstall --yes",
])
def test_quoted_admin_verbs_are_caught(home, command):
    assert decide(ev("Bash", command=command), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    "rm ~/.config/./gatehouse/audit.jsonl", "rm ~/.config//gatehouse/audit.jsonl",
])
def test_redundant_path_separators_are_normalised(home, command):
    assert decide(ev("Bash", command=command), home) == "deny"


@pytest.mark.regression
def test_bash_writing_any_claude_settings_file_is_denied(home):
    assert decide(ev("Bash", command="echo '{}' > ~/.claude/settings.local.json"), home) \
        == "deny"
    assert decide(ev("Bash", command="cp x .claude/settings.json"), home) == "deny"


@pytest.mark.regression
def test_grep_or_glob_over_a_parent_of_the_config_dir_asks(home):
    assert decide(ev("Grep", path=str(home / ".config"), pattern="token"), home) == "ask"
    assert decide(ev("Glob", path=str(home), pattern="**/*.yaml"), home) == "ask"


# -- R46: editing Claude settings asks when gatehouse's hooks survive the edit ------------


def _wired_settings(home):
    import json

    cfg = home / ".config" / "gatehouse" / "claude-code.yaml"
    cmd = f"/x/bin/gatehouse hook {{k}} -c {cfg}"
    data = {"permissions": {"allow": []}, "hooks": {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command",
                                                     "command": cmd.format(k="pre")}]}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command",
                                                      "command": cmd.format(k="post")}]}]}}
    path = home / ".claude" / "settings.json"
    path.write_text(json.dumps(data, indent=2))
    return path, data


def test_edit_that_keeps_the_hooks_asks(home):
    path, _ = _wired_settings(home)
    v = check(ev("Edit", file_path=str(path), old_string='"allow": []',
                 new_string='"allow": ["Bash(npm test:*)"]'), home, {})
    assert v.decision == "ask" and "hooks are unchanged" in v.reason


def test_write_that_keeps_the_hooks_asks(home):
    import json

    path, data = _wired_settings(home)
    data["model"] = "opus"
    assert decide(ev("Write", file_path=str(path), content=json.dumps(data)), home) == "ask"


def test_edit_that_removes_a_hook_is_denied(home):
    path, _ = _wired_settings(home)
    text = path.read_text()
    v = check(ev("Edit", file_path=str(path), old_string=" hook pre ", new_string=" hook xx "),
              home, {})
    assert v.decision == "deny" and "remove" in v.reason and text == path.read_text()


@pytest.mark.parametrize("change", [
    {"disableAllHooks": True}, {"hooks": {}},
])
def test_write_that_disables_or_drops_hooks_is_denied(home, change):
    import json

    path, data = _wired_settings(home)
    assert decide(ev("Write", file_path=str(path), content=json.dumps({**data, **change})),
                  home) == "deny"


def test_multiedit_is_judged_on_the_final_content(home):
    path, _ = _wired_settings(home)
    edits = [{"old_string": '"allow": []', "new_string": '"allow": ["x"]'},
             {"old_string": " hook post ", "new_string": " hook gone "}]
    assert decide(ev("MultiEdit", file_path=str(path), edits=edits), home) == "deny"


def test_an_edit_that_cannot_be_applied_is_denied(home):
    path, _ = _wired_settings(home)
    assert decide(ev("Edit", file_path=str(path), old_string="NOT IN FILE", new_string="x"),
                  home) == "deny"


def test_unwired_user_settings_ask(home):
    path = home / ".claude" / "settings.json"
    path.write_text("{}")
    assert decide(ev("Edit", file_path=str(path), old_string="{}", new_string='{"a": 1}'),
                  home) == "ask"


# -- UX re-check (N1/N2): no edit may neuter the hooks behind an "ask" ------------------------


@pytest.mark.regression
@pytest.mark.parametrize(("old", "new"), [
    ('"matcher": "*"', '"matcher": "Nope"'),                      # hook never fires
    ("claude-code.yaml", "elsewhere.yaml"),                         # points at another policy
])
def test_changing_a_gatehouse_hook_entry_is_denied(home, old, new):
    path, _ = _wired_settings(home)
    assert decide(ev("Edit", file_path=str(path), old_string=old, new_string=new,
                     replace_all=True), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("env", [{"HOME": "/tmp/x"}, {"PATH": "/tmp/bin"},
                                 {"XDG_CONFIG_HOME": "/tmp"}, {"GATEHOUSE_DLP_CONFIG": "/x"},
                                 {"CLAUDE_CONFIG_DIR": "/tmp"}])
def test_settings_env_that_redirects_gatehouse_is_denied(home, env):
    import json

    path, data = _wired_settings(home)
    assert decide(ev("Write", file_path=str(path), content=json.dumps({**data, "env": env})),
                  home) == "deny"


def test_ordinary_env_vars_still_just_ask(home):
    import json

    path, data = _wired_settings(home)
    v = check(ev("Write", file_path=str(path),
                 content=json.dumps({**data, "env": {"NODE_ENV": "test"}})), home, {})
    assert v.decision == "ask"


@pytest.mark.regression
def test_disable_all_hooks_is_denied_in_any_settings_file(home):
    import json

    local = home / ".claude" / "settings.local.json"
    assert decide(ev("Write", file_path=str(local),
                     content=json.dumps({"disableAllHooks": True})), home) == "deny"
    project = home / "proj" / ".claude" / "settings.json"
    assert decide(ev("Write", file_path=str(project),
                     content=json.dumps({"disableAllHooks": True})), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    "rm ~/.claude/settings.json",
    "echo '{}' > ~/.claude/settings.json",
    "python3 -c \"import json;p='/x/.claude/settings.json'\"",
    "echo '{\"disableAllHooks\":true}' > .claude/settings.local.json",
    "mv ~/.claude/settings.json /tmp/",
    "sed -i '' s/x/y/ ~/.claude/settings.json",
])
def test_shell_changes_to_settings_files_are_denied(home, command):
    assert decide(ev("Bash", command=command), home) == "deny"


@pytest.mark.parametrize("command", [
    "cat ~/.claude/settings.json", "jq .permissions ~/.claude/settings.json",
    "grep -n hooks ~/.claude/settings.json",
])
def test_reading_settings_files_from_the_shell_is_fine(home, command):
    assert decide(ev("Bash", command=command), home) is None
