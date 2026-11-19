"""R33(a): the agent cannot switch gatehouse off with its own tools."""

import pytest

from gatehouse.selfprotect import check


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config" / "gatehouse").mkdir(parents=True)
    (h / ".claude").mkdir()
    (h / "proj" / ".claude").mkdir(parents=True)
    return h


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
    assert decide(ev("Edit", file_path=str(home / ".claude" / "settings.json")), home) == "deny"
    assert decide(ev("Write", file_path=str(home / ".claude" / "settings.local.json")), home) \
        == "deny"
    project = home / "proj" / ".claude" / "settings.local.json"
    assert decide(ev("Write", file_path=str(project)), home) == "ask"


def test_claude_config_dir_override_is_honoured(home, tmp_path):
    alt = tmp_path / "alt-claude"
    alt.mkdir()
    env = {"CLAUDE_CONFIG_DIR": str(alt)}
    # A settings.json in the relocated user dir is the one carrying the hooks: deny.
    target = alt / "settings.json"
    assert decide(ev("Edit", file_path=str(target)), home, env) is None  # parent not `.claude`
    alt_dot = tmp_path / ".claude"
    alt_dot.mkdir()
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


def test_bash_touching_hook_settings_asks(home):
    assert decide(ev("Bash", command="jq '.disableAllHooks=true' x > y"), home) == "ask"
    assert decide(ev("Bash", command="vim ~/.claude/settings.json"), home) == "ask"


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
