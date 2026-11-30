"""Open-source readiness review (2026-11-29): the self-protection gaps left from the original
tollbooth review — B1's shell spellings and W6's unguarded OAuth token store."""

import pytest

from tests.suite.test_selfprotect import decide, ev


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    (h / ".config" / "gatehouse").mkdir(parents=True)
    (h / ".config" / "gatehouse" / "claude-code.yaml").write_text("mode: enforce\n")
    (h / ".local" / "share" / "gatehouse" / "oauth").mkdir(parents=True)
    (h / ".claude").mkdir()
    (h / "proj").mkdir()
    return h


@pytest.mark.regression
@pytest.mark.parametrize("command", [
    "cat ~/.local/share/gatehouse/oauth/notion.json",
    "python3 tool.py --out=$HOME/.config/gatehouse/claude-code.yaml",
])
def test_the_token_store_and_assignment_spellings_are_named(home, command):
    """Review W6: the OAuth token store was outside self-protection entirely; a path after
    `--opt=` is still a literal spelling."""
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize(("tool", "key", "expected"), [
    ("Read", "file_path", "ask"), ("Write", "file_path", "deny"), ("Edit", "file_path", "deny"),
])
def test_file_tools_on_the_token_store_are_guarded(home, tool, key, expected):
    target = home / ".local" / "share" / "gatehouse" / "oauth" / "notion.json"
    assert decide(ev(tool, **{key: str(target)}), home) == expected


def test_xdg_data_home_moves_the_token_store(home, tmp_path):
    data = tmp_path / "data"
    (data / "gatehouse" / "oauth").mkdir(parents=True)
    target = str(data / "gatehouse" / "oauth" / "notion.json")
    assert decide(ev("Write", file_path=target), home, {"XDG_DATA_HOME": str(data)}) == "deny"


@pytest.mark.parametrize("command", [
    "cd ~/.config && ls", "cd src && rg gatehouse", "ls *.py", "cd ~/proj && make test",
    "cat ~/.local/share/other-app/data.json", "echo gate*",
])
def test_ordinary_shell_work_near_those_paths_gets_no_opinion(home, command):
    (home / "proj" / "a.py").write_text("")
    assert decide(ev("Bash", cwd=home / "proj", command=command), home) is None


@pytest.mark.regression
@pytest.mark.parametrize("form", ['extra_dirs = ["~/packs"]',
                                  '[rules.extra_dirs]\npaths = ["~/packs"]'])
def test_read_guard_rule_pack_dirs_are_protected(home, form):
    """Review DG8: `extra_dirs` modules run inside the hook on every classification, so an
    agent able to drop a `.py` file there could rewrite the read guard's verdicts."""
    header = "" if form.startswith("[rules.") else "[rules]\n"
    (home / ".config" / "gatehouse" / "dlp-policy.toml").write_text(header + form + "\n")
    (home / "packs").mkdir()
    target = str(home / "packs" / "evil.py")
    assert decide(ev("Write", file_path=target), home) == "deny"
    cmd = f"cp /tmp/x.py {home}/packs/"
    assert decide(ev("Bash", cwd=home / "proj", command=cmd), home) == "deny"
    assert decide(ev("Write", file_path=str(home / "proj" / "a.py")), home) is None


def test_a_broken_policy_names_no_rule_dirs(home):
    (home / ".config" / "gatehouse" / "dlp-policy.toml").write_text("[rules\nnot toml")
    assert decide(ev("Write", file_path=str(home / "proj" / "a.py")), home) is None
