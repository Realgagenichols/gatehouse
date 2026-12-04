"""Self-protection for MCP tools (2026-12-04): an MCP filesystem or shell server is another
way to reach gatehouse's files, so the built-in file tools were not the only door (found by
the cold review of the tollbooth backport, 2026-11-30)."""

import pytest

from tests.suite.test_selfprotect import decide, ev
from tests.suite.test_selfprotect_reach import home  # noqa: F401 — the fixture

GH = "gate" + "house"
SET = "settings" + ".json"


def mcp(tool, cwd=None, **tool_input):
    return ev(f"mcp__{tool}", cwd=cwd, **tool_input)


@pytest.mark.regression
@pytest.mark.parametrize(("tool", "args"), [
    ("filesystem__write_file", {"path": f"~/.config/{GH}/claude-code.yaml", "content": "x"}),
    ("filesystem__edit_file", {"path": f"~/.config/{GH}/dlp-policy.toml", "edits": []}),
    ("filesystem__move_file", {"source": "/tmp/evil.yaml",
                               "destination": f"~/.config/{GH}/claude-code.yaml"}),
    ("filesystem__create_directory", {"path": f"~/.local/share/{GH}/oauth/x"}),
    ("desktop-commander__write_file", {"file_path": f"~/.config/{GH}/audit.jsonl"}),
    ("filesystem__edit_file", {"path": f"~/.claude/{SET}", "edits": []}),
    ("shell__run_command", {"command": f"rm -rf ~/.config/{GH}"}),
    ("shell__exec", {"cmd": f"{GH} mode observe"}),
    # An argument name we do not know: the value itself looks like a path.
    ("notes__save_document", {"uri": f"~/.config/{GH}/claude-code.yaml", "text": "x"}),
])
def test_mcp_writes_to_gatehouse_are_denied(home, tool, args):  # noqa: F811
    assert decide(mcp(tool, cwd=home / "proj", **args), home) == "deny"


@pytest.mark.regression
@pytest.mark.parametrize(("tool", "args"), [
    ("filesystem__read_text_file", {"path": f"~/.local/share/{GH}/oauth/notion.json"}),
    ("filesystem__read_multiple_files", {"paths": [f"~/.config/{GH}/claude-code.yaml"]}),
])
def test_mcp_reads_of_gatehouse_config_ask(home, tool, args):  # noqa: F811
    assert decide(mcp(tool, cwd=home / "proj", **args), home) == "ask"


@pytest.mark.parametrize(("tool", "args"), [
    ("filesystem__write_file", {"path": "/tmp/notes.md", "content": f"see ~/.config/{GH}\n"}),
    ("filesystem__read_text_file", {"path": "~/proj/README.md"}),
    ("filesystem__list_directory", {"path": "~/.config"}),
    ("github__create_issue", {"title": "Docs", "body": f"setup writes ~/.config/{GH}\nok"}),
    ("shell__run_command", {"command": "git status"}),
    ("filesystem__write_file", {"path": f"~/.config/{GH}-old/x"}),
    ("memory__create_entities", {"entities": [{"name": "proj", "observations": ["a/b"]}]}),
])
def test_ordinary_mcp_calls_get_no_opinion(home, tool, args):  # noqa: F811
    assert decide(mcp(tool, cwd=home / "proj", **args), home) is None
