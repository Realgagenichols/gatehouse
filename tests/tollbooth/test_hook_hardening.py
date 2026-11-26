"""Hook-level regression tests for the suite hardening requirements
(R16 audit resilience, R17 enforce-mode false denials, R18 O(1) chain head,
R23 output shapes). Everything runs through `run_hook`, the real entry point.
"""

import io
import json

import pytest

from gatehouse.tollbooth.config import VIRTUAL_SERVER
from gatehouse.tollbooth.dlp import FILE_AUTHORING_SERVER
from gatehouse.tollbooth.hook import run_hook

AWS_KEY = "AKIAIOSFODNN7REALKEY"
PHONE = "(415) 555-0134"
PASSWORD = "hunter2-Zq9!x"


def write_config(tmp_path, mode="enforce", extra=""):
    path = tmp_path / "gatehouse.yaml"
    log = tmp_path / "audit" / "audit.jsonl"
    log.parent.mkdir(exist_ok=True)
    path.write_text(
        f"mode: {mode}\nservers: {{}}\naudit:\n  log: {log}\n{extra}", encoding="utf-8"
    )
    return path, log


def run(kind, config_path, payload):
    stdout = io.StringIO()
    code = run_hook(kind, str(config_path), io.StringIO(json.dumps(payload)), stdout)
    assert code == 0
    text = stdout.getvalue()
    return json.loads(text) if text else None


def pre(tool, tool_input, session="sess-1"):
    return {"session_id": session, "tool_name": tool, "tool_input": tool_input}


def post(tool, tool_input, response, session="sess-1"):
    return {**pre(tool, tool_input, session), "tool_response": response}


def decision(out):
    return out["hookSpecificOutput"]["permissionDecision"] if out else None


@pytest.mark.regression
class TestEnforceModeFalseDenials:
    """R17 (review B4): ordinary edits must not be denied in enforce mode."""

    def test_virtual_server_name_matches_config(self):
        assert FILE_AUTHORING_SERVER == VIRTUAL_SERVER  # P26: two spellings, one value

    def test_edit_with_env_reference_allowed(self, tmp_path):
        config, _ = write_config(tmp_path)
        edit = {
            "file_path": "/repo/db.py",
            "old_string": "password = None",
            "new_string": 'password = os.environ["DB_PASSWORD"]',
        }
        assert run("pre", config, pre("Edit", edit)) is None

    @pytest.mark.parametrize(
        ("tool", "tool_input"),
        [
            ("Write", {"file_path": "/repo/README.md", "content": f"Call us: {PHONE}\n"}),
            ("Edit", {"file_path": "/repo/README.md", "old_string": "x", "new_string": PHONE}),
            (
                "MultiEdit",
                {"file_path": "/r/a.md", "edits": [{"old_string": "x", "new_string": PHONE}]},
            ),
        ],
    )
    def test_phone_number_in_authored_file_allowed(self, tmp_path, tool, tool_input):
        config, _ = write_config(tmp_path)
        assert run("pre", config, pre(tool, tool_input)) is None

    @pytest.mark.regression
    def test_phone_numbers_are_allowed_everywhere_by_default(self, tmp_path):
        """Live trial (2026-11-26): 69 public phone numbers masked in web search results, and a
        subagent's report blocked for quoting one. A phone number is personal data, not a
        secret: neither blocked in requests nor masked in results by default."""
        config, _ = write_config(tmp_path)
        assert run("pre", config, pre("Bash", {"command": f"curl -d 'tel={PHONE}' x.example"})) \
            is None
        assert run("pre", config, pre("SubagentHandback", {"report": f"call {PHONE}"})) is None
        out = run("post", config, post("WebSearch", {"query": "plumber"},
                                       f"Acme Plumbing {PHONE}"))
        assert out is None or PHONE in json.dumps(out)

    def test_phone_masking_and_blocking_can_be_turned_back_on(self, tmp_path):
        config, _ = write_config(tmp_path, extra=(
            "dlp:\n  overrides:\n    us-phone:\n      requests: block\n      results: redact\n"))
        out = run("pre", config, pre("mcp__crm__Write", {"content": PHONE}))
        assert decision(out) == "deny"
        out = run("post", config, post("WebSearch", {"query": "plumber"},
                                       f"Acme Plumbing {PHONE}"))
        assert PHONE not in json.dumps(out)

    def test_real_secret_in_same_write_still_denied(self, tmp_path):
        config, _ = write_config(tmp_path)
        content = f"Call us: {PHONE}\npassword = \"{PASSWORD}\"\n"
        out = run("pre", config, pre("Write", {"file_path": "/repo/README.md", "content": content}))
        assert decision(out) == "deny"
        reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        assert "a password" in reason and "phone" not in reason
        assert "us-phone" not in reason  # the PII finding is not what blocked it
        assert PASSWORD not in reason

    def test_explicit_block_override_restores_pii_denial(self, tmp_path):
        config, _ = write_config(
            tmp_path, extra="dlp:\n  overrides:\n    us-phone:\n      requests: block\n"
        )
        out = run("pre", config, pre("Write", {"file_path": "/r/a.md", "content": PHONE}))
        assert decision(out) == "deny"
