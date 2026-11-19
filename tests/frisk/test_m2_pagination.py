"""R10 — `nextCursor` pagination is followed, up to a page cap that fails loudly (review V1)."""

import pytest

from gatehouse.frisk.connector import enumerate as enumerate_module
from gatehouse.frisk.connector import enumerate_target
from gatehouse.frisk.core.engine import run_detectors
from gatehouse.frisk.core.models import Inventory, ItemKind, Severity
from gatehouse.frisk.core.score import assess
from gatehouse.frisk.lockfile import read_lock
from tests.frisk.test_cli_acceptance import run_frisk, scan_args, verify_args
from tests.frisk.test_connector import fixture_target

pytestmark = pytest.mark.regression


def _names(inventory: Inventory, kind: ItemKind) -> list[str]:
    return [i.name for i in inventory.items if i.kind is kind]


def test_page_two_items_are_enumerated_for_every_list_kind():
    inv = enumerate_target(fixture_target("paged"))
    assert "page_two_helper" in _names(inv, ItemKind.TOOL)
    assert _names(inv, ItemKind.RESOURCE) == ["today_notes", "page_two_notes"]
    assert _names(inv, ItemKind.PROMPT) == ["daily_briefing", "page_two_prompt"]
    assert inv.truncated == []


def test_page_two_payload_is_detected_and_locked(tmp_path):
    """The SPEC scenario: a payload on page 2 is detected AND locked."""
    lock = tmp_path / "frisk.lock"
    result = run_frisk(*scan_args("paged", "--lock", str(lock)))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "tool:page_two_helper" in result.stdout
    assert "D1" in result.stdout
    locked_refs = [ref for _, ref in read_lock(lock)]
    assert "tool:page_two_helper" in locked_refs
    assert "resource:page_two_notes" in locked_refs
    assert "prompt:page_two_prompt" in locked_refs


def test_page_cap_binds_exactly_at_the_cap(monkeypatch):
    """Cap = 3: a 3-page server is complete, a 4-page server is truncated (P101)."""
    monkeypatch.setattr(enumerate_module, "MAX_PAGES", 3)
    at_cap = enumerate_target(fixture_target("pages:3"))
    assert _names(at_cap, ItemKind.TOOL) == ["page_1_tool", "page_2_tool", "page_3_tool"]
    assert at_cap.truncated == []

    over = enumerate_target(fixture_target("pages:4"))
    assert _names(over, ItemKind.TOOL) == ["page_1_tool", "page_2_tool", "page_3_tool"]
    assert over.truncated == ["tools"]


def test_truncated_inventory_yields_a_high_finding_and_a_non_pass_verdict():
    clean = Inventory(server_info={"name": "s", "version": "1.0.0"})
    assert run_detectors(clean) == []

    truncated = Inventory(server_info={"name": "s", "version": "1.0.0"}, truncated=["tools"])
    findings = run_detectors(truncated)
    assert [(f.severity, f.evidence.category, f.field) for f in findings] == [
        (Severity.HIGH, "enumeration-truncated", "tools")
    ]
    assert assess(findings).verdict == "fail"


def test_endless_cursor_scan_exits_2_with_the_cap_finding(tmp_path):
    result = run_frisk(*scan_args("endless", "--no-lock", "--quiet"))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "page cap" in result.stdout
    assert "verdict: FAIL" in result.stdout


def test_verify_refuses_to_call_a_truncated_enumeration_unchanged(tmp_path):
    lock = tmp_path / "frisk.lock"
    run_frisk(*scan_args("endless", "--lock", str(lock), "--quiet"))
    assert lock.exists()
    result = run_frisk(*verify_args("endless", "--lock", str(lock), "--quiet"))
    assert result.returncode == 2
    assert "OK" not in result.stdout
    assert "its list of tools is too long to read in full" in result.stderr
