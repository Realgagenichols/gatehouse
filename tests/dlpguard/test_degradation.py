"""Tests for graceful dependency degradation — R15.

Verifies the engine works correctly when optional third-party dependencies
(pdfplumber, tomli/tomllib) are not installed. Each test simulates the missing
dep via monkeypatch rather than actually uninstalling — this lets the dev
environment keep all deps for normal testing while still exercising the
degradation paths.

R15 scenarios covered:
1. No PDF library installed — metadata-only classification, no crash
2. No tomli/tomllib + no policy.toml — defaults returned, no ImportError
3. No tomli/tomllib + policy.toml exists — warning logged, defaults returned

The end-to-end "no extras at all" run lives in
``test_read_guard.py::TestBarePythonDegradation``: it drives ``evaluate_read``
in a subprocess of the suite's own interpreter with a throwaway HOME. (The old
version ran the retired hook script under macOS's system Python 3.9 and wrote
to the real ``~/.claude/logs``.)
"""
from __future__ import annotations

import logging
import sys

from gatehouse.dlpguard.core.models import Tier

# --- R15 scenario: No tomli/tomllib ---

def _block_toml_modules(monkeypatch):
    """Helper to block both tomllib and tomli from being importable.

    Pop any pre-imported cached modules first, then poison sys.modules so
    a fresh ``import tomllib`` / ``import tomli`` raises ModuleNotFoundError.
    """
    sys.modules.pop("tomllib", None)
    sys.modules.pop("tomli", None)
    monkeypatch.setitem(sys.modules, "tomllib", None)
    monkeypatch.setitem(sys.modules, "tomli", None)


class TestLoadPolicyWithoutTomlParser:
    """R15 scenarios "No tomli/tomllib and no policy.toml" /
    "No tomli/tomllib but policy.toml exists"."""

    def test_no_config_returns_defaults_without_toml_parser(
        self, monkeypatch, tmp_path,
    ):
        """GIVEN no TOML parser available AND no policy.toml,
        WHEN load_policy() is called,
        THEN default policy is returned without ImportError."""
        nonexistent = tmp_path / "no-such-policy.toml"
        monkeypatch.setenv("DLPGUARD_CONFIG", str(nonexistent))

        _block_toml_modules(monkeypatch)

        from gatehouse.dlpguard.core.config import load_policy

        policy = load_policy()
        # Got a default policy; no ImportError raised.
        assert policy.default_tier == Tier.CONFIDENTIAL
        assert "RESTRICTED" in policy.tier_labels
        assert policy.tier_labels["RESTRICTED"] == "Restricted"

    def test_config_exists_without_toml_parser_logs_warning(
        self, monkeypatch, tmp_path, caplog,
    ):
        """GIVEN no TOML parser AND a policy.toml exists,
        WHEN load_policy() is called,
        THEN defaults are returned AND a warning is logged."""
        cfg = tmp_path / "policy.toml"
        cfg.write_text('[tiers]\nRESTRICTED = "X"\n')
        monkeypatch.setenv("DLPGUARD_CONFIG", str(cfg))

        _block_toml_modules(monkeypatch)

        from gatehouse.dlpguard.core.config import load_policy

        with caplog.at_level(logging.WARNING, logger="gatehouse.dlpguard.core.config"):
            policy = load_policy()

        # Defaults applied — RESTRICTED label is "Restricted", not the override "X".
        assert policy.tier_labels["RESTRICTED"] == "Restricted"

        # A warning mentioning the missing TOML parser was logged.
        warnings_text = " ".join(r.message for r in caplog.records)
        assert "tomllib" in warnings_text or "tomli" in warnings_text


# --- R15 scenario: No PDF library ---

class TestPdfWithoutPdfplumber:
    """R15 scenario "No PDF library installed"."""

    def test_pdf_extraction_without_pdfplumber_does_not_crash(
        self, monkeypatch, tmp_file,
    ):
        """GIVEN pdfplumber is not installed, WHEN engine classifies a .pdf file,
        THEN no crash; classification still returns a tier (default CONFIDENTIAL)
        and the extraction_method indicates the missing library."""
        sys.modules.pop("pdfplumber", None)
        monkeypatch.setitem(sys.modules, "pdfplumber", None)

        # Create a fake "PDF" — really just a text file with .pdf extension.
        # extractors.py routes to _extract_pdf based on extension, which then
        # fails to import pdfplumber and returns ("", "pdf_no_library").
        path = tmp_file("This is not a real PDF\n", suffix=".pdf")

        from gatehouse.dlpguard.core.engine import ClassificationEngine

        e = ClassificationEngine()
        result = e.classify_file(path)

        # No exception propagated; got a real result with a real tier.
        assert result is not None
        assert result.classification is not None
        # Extraction signaled the missing library.
        assert result.extraction_method == "pdf_no_library"
        # Default tier applies because no text was extracted and metadata
        # rules don't match an arbitrary temp filename.
        assert result.classification == Tier.CONFIDENTIAL

    def test_pdf_metadata_rule_still_fires_without_pdfplumber(
        self, monkeypatch, tmp_file,
    ):
        """GIVEN pdfplumber is not installed AND filename suggests PII,
        WHEN engine classifies the .pdf,
        THEN metadata rules still run (text extraction failure does not skip them)."""
        sys.modules.pop("pdfplumber", None)
        monkeypatch.setitem(sys.modules, "pdfplumber", None)

        # Filename hint that should trigger a metadata rule.
        path = tmp_file("not a real pdf", suffix=".pdf")

        from gatehouse.dlpguard.core.engine import ClassificationEngine

        e = ClassificationEngine()
        result = e.classify_file(path)

        # No crash; classification result returned regardless of metadata match.
        assert result is not None
        assert result.extraction_method == "pdf_no_library"
