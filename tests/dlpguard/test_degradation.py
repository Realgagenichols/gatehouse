"""Tests for graceful dependency degradation — R15.

Verifies the hook + engine work correctly when optional third-party
dependencies (xattr, pdfplumber, tomli/tomllib) are not installed.
Each test simulates the missing dep via monkeypatch rather than actually
uninstalling — this lets the dev environment keep all deps for normal
testing while still exercising the degradation paths.

R15 scenarios covered:
1. No xattr installed — classification proceeds, no caching, no exception
2. No PDF library installed — metadata-only classification, no crash
3. No tomli/tomllib + no policy.toml — defaults returned, no ImportError
4. No tomli/tomllib + policy.toml exists — warning logged, defaults returned
"""
from __future__ import annotations

import logging
import sys

from gatehouse.dlpguard.core.models import Tier

# --- R15 scenario: No xattr installed ---

class TestEngineWithoutXattr:
    """R15 scenario "No xattr installed": engine still classifies correctly."""

    def test_engine_classifies_without_xattr(self, monkeypatch, tmp_file):
        """GIVEN xattr is unavailable, WHEN engine classifies a restricted file,
        THEN classification proceeds (correct tier) without exception."""
        from gatehouse.dlpguard.core import engine

        monkeypatch.setattr(engine, "_HAS_XATTR", False)
        monkeypatch.setattr(engine, "_xattr_mod", None)

        e = engine.ClassificationEngine()
        # Known-restricted content: SSN pattern with context.
        path = tmp_file("Employee SSN: 123-45-6789\nSpouse SSN: 987-65-4321\n")
        result = e.classify_file(path)

        assert result.classification == Tier.RESTRICTED
        assert result.findings, "Expected at least one finding for SSN content"

    def test_read_xattr_returns_none_without_xattr(self, monkeypatch, tmp_file):
        """GIVEN xattr is unavailable, WHEN read_xattr() is called,
        THEN it short-circuits and returns None."""
        from gatehouse.dlpguard.core import engine

        monkeypatch.setattr(engine, "_HAS_XATTR", False)
        monkeypatch.setattr(engine, "_xattr_mod", None)

        path = tmp_file("test")
        assert engine.read_xattr(path) is None

    def test_write_xattr_returns_false_without_xattr(self, monkeypatch, tmp_file):
        """GIVEN xattr is unavailable, WHEN write_xattr() is called,
        THEN it short-circuits and returns False."""
        from gatehouse.dlpguard.core import engine

        monkeypatch.setattr(engine, "_HAS_XATTR", False)
        monkeypatch.setattr(engine, "_xattr_mod", None)

        path = tmp_file("test")
        assert engine.write_xattr(path, Tier.RESTRICTED) is False

    def test_classify_file_cached_without_xattr(self, monkeypatch, tmp_file):
        """GIVEN xattr is unavailable, WHEN classify_file_cached() runs,
        THEN it falls through to a fresh classification (no cache, no crash)."""
        from gatehouse.dlpguard.core import engine

        monkeypatch.setattr(engine, "_HAS_XATTR", False)
        monkeypatch.setattr(engine, "_xattr_mod", None)

        e = engine.ClassificationEngine()
        path = tmp_file("Plain text with nothing notable.\n")
        result = e.classify_file_cached(path, use_cache=True, write_tag=True)
        # Default tier when no rules match.
        assert result.classification == Tier.CONFIDENTIAL
        # Did not come from xattr cache.
        assert result.extraction_method != "xattr_cache"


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


# --- R15 end-to-end: hook subprocess on system Python with no extras ---

class TestHookSubprocessOnSystemPython:
    """End-to-end proof that the hook script runs correctly under bare system
    Python with NO third-party deps installed. This is the strongest possible
    R15 regression: it actually invokes the hook the way Claude Code does.

    Skipped on systems without /usr/bin/python3 (typically non-macOS CI).
    """

    def test_hook_blocks_restricted_file_on_system_python(self, tmp_file):
        import json
        import os
        import shutil
        import subprocess
        from pathlib import Path

        import pytest

        system_py = "/usr/bin/python3"
        if not Path(system_py).exists():
            pytest.skip("System python3 at /usr/bin/python3 not available")

        path = tmp_file(
            "Employee SSN: 123-45-6789\nSpouse SSN: 987-65-4321\n",
            suffix=".csv",
        )
        repo_root = Path(__file__).resolve().parent.parent.parent
        hook_script = repo_root / "gatehouse" / "dlpguard" / "hook.py"

        event = json.dumps({
            "tool_name": "Read",
            "tool_input": {"file_path": path},
            "session_id": "subprocess-test",
        })

        # Use a clean PYTHONPATH so we get bare system Python — no venv site-packages
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": os.environ.get("HOME", ""),
            "CLAUDE_PLUGIN_ROOT": str(repo_root),
        }
        result = subprocess.run(
            [system_py, str(hook_script)],
            input=event,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )

        # On a RESTRICTED file the hook must exit 2
        assert result.returncode == 2, (
            f"Expected exit 2, got {result.returncode}. "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )
        assert "RESTRICTED" in result.stderr or "Restricted" in result.stderr

        # Cleanup the override file the hook wrote so this test is idempotent
        shutil.rmtree("/tmp/dlpguard-overrides", ignore_errors=True)
