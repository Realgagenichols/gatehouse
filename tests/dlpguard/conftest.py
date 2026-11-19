"""Shared fixtures for data-classification tests."""
from __future__ import annotations

import contextlib
import os
import tempfile

import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path_factory, monkeypatch):
    """Every test runs with a throwaway HOME and no inherited dlpguard env.

    The policy and the read-guard log both default to ``~/.config/gatehouse/``;
    without this the suite would read the developer's policy and append to
    their real log (R24).
    """
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    for var in (
        "GATEHOUSE_DLP_CONFIG", "DLPGUARD_CONFIG", "GATEHOUSE_DLP_LOG",
        "GATEHOUSE_DLP_BUDGET_SECONDS", "DLPGUARD_LOG_FILE", "DLPGUARD_LOG_LEVEL",
        "DLPGUARD_MAX_FILE_SIZE", "DLPGUARD_SAMPLE_SIZE",
        "GATEHOUSE_DLP_LOG_FILE", "GATEHOUSE_DLP_LOG_LEVEL",
        "GATEHOUSE_DLP_MAX_FILE_SIZE", "GATEHOUSE_DLP_SAMPLE_SIZE",
    ):
        monkeypatch.delenv(var, raising=False)
    return home


@pytest.fixture
def tmp_file():
    """Factory fixture — creates a temp file with given content and extension."""
    created = []

    def _factory(content: str, suffix: str = ".txt") -> str:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=suffix, delete=False, encoding="utf-8",
        ) as f:
            f.write(content)
            created.append(f.name)
            return f.name

    yield _factory

    for path in created:
        with contextlib.suppress(OSError):
            os.unlink(path)


@pytest.fixture
def named_file(tmp_path):
    """Factory fixture — creates ``tmp_path/<name>`` (parents included) with content."""

    def _factory(name: str, content: str = "nothing to see here\n") -> str:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return str(path)

    return _factory


@pytest.fixture
def engine():
    """Pre-built ClassificationEngine instance."""
    from gatehouse.dlpguard.core.engine import ClassificationEngine
    return ClassificationEngine()


def restricted_rules(result) -> set[str]:
    """Names of the Restricted-tier rules that fired on a ClassificationResult."""
    from gatehouse.dlpguard.core.models import Tier
    return {f.rule_name for f in result.findings if f.tier == Tier.RESTRICTED}
