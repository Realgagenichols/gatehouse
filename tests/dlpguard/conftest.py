"""Shared fixtures for data-classification tests."""
from __future__ import annotations

import contextlib
import os
import tempfile

import pytest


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
def engine():
    """Pre-built ClassificationEngine instance."""
    from gatehouse.dlpguard.core.engine import ClassificationEngine
    return ClassificationEngine()
