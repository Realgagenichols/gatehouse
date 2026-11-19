"""Suite-wide test isolation.

Variables that relocate config or data directories are removed for every test, so no test
depends on the machine it runs on. GitHub's Ubuntu runners set XDG_CONFIG_HOME, which sent the
read guard's policy and log outside the throwaway HOME the tests build. Tests that exercise
these variables set them explicitly.
"""

import pytest

RELOCATING_ENV = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "CLAUDE_CONFIG_DIR")


@pytest.fixture(autouse=True)
def _no_relocated_config_dirs(monkeypatch):
    for var in RELOCATING_ENV:
        monkeypatch.delenv(var, raising=False)
