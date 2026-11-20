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


def _snapshot(path):
    """Names, sizes and mtimes under `path` — enough to see any write, without reading content."""
    import os

    if not os.path.isdir(path):
        return None
    return sorted((os.path.relpath(os.path.join(d, f), path), st.st_size, st.st_mtime_ns)
                  for d, _dirs, files in os.walk(path)
                  for f in files
                  for st in [os.stat(os.path.join(d, f))])


@pytest.fixture(scope="session", autouse=True)
def _real_gatehouse_dir_is_untouched():
    """No test may write into the developer's real ~/.config/gatehouse. Two leaked there before
    (a hook subprocess run without a throwaway HOME; an in-process measurement) — found only
    when gatehouse was installed for real. Fail the run instead."""
    import os

    real = os.path.join(os.path.expanduser("~"), ".config", "gatehouse")
    before = _snapshot(real)
    yield
    after = _snapshot(real)
    if after != before:
        pytest.fail(f"tests wrote into the real {real} — give that test a throwaway HOME",
                    pytrace=False)
