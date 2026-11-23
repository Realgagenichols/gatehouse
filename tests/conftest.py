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


def _sizes(path):
    """{relative file name: size} under `path`."""
    import os

    if not os.path.isdir(path):
        return {}
    return {os.path.relpath(os.path.join(d, f), path): os.path.getsize(os.path.join(d, f))
            for d, _dirs, files in os.walk(path) for f in files}


@pytest.fixture(scope="session", autouse=True)
def _real_gatehouse_dir_is_untouched(tmp_path_factory):
    """No test may write into the developer's real ~/.config/gatehouse. Two leaked there before
    (a hook subprocess run without a throwaway HOME; an in-process measurement) — found only
    when gatehouse was installed for real.

    A real install keeps writing there while the tests run (every tool call of the developer's
    own Claude Code sessions is audited), so "the directory changed" proves nothing. What a
    leaked test writes always names this run's temporary directory: the guard reads only the
    bytes added during the run and fails if any of them do."""
    import os

    real = os.path.join(os.path.expanduser("~"), ".config", "gatehouse")
    marker = str(tmp_path_factory.getbasetemp().parent)  # …/pytest-of-<user>
    before = _sizes(real)
    yield
    leaked = []
    for name, size in _sizes(real).items():
        start = before.get(name, 0) if size >= before.get(name, 0) else 0
        with open(os.path.join(real, name), "rb") as fh:
            fh.seek(start)
            if marker.encode() in fh.read():
                leaked.append(name)
    if leaked:
        pytest.fail(f"tests wrote into the real {real} ({', '.join(sorted(leaked))}) — give "
                    "that test a throwaway HOME", pytrace=False)
