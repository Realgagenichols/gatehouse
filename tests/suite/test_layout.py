"""R2/R5: the merged tree imports components only through the gatehouse namespace, and the
bench (poison-garden) is never imported by the suite it measures."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOP_LEVEL = re.compile(r"^\s*(?:from|import)\s+(frisk|tollbooth|dlpguard)\b", re.M)
# Any quoted dotted path rooted at a bare component name (mock.patch targets, import_module,
# plugin specs, logger names). Derived, not listed: a hand-kept submodule list missed half of
# tollbooth (M1 review #3). File names (`frisk.lock`, `frisk.md`) are not modules.
STRING_MODULE = re.compile(
    r"[\"'](?:frisk|tollbooth|dlpguard)\.(?!(?:lock|yaml|json|md|toml|log)\b)\w"
)
BENCH = re.compile(r"\bpoison_garden\b")


def _python_files(*dirs: str) -> list[Path]:
    files = [p for d in dirs for p in (ROOT / d).rglob("*.py")]
    # Vacuity guard (P58/P64): an empty population would make every assertion below pass.
    assert len(files) > 50, f"expected the merged tree, found {len(files)} files"
    return files


def offenders(pattern: re.Pattern[str], files: list[Path]) -> list[str]:
    return [str(p.relative_to(ROOT)) for p in files if pattern.search(p.read_text("utf-8"))]


def test_no_top_level_component_imports():
    assert offenders(TOP_LEVEL, _python_files("gatehouse", "tests", "examples")) == []


def test_no_bare_component_module_strings():
    """mock.patch targets and import_module strings must name the gatehouse path too."""
    files = [p for p in _python_files("gatehouse", "tests") if p.name != "test_layout.py"]
    assert offenders(STRING_MODULE, files) == []


def test_suite_never_imports_the_bench():
    assert offenders(BENCH, _python_files("gatehouse")) == []


@pytest.mark.parametrize(
    ("planted", "pattern"),
    [("from frisk.core import engine\n", TOP_LEVEL), ("import tollbooth\n", TOP_LEVEL),
     ('patch("dlpguard.hook.main")\n', STRING_MODULE), ("import poison_garden\n", BENCH)],
)
def test_guards_detect_a_planted_violation(planted, pattern):
    """P31: each guard is shown to fire on the exact shape it exists to catch."""
    assert pattern.search(planted)
    assert not pattern.search(planted.replace("frisk", "gatehouse.frisk", 1)
                              .replace("import tollbooth", "import gatehouse.tollbooth")
                              .replace('"dlpguard', '"gatehouse.dlpguard')
                              .replace("poison_garden", "gatehouse"))
