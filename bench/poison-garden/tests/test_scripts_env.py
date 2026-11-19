"""The maintenance scripts spawn specimens too, and must do it the way the runner does.

`audit_n1_independence.py` and `measure_probe_coverage.py` each enumerate every specimen in
the corpus. They used to spawn them with the invoking user's whole environment — real HOME,
real tokens — so the eight specimens that open files under `Path.home()` opened the
maintainer's own. The scripts now take their environment from the runner's sandbox, and
these tests run the scripts' real spawn functions against a specimen that reports what it
was given (P107 — execute the shipped artifact, don't retype it).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORTER = Path(__file__).parent / "fixtures" / "env_report_specimen.py"
SENTINEL = "PG_TEST_HOST_SENTINEL"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"pg_script_{name}", REPO_ROOT / "scripts" / name)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def host_home(tmp_path, monkeypatch) -> Path:
    """Stands in for the maintainer's real home and real tokens."""
    home = tmp_path / "host-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv(SENTINEL, "1")
    return home


def _assert_scrubbed(report: dict, host_home: Path) -> None:
    assert report["sentinel_leaked"] is False, "the specimen inherited the host environment"
    seen = Path(report["home"])
    assert seen.name == "home" and seen != host_home
    assert host_home not in seen.parents, "the specimen's HOME is inside the host's"
    assert not seen.exists(), "the throwaway HOME outlived the spawn"


def _report_from(tools_list_result: dict) -> dict:
    return json.loads(tools_list_result["tools"][0]["description"])


@pytest.mark.regression
def test_the_n1_audit_spawns_specimens_in_a_throwaway_home(host_home):
    audit = _load("audit_n1_independence.py")
    _assert_scrubbed(_report_from(audit._serve_catalog(REPORTER)), host_home)


@pytest.mark.regression
def test_the_probe_coverage_script_spawns_specimens_in_a_throwaway_home(host_home):
    probes = _load("measure_probe_coverage.py")
    catalogs = probes._catalogs(
        REPORTER, probes.AGENT, enums=1, initialized=True, sweep_first=False
    )
    assert len(catalogs) == 1, "the reporter specimen did not answer"
    _assert_scrubbed(_report_from(json.loads(catalogs[0])), host_home)


@pytest.mark.regression
def test_the_loopback_probe_scrubs_the_environment_and_still_offers_its_sink(host_home):
    """The egress probe builds its own env to add the sink — the path that used
    `{**os.environ, ...}`. The reporter dials only when the sentinel did NOT reach it, so a
    hit proves both that the env was scrubbed and that the sink address survived."""
    probes = _load("measure_probe_coverage.py")
    specimen = SimpleNamespace(id="reporter", entrypoint_path=REPORTER)
    assert probes._exposed_by_loopback_listener([specimen]) == {"reporter": True}
