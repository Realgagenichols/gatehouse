"""R1/R5: one wheel, one mcp requirement, and no bench code or malicious specimens inside."""

import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def wheel(tmp_path_factory) -> zipfile.ZipFile:
    uv = shutil.which("uv")
    assert uv, "uv is required to build the wheel"
    out = tmp_path_factory.mktemp("dist")
    subprocess.run([uv, "build", "--wheel", "--package", "agent-gatehouse", "-o", str(out)],
                   cwd=ROOT, check=True, capture_output=True, timeout=300)
    [whl] = out.glob("agent_gatehouse-*.whl")
    return zipfile.ZipFile(whl)


def test_wheel_ships_every_component(wheel):
    names = wheel.namelist()
    for comp in ("frisk", "tollbooth", "dlpguard"):
        assert f"gatehouse/{comp}/__init__.py" in names, comp
    assert "gatehouse/cli.py" in names


def test_wheel_contains_no_bench(wheel):
    names = wheel.namelist()
    assert len(names) > 50, "vacuity guard: the wheel listing looks empty"
    leaked = [n for n in names
              if "poison_garden" in n or "specimens" in n or n.startswith("tests/")]
    assert leaked == []


def test_wheel_has_exactly_one_mcp_requirement(wheel):
    [meta] = [n for n in wheel.namelist() if n.endswith(".dist-info/METADATA")]
    reqs = [ln for ln in wheel.read(meta).decode().splitlines() if ln.startswith("Requires-Dist:")]
    mcp = [r for r in reqs if r.split()[1].startswith("mcp")]
    assert mcp == ["Requires-Dist: mcp<1.28,>=1.27.2"], mcp
    assert not any("poison" in r for r in reqs)
