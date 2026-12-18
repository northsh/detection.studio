"""detection.studio bundles this backend as a wheel; it must match the source."""

import re
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WHEELS = ROOT.parent / "pysigma-node" / "src" / "wheels"


def test_bundled_wheel_matches_source():
    version = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
    wheel = WHEELS / f"pysigma_backend_cloudflare-{version}-py3-none-any.whl"
    if not WHEELS.is_dir():
        pytest.skip("not inside the detection.studio repository")
    assert wheel.is_file(), f"{wheel.name} is missing: rebuild it (see README, Development)"

    sources = {
        path.relative_to(ROOT).as_posix(): path.read_bytes()
        for path in (ROOT / "sigma").rglob("*.py")
    }
    with zipfile.ZipFile(wheel) as zf:
        bundled = {n: zf.read(n) for n in zf.namelist() if n.startswith("sigma/")}
    assert bundled == sources, "the bundled wheel is out of date: rebuild it (see README, Development)"
