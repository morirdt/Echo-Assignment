import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_upstream_index import build_all  # noqa: E402
from libfix.ecosystems.pypi import PyPIAdapter  # noqa: E402


@pytest.fixture(scope="session")
def upstream_index() -> Path:
    out = ROOT / "out" / "index" / "upstream"
    if not any(out.glob("*.whl")):
        build_all()
    return out


@pytest.fixture(scope="session")
def adapter(upstream_index) -> PyPIAdapter:
    return PyPIAdapter(
        index_dirs=[upstream_index],
        cache_dir=ROOT / "out" / "uv-cache",
        source_dir=ROOT / "fixtures" / "packages",
    )


@pytest.fixture(scope="session")
def scenario(adapter):
    d = ROOT / "fixtures" / "scenario"
    return adapter.read_lock(d / "requirements.txt"), adapter.read_intent(d / "requirements.in")
