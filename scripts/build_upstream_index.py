"""Build every fixture package (fixtures/packages/<name>/<version>/) into out/index/upstream/.

Offline: uses --no-build-isolation, so hatchling must be in the active venv (dev extra).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DATE_EPOCH = "1700000000"  # fixed => reproducible wheels


def build_all(
    src: Path = ROOT / "fixtures" / "packages", out: Path = ROOT / "out" / "index" / "upstream"
) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH,
        "UV_CACHE_DIR": str(ROOT / "out" / "uv-cache"),
    }
    for pkg_dir in sorted(p for p in src.glob("*/*") if (p / "pyproject.toml").exists()):
        p = subprocess.run(
            [
                "uv",
                "build",
                "--wheel",
                "--no-build-isolation",
                "--python",
                sys.executable,
                "--out-dir",
                str(out),
                "--quiet",
                str(pkg_dir),
            ],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        if p.returncode != 0:
            raise SystemExit(f"build failed for {pkg_dir}:\n{p.stderr}")
    return sorted(out.glob("*.whl"))


if __name__ == "__main__":
    for whl in build_all():
        print(whl.relative_to(ROOT))
