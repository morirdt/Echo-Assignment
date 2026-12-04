"""PyPI adapter: the only module that knows about Python packaging (PEP 440/503, wheels, uv)."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

from libfix.models import PatchResult, Resolution

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)")


class PyPIAdapter:
    name = "PyPI"

    def __init__(self, index_dirs: list[Path], cache_dir: Path) -> None:
        self.index_dirs = (
            index_dirs  # find-links dirs: upstream first, then the Echo index
        )
        self.cache_dir = (
            cache_dir  # dedicated uv cache: avoids stale wheels after rebuilds
        )

    # --- identity & ordering -------------------------------------------------------------
    def normalize_name(self, name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503

    def parse_version(self, v: str) -> Version:
        return Version(v)  # PEP 440

    def bump_kind(self, old: str, new: str) -> str:
        o, n = (Version(old).release + (0, 0))[:3], (Version(new).release + (0, 0))[:3]
        return "major" if n[0] != o[0] else "minor" if n[1] != o[1] else "patch"

    def pin(self, name: str, version: str) -> str:
        return f"{name}=={version}"

    def requirement_name(self, req: str) -> str:
        """Normalized name out of a raw requirement string (PEP 508)."""
        return self.normalize_name(Requirement(req).name)

    # --- lock / intent / index -----------------------------------------------------------
    def read_lock(self, path: Path) -> dict[str, str]:
        pins = {}
        for line in path.read_text().splitlines():
            if m := _PIN.match(line.split("#", 1)[0].strip()):
                pins[self.normalize_name(m[1])] = m[2]
        return pins

    def read_intent(self, path: Path) -> list[str]:
        """Requirement lines only. Option lines (-r, -c, -e, --index-url, ...) are skipped."""
        lines = (ln.split("#", 1)[0].strip() for ln in path.read_text().splitlines())
        return [ln for ln in lines if ln and not ln.startswith("-")]

    def available_versions(self, name: str) -> list[str]:
        """Versions on the configured indexes, from wheel filenames ({dist}-{ver}-...whl)."""
        found = set()
        for d in self.index_dirs:
            for whl in d.glob("*.whl") if d.is_dir() else []:
                dist, ver = whl.name.split("-")[:2]
                if self.normalize_name(dist) == self.normalize_name(name):
                    found.add(ver)
        return sorted(found, key=Version)

    # --- resolution ----------------------------------------------------------------------
    def resolve(
        self,
        intent: list[str],
        constraints: list[str],
        preferences: dict[str, str] | None = None,
    ) -> Resolution:
        """Run the real resolver (`uv pip compile`) over intent + constraints.

        `preferences` (soft pins) are seeded into the output file: uv keeps existing pins unless
        they must move (the `--upgrade-package` mechanism). Without them a relaxed resolve jumps
        every package to latest and the cascade is polluted by unrelated upgrades.

        Constraints only. We NEVER use `--override`: overrides ignore declared Requires-Dist,
        i.e. they lie to the resolver and "succeed" with a combination the authors said is broken.
        """
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "requirements.in").write_text("\n".join(intent) + "\n")
            (t / "constraints.txt").write_text("\n".join(constraints) + "\n")
            prefs = [self.pin(n, v) for n, v in (preferences or {}).items()]
            (t / "resolved.txt").write_text("\n".join(prefs) + "\n")
            cmd = [
                "uv",
                "pip",
                "compile",
                str(t / "requirements.in"),
                "-c",
                str(t / "constraints.txt"),
                "--no-index",
                "--python-version",
                "3.12",
                "--no-header",
                "--no-annotate",
                "-o",
                str(t / "resolved.txt"),
                "--quiet",
            ]
            for d in self.index_dirs:
                if d.is_dir():
                    cmd += ["--find-links", str(d)]
            env = {**os.environ, "UV_CACHE_DIR": str(self.cache_dir)}
            p = subprocess.run(
                cmd, check=False, capture_output=True, text=True, env=env
            )
            if p.returncode != 0:
                return Resolution(ok=False, conflict=_trim(p.stderr))
            return Resolution(ok=True, pins=self.read_lock(t / "resolved.txt"))

    # --- backport pipeline (Checkpoint C) --------------------------------------------------
    def fetch_source(self, name: str, version: str, dest: Path) -> Path:
        raise NotImplementedError

    def apply_patch(self, src: Path, patch: Path) -> PatchResult:
        raise NotImplementedError

    def set_backport_version(self, src: Path, base: str, n: int) -> str:
        raise NotImplementedError

    def build(self, src: Path, out: Path) -> Path:
        raise NotImplementedError

    def read_dependency_metadata(self, artifact: Path) -> dict:
        raise NotImplementedError

    def run_exploit_test(self, artifact: Path, test: Path) -> bool:
        raise NotImplementedError


def _trim(stderr: str, max_lines: int = 8) -> str:
    """Keep the resolver's explanation, drop hints/noise."""
    lines = [
        ln.rstrip() for ln in stderr.splitlines() if ln.strip() and "hint:" not in ln
    ]
    return "\n".join(lines[:max_lines])
