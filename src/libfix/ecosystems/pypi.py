"""PyPI adapter: the only module that knows about Python packaging (PEP 440/503, wheels, uv)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from email.parser import HeaderParser
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

from libfix.models import PatchResult, Resolution

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)")
SOURCE_DATE_EPOCH = "1700000000"


class PyPIAdapter:
    """EcosystemAdapter for PyPI: PEP 440 versions, PEP 503 names, `uv` as the resolver."""

    name = "PyPI"
    source_date_epoch = SOURCE_DATE_EPOCH  # fixed build timestamp, for reproducible wheels

    def __init__(self, index_dirs: list[Path], cache_dir: Path, source_dir: Path) -> None:
        self.index_dirs = index_dirs  # find-links dirs: upstream first, then the Echo index
        self.cache_dir = cache_dir  # dedicated uv cache: avoids stale wheels after rebuilds
        self.source_dir = source_dir  # where to fetch upstream source for backporting

    # --- identity & ordering -------------------------------------------------------------
    def normalize_name(self, name: str) -> str:
        """PEP 503 name: runs of `-_.` become one `-`, lowercased (`Acme_Yaml` → `acme-yaml`)."""
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503

    def parse_version(self, v: str) -> Version:
        """PEP 440 version, totally ordered. Raises `InvalidVersion` on a string it can't parse."""
        return Version(v)  # PEP 440

    def bump_kind(self, old: str, new: str) -> str:
        """ "major" | "minor" | "patch": the first release component that differs.

        Missing components count as 0, so `1.2` → `1.2.1` is a patch. Local labels (`+echo.N`)
        aren't part of `release`, so a backport never counts as a bump.
        """
        o, n = (Version(old).release + (0, 0))[:3], (Version(new).release + (0, 0))[:3]
        return "major" if n[0] != o[0] else "minor" if n[1] != o[1] else "patch"

    def pin(self, name: str, version: str) -> str:
        """An exact-version constraint string, e.g. `acme-yaml==1.2.3`."""
        return f"{name}=={version}"

    def requirement_name(self, req: str) -> str:
        """Normalized name out of a raw requirement string (PEP 508)."""
        return self.normalize_name(Requirement(req).name)

    # --- lock / intent / index -----------------------------------------------------------
    def read_lock(self, path: Path) -> dict[str, str]:
        """`name==version` lines of a requirements.txt lock → {normalized name: version}.

        Comments and any line that isn't an exact pin are ignored.
        """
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
        return sorted({ver for _, ver in self._wheels(name)}, key=Version)

    def find_artifact(self, name: str, version: str) -> Path:
        """The wheel for exactly `name` `version` on the configured indexes."""
        for whl, ver in self._wheels(name):
            if ver == version:
                return whl
        raise FileNotFoundError(f"no wheel for {name} {version} in {self.index_dirs}")

    def _wheels(self, name: str) -> list[tuple[Path, str]]:
        """(wheel path, version) for every wheel of `name` across the index dirs, in order."""
        found = []
        for d in self.index_dirs:
            for whl in sorted(d.glob("*.whl")) if d.is_dir() else []:
                dist, ver = whl.name.split("-")[:2]
                if self.normalize_name(dist) == self.normalize_name(name):
                    found.append((whl, ver))
        return found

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
            p = subprocess.run(cmd, check=False, capture_output=True, text=True, env=env)
            if p.returncode != 0:
                return Resolution(ok=False, conflict=_trim(p.stderr))
            return Resolution(ok=True, pins=self.read_lock(t / "resolved.txt"))

    # --- backport pipeline (Checkpoint C) --------------------------------------------------
    def fetch_source(self, name: str, version: str, dest: Path) -> Path:
        """Copy the package's source for `version` into `dest`, then `git init` and commit it.

        The commit gives `apply_patch` a real `git apply` to run against. Returns the dest.
        """

        src = self.source_dir / name / version
        if not src.exists():
            raise FileNotFoundError(f"Source for {name} {version} not found")

        # Copy the source files to the destination, override if exists
        shutil.rmtree(dest, ignore_errors=True)
        shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__"))

        for cmd in (
            ["init", "-q"],
            ["add", "-A"],
            [
                "-c",
                "user.name=libfix",
                "-c",
                "user.email=libfix@local",
                "commit",
                "-qm",
                f"{name} {version} (upstream)",
            ],
        ):
            subprocess.run(["git", *cmd], cwd=dest, check=True, capture_output=True)

        return dest

    def apply_patch(self, src: Path, patch: Path) -> PatchResult:
        """Apply a unified diff to `src` with `git apply --check`, then `git apply`.

        On failure (e.g. context drift), returns `PatchResult(ok=False)` with git's stderr as
        `detail`, so the plan can become `needs_human` with the real reason.
        """

        for cmd in (["apply", "--check", str(patch.resolve())], ["apply", str(patch.resolve())]):
            p = subprocess.run(
                ["git", *cmd],
                cwd=src,
                check=False,
                capture_output=True,
                text=True,
            )
            if p.returncode != 0:
                return PatchResult(ok=False, detail=_trim(p.stderr))

        return PatchResult(ok=True)

    def set_backport_version(self, src: Path, base: str, n: int) -> str:
        """Set the version in `src`'s pyproject.toml to `{base}+echo.{n}` and return it.

        A PEP 440 local version label: existing `=={base}` pins still accept it, and PyPI refuses
        uploads with local versions, so it can never collide with an upstream release.
        """

        pyproject = src / "pyproject.toml"
        new_version = f"{base}+echo.{n}"
        text, count = re.subn(
            rf'(?m)^version\s*=\s*"{re.escape(base)}"',
            f'version = "{new_version}"',
            pyproject.read_text(),
            count=1,
        )
        if count != 1:
            raise ValueError(f"no static version {base!r} in {pyproject}")
        pyproject.write_text(text)
        return new_version

    def build(self, src: Path, out: Path) -> Path:
        """Build a wheel from `src` into `out` and return the `.whl` path.

        Reproducible and offline: fixed `SOURCE_DATE_EPOCH`, `--no-build-isolation` (uses the
        hatchling in the current env). Building twice must give byte-identical wheels.
        """

        cmd = [
            "uv",
            "build",
            "--wheel",
            "--no-build-isolation",
            "--python",
            sys.executable,
            "--out-dir",
            str(out),
            "--quiet",
            str(src),
        ]
        env = {
            **os.environ,
            "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH,
            "UV_CACHE_DIR": str(self.cache_dir),
        }
        p = subprocess.run(cmd, cwd=src, check=False, capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(f"wheel build failed: {p.stderr}")
        whls = list(out.glob("*.whl"))
        if len(whls) != 1:
            raise RuntimeError(f"expected one wheel in {out}, found {len(whls)}")
        return whls[0]

    def read_dependency_metadata(self, artifact: Path) -> dict:
        """The resolution-relevant metadata of a wheel: `Requires-Dist` and `Requires-Python`.

        Read from the wheel's `*.dist-info/METADATA`. Comparing it between the upstream and the
        backported wheel proves the backport can't change anyone's resolution. `Provides-Extra`
        is included too: extras are part of what a resolver sees. Lists are sorted, so a
        reordering alone doesn't count as a change.
        """
        with zipfile.ZipFile(artifact) as whl:
            name = next(n for n in whl.namelist() if n.endswith(".dist-info/METADATA"))
            meta = HeaderParser().parsestr(whl.read(name).decode())
        return {
            "Requires-Dist": sorted(meta.get_all("Requires-Dist") or []),
            "Provides-Extra": sorted(meta.get_all("Provides-Extra") or []),
            "Requires-Python": meta.get("Requires-Python"),
        }

    def run_exploit_test(self, artifact: Path, test: Path) -> bool:
        """Run the advisory's exploit test against the wheel `artifact`; True if it passes.

        Passing means the vulnerability is gone: expected False on the original version and True
        on the backport. Must run offline.

        A pure-Python wheel is importable straight from the zip, so the wheel goes first on
        `PYTHONPATH`; no venv or install step (which would need pytest from the network). The test
        runs from a copy in a temp dir, so this repo's pytest config and conftest don't apply.
        A test that can't even run (e.g. an import error) raises: it isn't evidence either way.
        """
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(test, tmp)
            env = {**os.environ, "PYTHONPATH": str(artifact.resolve())}
            cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                   "--rootdir", tmp, Path(test).name]
            p = subprocess.run(cmd, cwd=tmp, check=False, capture_output=True, text=True, env=env)
        if p.returncode not in (0, 1):  # 0: all passed, 1: some failed; else: couldn't run
            raise RuntimeError(f"exploit test {test} did not run:\n{_trim(p.stdout + p.stderr)}")
        return p.returncode == 0


def _trim(stderr: str, max_lines: int = 8) -> str:
    """Keep the resolver's explanation, drop hints/noise."""
    lines = [ln.rstrip() for ln in stderr.splitlines() if ln.strip() and "hint:" not in ln]
    return "\n".join(lines[:max_lines])
