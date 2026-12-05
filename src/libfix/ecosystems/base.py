"""The seam between the ecosystem-agnostic core and one package ecosystem.

Everything the core needs to know about PyPI/npm/Maven goes through this Protocol.
Adding npm = writing ecosystems/npm.py; the core does not change.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from libfix.models import PatchResult, Resolution


class EcosystemAdapter(Protocol):
    name: str  # OSV ecosystem string, e.g. "PyPI"
    source_date_epoch: str  # fixed build timestamp (reproducible builds), Unix seconds

    def normalize_name(self, name: str) -> str: ...
    def parse_version(self, v: str) -> Any: ...  # totally ordered, comparable object
    def requirement_name(self, req: str) -> str: ...  # normalized name of a requirement
    def bump_kind(self, old: str, new: str) -> str: ...  # "patch" | "minor" | "major"
    def read_lock(self, path: Path) -> dict[str, str]: ...  # name -> version
    def read_intent(self, path: Path) -> list[str]: ...  # raw requirement strings
    def available_versions(self, name: str) -> list[str]: ...
    def find_artifact(self, name: str, version: str) -> Path: ...  # the published build
    def resolve(
        self,
        intent: list[str],
        constraints: list[str],
        preferences: dict[str, str] | None = None,
    ) -> Resolution: ...
    # constraints: hard. preferences: soft ("keep these pins unless they must move").
    def pin(self, name: str, version: str) -> str: ...  # constraint string, e.g. "a==1.0"

    # backport pipeline (Checkpoint C)
    def fetch_source(self, name: str, version: str, dest: Path) -> Path: ...
    def apply_patch(self, src: Path, patch: Path) -> PatchResult: ...
    def set_backport_version(self, src: Path, base: str, n: int) -> str: ...
    def build(self, src: Path, out: Path) -> Path: ...
    def read_dependency_metadata(self, artifact: Path) -> dict: ...
    def run_exploit_test(self, artifact: Path, test: Path) -> bool: ...
