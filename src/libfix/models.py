"""Ecosystem-agnostic data model. Dataclasses inside the core; JSON only at the edges."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ResolutionType = Literal["bump", "backport", "unresolved", "needs_human"]


@dataclass(frozen=True)
class PackageRef:
    ecosystem: str  # OSV ecosystem string, e.g. "PyPI"
    name: str  # normalized
    version: str

    @property
    def purl(self) -> str:
        return f"pkg:{self.ecosystem.lower()}/{self.name}@{self.version}"


@dataclass
class Advisory:
    """Subset of an OSV record, flattened to one affected package."""

    id: str
    aliases: list[str]
    package: str  # normalized name
    ranges: list[
        list[dict[str, str]]
    ]  # one OSV ECOSYSTEM events list per range, e.g. [[{"introduced": "0"}, {"fixed": "2.0.1"}]]
    versions: list[str] = field(default_factory=list)  # OSV explicit "versions" list
    fix_patch: str | None = None  # fixture-only extension (database_specific)
    exploit_test: str | None = None  # fixture-only extension (database_specific)

    @property
    def cve(self) -> str:
        """Prefer a CVE-* id for reporting, fall back to the OSV/GHSA id."""
        return next((a for a in [self.id, *self.aliases] if a.startswith("CVE-")), self.id)


@dataclass
class Finding:
    package: PackageRef
    advisories: list[Advisory]  # open: still to be fixed
    direct: bool  # top-level in the intent file vs transitive
    # Advisories the installed version is in range for, but an Echo build fixes: id -> VEX document.
    # A naive range-only scanner still reports these as vulnerable.
    fixed_by_echo: dict[str, str] = field(default_factory=dict)

    @property
    def status(self) -> str:
        return "vulnerable" if self.advisories else "fixed_by_echo"


@dataclass
class Resolution:
    ok: bool
    pins: dict[str, str] = field(default_factory=dict)  # normalized name -> version
    conflict: str = ""  # resolver's explanation when not ok


@dataclass
class Plan:
    finding: Finding
    resolution: ResolutionType
    target_version: str | None
    reason: str  # always human-readable, cites resolver/policy evidence
    resolver_evidence: dict = field(default_factory=dict)


@dataclass
class PatchResult:
    ok: bool
    detail: str = ""  # stderr of the failed apply, for needs_human


@dataclass
class Artifact:
    package: PackageRef  # resulting version, e.g. 1.4.2+echo.1
    base_version: str
    fixes: list[str]
    path: str
    patch_sha256: str
    artifact_sha256: str
    reproducible: bool
    metadata_invariant: bool
    exploit_before: str  # "fail" (vulnerable) | "pass"
    exploit_after: str
    built_at: str  # SOURCE_DATE_EPOCH-derived, not wall clock
    vex: str = ""  # path of the OpenVEX document that declares the fixes
