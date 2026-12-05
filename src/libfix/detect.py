"""Detection: lock x advisories -> findings. Runs on the lock (what's installed), not the intent."""

from __future__ import annotations

from pathlib import Path

from libfix import catalog
from libfix.advisories import is_affected
from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Advisory, Finding, PackageRef


def detect(
    lock: dict[str, str],
    intent: list[str],
    advisories: list[Advisory],
    adapter: EcosystemAdapter,
    catalog_path: Path | None = None,
) -> list[Finding]:
    """One Finding per locked package that a range-only scanner would flag.

    Runs on the lock (what's installed), not the intent. `direct` means the package is named in
    the intent; otherwise it's a transitive dependency. Names are compared after the adapter
    normalizes them, so `Acme_Yaml` in the intent matches `acme-yaml` in the lock.

    Catalog-aware: if the installed version is an Echo build (in the catalog at `catalog_path`)
    that fixes an advisory, that advisory moves from `advisories` (open) to `fixed_by_echo`, citing
    the VEX document. The version is still inside the advisory's range, so the finding stays:
    it shows what a naive scanner reports next to what's actually true.
    """

    direct_names = {adapter.requirement_name(req) for req in intent}
    findings: list[Finding] = []
    for name, version in lock.items():
        # every advisory whose range matches, deduped by id (an OSV record can list a package twice)
        matched = list(
            {
                a.id: a
                for a in advisories
                if a.package == name and is_affected(version, a, adapter)
            }.values()
        )
        if not matched:
            continue
        echo = catalog.find(catalog_path, name, version) if catalog_path else None
        fixed = set(echo["fixes"]) if echo else set()
        findings.append(
            Finding(
                package=PackageRef(ecosystem=adapter.name, name=name, version=version),
                advisories=[a for a in matched if a.id not in fixed],
                direct=name in direct_names,
                fixed_by_echo={a.id: echo["vex"] for a in matched if a.id in fixed},
            )
        )
    return findings
