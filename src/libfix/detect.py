"""Detection: lock x advisories -> findings. Runs on the lock (what's installed), not the intent."""

from __future__ import annotations

from libfix.advisories import is_affected
from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Advisory, Finding, PackageRef


def detect(
    lock: dict[str, str],
    intent: list[str],
    advisories: list[Advisory],
    adapter: EcosystemAdapter,
) -> list[Finding]:
    """One Finding per vulnerable locked package, carrying all of its open advisories.

    Runs on the lock (what's installed), not the intent. `direct` means the package is named in
    the intent; otherwise it's a transitive dependency. Names are compared after the adapter
    normalizes them, so `Acme_Yaml` in the intent matches `acme-yaml` in the lock.

    Checkpoint D: consult the catalog/VEX, so Echo artifacts show as `fixed_by_echo`.
    """

    direct_names = {adapter.requirement_name(req) for req in intent}
    findings: list[Finding] = []
    for name, version in lock.items():
        # Get all open advisories for this package
        open_advisories = list(
            {
                a.id: a
                for a in advisories
                if a.package == name and is_affected(version, a, adapter)
            }.values()
        )
        if open_advisories:
            findings.append(
                Finding(
                    package=PackageRef(
                        ecosystem=adapter.name, name=name, version=version
                    ),
                    advisories=open_advisories,
                    direct=name in direct_names,
                )
            )
    return findings
