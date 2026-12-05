"""Fix: execute every plan, then prove the result with the real resolver and a rescan (§7.6)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from libfix.backport import backport
from libfix.detect import detect
from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Advisory, Artifact, Finding, Plan, Resolution
from libfix.planner import cascade_diff, plan


@dataclass
class FixResult:
    plans: list[Plan]  # as executed: a backport that failed verification is now needs_human
    artifacts: dict[str, Artifact]  # package name -> the Echo build that fixes it
    constraints: list[str]  # the deliverable: one pin per bump or backport
    resolution: Resolution  # the full environment re-resolved with those constraints
    lock_diff: dict[str, tuple[str, str]]  # original lock vs the re-resolved one
    unexpected: list[str]  # packages that moved without being targeted (should be empty)
    rescan: list[Finding]  # detection on the new lock, catalog-aware

    @property
    def ok(self) -> bool:
        """Every finding fixed and verified: the CI gate (exit 0)."""
        done = all(p.resolution in ("bump", "backport") for p in self.plans)
        return done and self.resolution.ok and not self.unexpected


def fix(
    lock: dict[str, str],
    intent: list[str],
    advisories: list[Advisory],
    adapter: EcosystemAdapter,
    out: Path,
    max_bump: str = "minor",
) -> FixResult:
    """Plan, execute (backports are built and published), re-resolve, diff and rescan.

    The re-resolve only *prefers* the old pins; nothing but the targets is constrained. So the lock
    diff is real evidence that only the targeted packages moved, not something we forced.
    """
    catalog = out / "catalog.json"
    findings = detect(lock, intent, advisories, adapter, catalog)
    plans, artifacts = [], {}
    for p in (plan(f, lock, intent, adapter, max_bump) for f in findings if f.advisories):
        if p.resolution == "backport":
            result = backport(p, adapter, out)
            if isinstance(result, Artifact):
                artifacts[p.finding.package.name] = result
                p = replace(p, target_version=result.package.version)
            else:
                p = result  # needs_human
        plans.append(p)

    targets = {
        p.finding.package.name: p.target_version
        for p in plans
        if p.resolution in ("bump", "backport")
    }
    constraints = [adapter.pin(n, v) for n, v in targets.items()]
    res = adapter.resolve(intent, constraints, preferences=lock)
    new_lock = res.pins if res.ok else lock
    diff = cascade_diff(lock, new_lock)

    out.mkdir(parents=True, exist_ok=True)
    (out / "constraints.txt").write_text("".join(c + "\n" for c in constraints))
    if res.ok:
        pins = "".join(adapter.pin(n, v) + "\n" for n, v in new_lock.items())
        (out / "requirements.fixed.txt").write_text(pins)
    return FixResult(
        plans=plans,
        artifacts=artifacts,
        constraints=constraints,
        resolution=res,
        lock_diff=diff,
        unexpected=sorted(set(diff) - set(targets)),
        rescan=detect(new_lock, intent, advisories, adapter, catalog),
    )
