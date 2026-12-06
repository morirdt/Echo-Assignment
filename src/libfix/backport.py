"""Backport: apply the upstream fix to the pinned version and publish it as an Echo artifact.

Every step goes through the adapter; this module only orders the steps and enforces the gates.
Nothing is published unless the patch applies and all three gates pass: the exploit test fails
before and passes after, two builds are byte-identical, and the dependency metadata is unchanged
(so nobody's resolution changes). Any failure turns the plan into `needs_human`.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from libfix import catalog, vex
from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Artifact, PackageRef, Plan


def backport(plan: Plan, adapter: EcosystemAdapter, out: Path) -> Artifact | Plan:
    """Build, verify and publish a backport for a `backport` plan.

    Returns the published Artifact, or the plan changed to `needs_human` (with every failed gate
    in the reason) when a patch doesn't apply or any gate fails. Nothing is published then.
    """
    f = plan.finding
    name, base = f.package.name, f.package.version
    work = out / "work" / f"{name}-{base}"
    src = adapter.fetch_source(name, base, work / "src")

    patches = [Path(a.fix_patch) for a in f.advisories if a.fix_patch]
    for patch in patches:
        if not (result := adapter.apply_patch(src, patch)).ok:
            return _needs_human(plan, f"patch {patch.name} does not apply: {result.detail}")

    n = catalog.next_n(out / "catalog.json", name, base)
    version = adapter.set_backport_version(src, base, n)
    wheel, rebuild = (adapter.build(src, _empty(work / d)) for d in ("build1", "build2"))

    upstream = adapter.find_artifact(name, base)
    tests = [Path(a.exploit_test) for a in f.advisories if a.exploit_test]
    before, after = (_exploit(adapter, w, tests) for w in (upstream, wheel))
    fixed = (before, after) == ("fail", "pass")  # "skipped" (no test) is not proof either
    reproducible = _sha256(wheel) == _sha256(rebuild)
    same_deps = adapter.read_dependency_metadata(upstream) == adapter.read_dependency_metadata(
        wheel
    )
    gates = {
        f"exploit test must fail before and pass after (got {before} → {after})": fixed,
        "two builds are not byte-identical": reproducible,
        "dependency metadata differs from upstream": same_deps,
    }
    if failed := [why for why, ok in gates.items() if not ok]:
        return _needs_human(plan, f"{version} not published: " + "; ".join(failed))

    published = out / "echo-index" / wheel.name
    published.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(wheel, published)
    epoch = int(adapter.source_date_epoch)
    ref = PackageRef(f.package.ecosystem, name, version)
    artifact = Artifact(
        package=ref,
        base_version=base,
        fixes=[a.id for a in f.advisories],
        path=str(published),
        patch_sha256=hashlib.sha256(b"".join(p.read_bytes() for p in patches)).hexdigest(),
        artifact_sha256=_sha256(wheel),
        reproducible=reproducible,  # both True here: the gates above returned otherwise
        metadata_invariant=same_deps,
        exploit_before=before,
        exploit_after=after,
        built_at=datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        vex=str(vex.path_for(ref.purl, out / "vex")),
    )
    vex.write(artifact, out / "vex")
    catalog.append(out / "catalog.json", artifact, n)
    return artifact


def _exploit(adapter: EcosystemAdapter, wheel: Path, tests: list[Path]) -> str:
    """'pass' if every exploit test passes against `wheel`, 'fail' if any fails, else 'skipped'."""
    if not tests:
        return "skipped"
    return "pass" if all(adapter.run_exploit_test(wheel, t) for t in tests) else "fail"


def _needs_human(plan: Plan, why: str) -> Plan:
    return replace(plan, resolution="needs_human", reason=why)


def _empty(d: Path) -> Path:
    """`d` as a fresh, empty directory (a build expects to find exactly one wheel in it)."""
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    return d


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
