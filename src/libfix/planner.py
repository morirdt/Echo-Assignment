"""Planner: the heart. For each finding decide bump | backport | unresolved | needs_human.

Every branch returns a Plan with a human-readable `reason` citing resolver/policy evidence.

Order: resolve first, then apply policy. The resolver runs even when the target itself is a
major bump, so every plan records *why* (UNSAT, a cascade, or policy alone) and the evidence
separates "the resolver can't" from "policy won't".
"""

from __future__ import annotations

from libfix.advisories import fix_candidates
from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Finding, Plan

BUMP_ORDER = {"patch": 0, "minor": 1, "major": 2}


def cascade_diff(before: dict[str, str], after: dict[str, str]) -> dict[str, tuple[str, str]]:
    """{name: (old, new)} for every package whose pin changed; "" marks an added/removed side."""
    return {
        n: (before.get(n, ""), after.get(n, ""))
        for n in sorted(before.keys() | after.keys())
        if before.get(n) != after.get(n)
    }


def plan(
    finding: Finding,
    lock: dict[str, str],
    intent: list[str],
    adapter: EcosystemAdapter,
    max_bump: str = "minor",
) -> Plan:
    """Least upgrade the resolver accepts within policy, else backport (CLAUDE.md §7.3)."""
    name, current = finding.package.name, finding.package.version
    candidates = fix_candidates(
        current, finding.advisories, adapter.available_versions(name), adapter
    )
    if not candidates:
        return Plan(finding, "unresolved", None, "no upstream version outside affected ranges")
    target = candidates[0]  # least upgrade, not latest
    want = adapter.pin(name, target)

    # Strict: keep every other pin; only the target may move.
    others = [adapter.pin(n, v) for n, v in lock.items() if n != name]
    strict = adapter.resolve(intent, others + [want])
    evidence: dict = {"strict": {"ok": strict.ok}}
    if strict.ok:
        result = strict
    else:
        evidence["strict"]["conflict"] = _trim(strict.conflict)
        # Relaxed: only the target is hard; the rest may float, preferring their locked pins.
        result = adapter.resolve(intent, [want], preferences=lock)
        if not result.ok:
            evidence["relaxed"] = {"ok": False, "conflict": _trim(result.conflict)}
            return _backport(
                finding,
                evidence,
                f"bump to {target} is unsatisfiable: {_trim(result.conflict, 1)}",
            )
    cascade = cascade_diff(lock, result.pins)
    if not strict.ok:
        evidence["relaxed"] = {"ok": True, "cascade": cascade}

    # Policy: the target's own bump and every bump it drags along.
    over = [
        f"{n} {old}→{new} ({kind})"
        for n, (old, new) in cascade.items()
        if old and new and BUMP_ORDER[kind := adapter.bump_kind(old, new)] > BUMP_ORDER[max_bump]
    ]
    others_over = [o for o in over if not o.startswith(f"{name} ")]
    if others_over:
        return _backport(
            finding,
            evidence,
            f"bump to {target} requires cascade {', '.join(others_over)}; "
            f"rejected by policy max_bump={max_bump}",
        )
    if over:
        return _backport(
            finding,
            evidence,
            f"policy: fix only in a {adapter.bump_kind(current, target)} ({current} → {target}); "
            f"resolver accepts it, max_bump={max_bump} does not",
        )

    moved = {n: v for n, v in cascade.items() if n != name}
    reason = f"least upgrade that fixes all advisories ({current} → {target})"
    if moved:
        reason += (
            f"; cascade within policy: {', '.join(f'{n} {o}→{w}' for n, (o, w) in moved.items())}"
        )
    if not finding.direct:
        reason += f"; transitive: ship as constraint `{want}`, not a new top-level requirement"
    return Plan(finding, "bump", target, reason, evidence)


def _backport(finding: Finding, evidence: dict, why: str) -> Plan:
    """Backport if every open advisory has a fix patch; otherwise a human has to look."""
    missing = [a.id for a in finding.advisories if not a.fix_patch]
    if missing:
        return Plan(
            finding, "needs_human", None, f"{why}; no fix patch for {', '.join(missing)}", evidence
        )
    return Plan(finding, "backport", None, why, evidence)


def _trim(text: str, lines: int = 3) -> str:
    """The resolver's useful lines: uv's 'No solution found' explanation, minus blank noise."""
    kept = [ln.strip(" ×╰─▶") for ln in text.splitlines() if ln.strip()]
    return " ".join(kept[:lines])
