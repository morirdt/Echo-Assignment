"""Planner: the heart. For each finding decide bump | backport | unresolved | needs_human.

Every branch returns a Plan with a human-readable `reason` citing resolver/policy evidence.
"""
from __future__ import annotations

from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Finding, Plan

BUMP_ORDER = {"patch": 0, "minor": 1, "major": 2}


def cascade_diff(before: dict[str, str], after: dict[str, str]) -> dict[str, tuple[str, str]]:
    """TODO(you): {name: (old, new)} for every package whose pin changed (added/removed too:
    use "" for the missing side)."""
    raise NotImplementedError


def plan(finding: Finding, lock: dict[str, str], intent: list[str],
         adapter: EcosystemAdapter, max_bump: str = "minor") -> Plan:
    """TODO(you): CLAUDE.md §7.3, in order:

    1. candidates = advisories.fix_candidates(...)   -> none: unresolved
    2. least upgrade = candidates[0]; adapter.bump_kind(current, candidate) beyond max_bump
       -> backport ("policy: fix only in a major (3.2.0 -> 4.0.0)")
    3. strict: adapter.resolve(intent, [pins of every OTHER locked pkg] + [target==candidate])
       ok -> bump. Transitive target => deliverable is a constraint, not a new top-level dep.
    4. strict UNSAT -> relaxed: adapter.resolve(intent, [target==candidate], preferences=lock)
       (preferences matter: without them the resolver floats everything to latest and the cascade lies)
       UNSAT -> backport (cite the conflict) | cascade beyond policy -> backport | else bump
    5. backport only if every advisory has a fix_patch, else needs_human.

    Record both resolver attempts in `resolver_evidence` ({"strict": ..., "relaxed": ...}).
    Build constraint strings with adapter.pin(); no "==" literals in the core.
    """
    raise NotImplementedError
