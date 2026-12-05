"""out/report.json: the machine-readable result of `fix` (contract in CLAUDE.md §9).

One record per (package, advisory), the fields the assignment requires first. The terminal tables
are printed by the CLI; this module only builds and writes the JSON.
"""

from __future__ import annotations

import json
from pathlib import Path

from libfix import __version__
from libfix.fix import FixResult
from libfix.models import Advisory, Artifact, Plan

RESOLUTIONS = ("bump", "backport", "unresolved", "needs_human")


def build(result: FixResult, max_bump: str, mode: str = "fixtures") -> dict:
    """The report as a JSON-ready dict."""
    return {
        "tool": f"libfix {__version__}",
        "mode": mode,
        "synthetic_advisories": mode == "fixtures",
        "policy": {"max_bump": max_bump},
        "results": [
            _record(p, adv, result.artifacts.get(p.finding.package.name))
            for p in result.plans
            for adv in p.finding.advisories
        ],
        "lock_diff": {name: list(change) for name, change in result.lock_diff.items()},
        "verification": {
            "resolved": result.resolution.ok,
            "unexpected_changes": result.unexpected,
            "still_open": sorted(a.cve for f in result.rescan for a in f.advisories),
            "fixed_by_echo": {k: v for f in result.rescan for k, v in f.fixed_by_echo.items()},
        },
        "summary": {r: sum(p.resolution == r for p in result.plans) for r in RESOLUTIONS},
    }


def write(result: FixResult, max_bump: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build(result, max_bump), indent=2, ensure_ascii=False) + "\n")
    return path


def _record(p: Plan, adv: Advisory, art: Artifact | None) -> dict:
    pkg = p.finding.package
    return {
        "package": pkg.name,
        "purl": pkg.purl,
        "original_version": pkg.version,
        "cve": adv.cve,
        "resolution_type": p.resolution,
        "resulting_version": p.target_version,
        "artifact": None if art is None else {
            "path": art.path,
            "sha256": art.artifact_sha256,
            "reproducible": art.reproducible,
            "metadata_invariant": art.metadata_invariant,
            "exploit_before": art.exploit_before,
            "exploit_after": art.exploit_after,
            "patch": adv.fix_patch,
            "patch_sha256": art.patch_sha256,
            "vex": art.vex,
        },
        "direct": p.finding.direct,
        "reason": p.reason,
        "resolver_evidence": p.resolver_evidence,
    }
