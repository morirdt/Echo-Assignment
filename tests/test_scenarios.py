"""CLAUDE.md §5: the acceptance table (yours to make green). Checkpoints A and B."""

from pathlib import Path

import pytest

from libfix.advisories import load_fixture_advisories
from libfix.detect import detect
from libfix.planner import plan

pytestmark = pytest.mark.e2e
ADVISORIES = Path(__file__).resolve().parent.parent / "fixtures" / "advisories"


@pytest.fixture(scope="module")
def findings(adapter, scenario):
    lock, intent = scenario
    return {
        f.package.name: f
        for f in detect(lock, intent, load_fixture_advisories(ADVISORIES, adapter), adapter)
    }


def test_checkpoint_a_five_findings(findings):
    assert set(findings) == {
        "acme-yaml",
        "acme-urlparse",
        "acme-pathsafe",
        "acme-template",
        "acme-crypto-lite",
    }
    assert findings["acme-yaml"].direct and not findings["acme-urlparse"].direct


def test_clean_package_is_skipped(scenario, findings):
    """acme-colors is installed (and direct) but no advisory affects it: no finding at all."""
    lock, intent = scenario
    assert lock["acme-colors"] == "1.1.0" and "acme-colors>=1.0" in intent
    assert "acme-colors" not in findings


@pytest.mark.parametrize(
    "pkg,resolution,target",
    [
        ("acme-yaml", "bump", "1.2.3"),  # least upgrade, not latest
        ("acme-urlparse", "bump", "1.0.4"),  # transitive -> constraint
        ("acme-pathsafe", "backport", None),  # strict UNSAT, relaxed cascade is major
        ("acme-template", "backport", None),  # resolver OK, policy says no
        ("acme-crypto-lite", "unresolved", None),  # no upstream fix
    ],
)
def test_checkpoint_b_plans(adapter, scenario, findings, pkg, resolution, target):
    lock, intent = scenario
    p = plan(findings[pkg], lock, intent, adapter, max_bump="minor")
    assert p.resolution == resolution, p.reason
    if target:
        assert p.target_version == target
    assert p.reason


def test_pathsafe_evidence_shows_major_cascade(adapter, scenario, findings):
    lock, intent = scenario
    ev = plan(findings["acme-pathsafe"], lock, intent, adapter).resolver_evidence
    assert ev["strict"]["ok"] is False
    assert tuple(ev["relaxed"]["cascade"]["acme-report"]) == ("3.1.0", "4.0.0")
