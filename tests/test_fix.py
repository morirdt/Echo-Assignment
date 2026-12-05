"""Checkpoint D: `fix` executes every plan, then re-resolves and rescans the result (§7.6)."""

import json
from pathlib import Path

import pytest

from libfix.advisories import load_fixture_advisories
from libfix.ecosystems.pypi import PyPIAdapter
from libfix import report
from libfix.fix import fix

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def result(upstream_index, scenario, tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    adapter = PyPIAdapter(  # both indexes, so the re-resolve can see the Echo builds
        index_dirs=[upstream_index, out / "echo-index"],
        cache_dir=ROOT / "out" / "uv-cache",
        source_dir=ROOT / "fixtures" / "packages",
    )
    lock, intent = scenario
    advisories = load_fixture_advisories(ROOT / "fixtures" / "advisories", adapter)
    return fix(lock, intent, advisories, adapter, out), out


def test_plans_executed(result):
    r, _ = result
    got = {p.finding.package.name: (p.resolution, p.target_version) for p in r.plans}
    assert got == {
        "acme-yaml": ("bump", "1.2.3"),
        "acme-urlparse": ("bump", "1.0.4"),
        "acme-pathsafe": ("backport", "1.4.2+echo.1"),
        "acme-template": ("backport", "3.2.0+echo.1"),
        "acme-crypto-lite": ("unresolved", None),
    }
    assert not r.ok  # crypto-lite has no fix: the CI gate fails (exit 2)


def test_only_targets_move(result):
    r, _ = result
    assert r.resolution.ok and r.unexpected == []
    assert r.lock_diff == {
        "acme-yaml": ("1.2.0", "1.2.3"),
        "acme-urlparse": ("1.0.0", "1.0.4"),
        "acme-pathsafe": ("1.4.2", "1.4.2+echo.1"),
        "acme-template": ("3.2.0", "3.2.0+echo.1"),
    }


def test_rescan_only_crypto_lite_open(result):
    r, _ = result
    status = {f.package.name: f.status for f in r.rescan}
    assert status == {
        "acme-pathsafe": "fixed_by_echo",
        "acme-template": "fixed_by_echo",
        "acme-crypto-lite": "vulnerable",
    }


def test_deliverables_written(result):
    r, out = result
    assert (out / "constraints.txt").read_text().splitlines() == r.constraints
    assert "acme-urlparse==1.0.4" in r.constraints  # transitive fix ships as a constraint
    assert "acme-pathsafe==1.4.2+echo.1" in (out / "requirements.fixed.txt").read_text()


def test_report_matches_contract(result):
    """out/report.json (CLAUDE.md §9): one record per package × advisory, required fields first."""
    r, out = result
    doc = json.loads(report.write(r, "minor", out / "report.json").read_text())

    assert doc["summary"] == {"bump": 2, "backport": 2, "unresolved": 1, "needs_human": 0}
    assert doc["synthetic_advisories"] is True and doc["policy"] == {"max_bump": "minor"}
    rec = {x["package"]: x for x in doc["results"]}
    assert list(rec["acme-pathsafe"])[:6] == [
        "package", "purl", "original_version", "cve", "resolution_type", "resulting_version",
    ]
    pathsafe = rec["acme-pathsafe"]
    assert pathsafe["resulting_version"] == "1.4.2+echo.1"
    assert pathsafe["artifact"]["exploit_before"] == "fail"
    assert pathsafe["artifact"]["patch"] == "fixtures/patches/CVE-2099-0003.patch"
    assert rec["acme-yaml"]["artifact"] is None  # a bump builds nothing
    assert rec["acme-crypto-lite"]["resulting_version"] is None
    assert doc["lock_diff"]["acme-yaml"] == ["1.2.0", "1.2.3"]
    assert doc["verification"]["still_open"] == ["CVE-2099-0005"]
