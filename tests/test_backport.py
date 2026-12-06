"""Checkpoint C: the backport pipeline, end to end (fetch → patch → build → verify → publish)."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from libfix.advisories import load_fixture_advisories
from libfix.backport import backport
from libfix.detect import detect
from libfix.models import Artifact
from libfix.planner import plan

pytestmark = pytest.mark.e2e
ADVISORIES = Path(__file__).resolve().parent.parent / "fixtures" / "advisories"


@pytest.fixture(scope="module")
def plans(adapter, scenario):
    lock, intent = scenario
    findings = detect(lock, intent, load_fixture_advisories(ADVISORIES, adapter), adapter)
    return {f.package.name: plan(f, lock, intent, adapter) for f in findings}


@pytest.mark.parametrize(
    "pkg,cve,version",
    [
        ("acme-pathsafe", "CVE-2099-0003", "1.4.2+echo.1"),
        ("acme-template", "CVE-2099-0004", "3.2.0+echo.1"),
    ],
)
def test_backport_is_verified_and_published(adapter, plans, tmp_path, pkg, cve, version):
    art = backport(plans[pkg], adapter, tmp_path)

    assert isinstance(art, Artifact), getattr(art, "reason", art)
    assert art.package.version == version
    assert art.fixes == [cve]
    # the evidence that makes it a fix, not just a build
    assert (art.exploit_before, art.exploit_after) == ("fail", "pass")
    assert art.metadata_invariant and art.reproducible
    # published: wheel on the Echo index, catalog entry, VEX statement
    assert Path(art.path).is_file() and Path(art.path).parent == tmp_path / "echo-index"
    [entry] = json.loads((tmp_path / "catalog.json").read_text())
    assert (entry["package"]["version"], entry["n"]) == (version, 1)
    doc = json.loads(next((tmp_path / "vex").glob("*.openvex.json")).read_text())
    [stmt] = doc["statements"]
    assert stmt["vulnerability"]["name"] == cve and stmt["status"] == "fixed"
    assert stmt["products"] == [{"@id": art.package.purl}]


def test_second_backport_gets_next_build_number(adapter, plans, tmp_path):
    first = backport(plans["acme-pathsafe"], adapter, tmp_path)
    second = backport(plans["acme-pathsafe"], adapter, tmp_path)
    assert (first.package.version, second.package.version) == ("1.4.2+echo.1", "1.4.2+echo.2")
    assert first.artifact_sha256 != second.artifact_sha256  # different version inside the wheel


def test_patch_that_does_not_apply_needs_a_human(adapter, plans, tmp_path):
    p = plans["acme-pathsafe"]
    wrong = replace(p.finding.advisories[0], fix_patch="fixtures/patches/CVE-2099-0004.patch")
    result = backport(replace(p, finding=replace(p.finding, advisories=[wrong])), adapter, tmp_path)

    assert result.resolution == "needs_human"
    assert "does not apply" in result.reason
    assert not (tmp_path / "echo-index").exists()  # nothing published
    assert not (tmp_path / "catalog.json").exists()


def test_detect_is_catalog_aware(adapter, scenario, plans, tmp_path):
    """After a backport, the Echo build is fixed (cited by VEX), though a naive scanner flags it."""
    art = backport(plans["acme-pathsafe"], adapter, tmp_path)
    lock, intent = scenario
    after = {**lock, "acme-pathsafe": art.package.version}  # 1.4.2+echo.1 installed
    advisories = load_fixture_advisories(ADVISORIES, adapter)
    catalog = tmp_path / "catalog.json"
    found = {f.package.name: f for f in detect(after, intent, advisories, adapter, catalog)}

    echo = found["acme-pathsafe"]  # still listed: its version is inside the range (< 2.0.1)
    assert echo.status == "fixed_by_echo" and echo.advisories == []
    assert list(echo.fixed_by_echo) == ["CVE-2099-0003"]
    assert Path(echo.fixed_by_echo["CVE-2099-0003"]).is_file()  # the VEX document it cites
    # without the catalog, the same lock looks vulnerable: the naive scanner's view
    naive = {f.package.name: f for f in detect(after, intent, advisories, adapter)}
    assert naive["acme-pathsafe"].status == "vulnerable"
    assert found["acme-yaml"].status == "vulnerable"  # untouched packages are unaffected


def _assert_not_published(result, tmp_path, why):
    assert result.resolution == "needs_human"
    assert why in result.reason, result.reason
    assert not (tmp_path / "echo-index").exists()  # nothing published
    assert not (tmp_path / "catalog.json").exists()
    assert not (tmp_path / "vex").exists()


def test_changed_dependency_metadata_needs_a_human(adapter, plans, tmp_path, monkeypatch):
    real = adapter.read_dependency_metadata
    patched = lambda whl: (
        {**real(whl), "Requires-Dist": ["evil"]} if "+echo" in whl.name else real(whl)
    )
    monkeypatch.setattr(adapter, "read_dependency_metadata", patched)
    result = backport(plans["acme-pathsafe"], adapter, tmp_path)
    _assert_not_published(result, tmp_path, "dependency metadata differs")


def test_unreproducible_build_needs_a_human(adapter, plans, tmp_path, monkeypatch):
    real = adapter.build

    def build(src, out):  # the second build differs by one byte
        whl = real(src, out)
        if out.name == "build2":
            whl.write_bytes(whl.read_bytes() + b"\0")
        return whl

    monkeypatch.setattr(adapter, "build", build)
    result = backport(plans["acme-pathsafe"], adapter, tmp_path)
    _assert_not_published(result, tmp_path, "not byte-identical")


def test_missing_exploit_test_needs_a_human(adapter, plans, tmp_path):
    p = plans["acme-pathsafe"]
    untested = replace(p.finding.advisories[0], exploit_test=None)
    plan_ = replace(p, finding=replace(p.finding, advisories=[untested]))
    result = backport(plan_, adapter, tmp_path)
    _assert_not_published(result, tmp_path, "skipped → skipped")
