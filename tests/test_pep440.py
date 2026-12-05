"""CLAUDE.md §7.7: the PEP 440 facts the backport design relies on. These test `packaging` itself."""

from packaging.specifiers import SpecifierSet
from packaging.version import Version


def test_exact_pin_accepts_local_label():
    # customers' existing `==1.4.2` pins accept Echo's backport with no edits
    assert SpecifierSet("==1.4.2").contains("1.4.2+echo.1")


def test_local_label_sorts_above_base():
    assert Version("1.4.2+echo.1") > Version("1.4.2")


def test_upper_cap_accepts_local_label():
    assert SpecifierSet("<2,>=1.4").contains("1.4.2+echo.1")


def test_exact_local_pin_selects_echo_build():
    s = SpecifierSet("==1.4.2+echo.1")
    assert s.contains("1.4.2+echo.1") and not s.contains("1.4.2")


def test_name_normalization(adapter):
    assert adapter.normalize_name("Acme_Path.Safe") == "acme-path-safe"


def test_bump_kind(adapter):
    assert adapter.bump_kind("1.2.0", "1.2.3") == "patch"
    assert adapter.bump_kind("1.2.0", "1.3.0") == "minor"
    assert adapter.bump_kind("3.2.0", "4.0.0") == "major"
