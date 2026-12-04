"""OSV ECOSYSTEM range semantics (yours to make green)."""

import pytest

from libfix.advisories import fix_candidates, is_affected
from libfix.models import Advisory


def adv(*events, versions=()):
    return Advisory(
        id="X",
        aliases=[],
        package="p",
        ranges=[list(events)],
        versions=list(versions),
    )


@pytest.mark.parametrize(
    "v,expected", [("0.1", True), ("1.2.2", True), ("1.2.3", False), ("2.0", False)]
)
def test_introduced_zero_fixed(adapter, v, expected):
    assert (
        is_affected(v, adv({"introduced": "0"}, {"fixed": "1.2.3"}), adapter)
        is expected
    )


@pytest.mark.parametrize("v,expected", [("0.9.1", True), ("0.9.2", False)])
def test_last_affected_is_inclusive(adapter, v, expected):
    assert (
        is_affected(v, adv({"introduced": "0"}, {"last_affected": "0.9.1"}), adapter)
        is expected
    )


@pytest.mark.parametrize(
    "v,expected", [("0.9", False), ("1.0", True), ("1.5", False), ("2.0", True)]
)
def test_multiple_intervals_unsorted_events(adapter, v, expected):
    a = adv(
        {"introduced": "2.0"}, {"fixed": "1.5"}, {"introduced": "1.0"}
    )  # deliberately unsorted
    assert is_affected(v, a, adapter) is expected


def test_explicit_versions_list(adapter):
    assert is_affected("3.3.3", adv(versions=["3.3.3"]), adapter)


def test_candidates_fix_all_advisories_at_once(adapter):
    a1 = adv({"introduced": "0"}, {"fixed": "1.2.3"})
    a2 = adv({"introduced": "0"}, {"fixed": "1.3.0"})
    avail = ["1.2.0", "1.2.3", "1.3.0", "2.0.0"]
    assert fix_candidates("1.2.0", [a1, a2], avail, adapter) == ["1.3.0", "2.0.0"]


def test_no_candidates_when_last_affected_is_latest(adapter):
    a = adv({"introduced": "0"}, {"last_affected": "0.9.1"})
    assert fix_candidates("0.9.1", [a], ["0.9.1"], adapter) == []
