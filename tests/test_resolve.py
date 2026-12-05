"""Checkpoint 1: the real resolver works against the fixture universe."""

import pytest

pytestmark = pytest.mark.e2e


def test_lock_is_reproducible_by_resolver(adapter, scenario):
    lock, intent = scenario
    r = adapter.resolve(intent, [adapter.pin(n, v) for n, v in lock.items()])
    assert r.ok, r.conflict
    assert r.pins == lock


def test_pathsafe_bump_is_unsat_with_lock_pinned(adapter, scenario):
    lock, intent = scenario
    others = [adapter.pin(n, v) for n, v in lock.items() if n != "acme-pathsafe"]
    r = adapter.resolve(intent, others + ["acme-pathsafe==2.0.1"])
    assert not r.ok and "acme-report" in r.conflict


def test_available_versions_sorted(adapter):
    assert adapter.available_versions("acme_yaml") == ["1.2.0", "1.2.3", "1.3.0", "2.0.0"]


def test_relaxed_with_preferences_gives_minimal_cascade(adapter, scenario):
    lock, intent = scenario
    r = adapter.resolve(intent, ["acme-pathsafe==2.0.1"], preferences=lock)
    assert r.ok
    changed = {n for n, v in r.pins.items() if lock.get(n) != v}
    assert changed == {"acme-pathsafe", "acme-report"}
