"""OSV advisories: loading, ECOSYSTEM range evaluation, and fix candidates.

Versions are only ever compared through `adapter.parse_version`, so this module stays
ecosystem-agnostic.
"""

from __future__ import annotations

import json
from pathlib import Path

from libfix.ecosystems.base import EcosystemAdapter
from libfix.models import Advisory


def load_fixture_advisories(
    directory: Path, adapter: EcosystemAdapter
) -> list[Advisory]:
    """One Advisory per (OSV record, affected package) in this adapter's ecosystem.

    GIT ranges are ignored on purpose: we only reason about published versions.
    """
    out = []
    for f in sorted(directory.glob("*.json")):
        rec = json.loads(f.read_text())
        ds = rec.get("database_specific", {})
        for aff in rec.get("affected", []):
            if aff["package"]["ecosystem"] != adapter.name:
                continue
            out.append(
                Advisory(
                    id=rec["id"],
                    aliases=rec.get("aliases", []),
                    package=adapter.normalize_name(aff["package"]["name"]),
                    ranges=[
                        r["events"]
                        for r in aff.get("ranges", [])
                        if r["type"] == "ECOSYSTEM"
                    ],
                    versions=aff.get("versions", []),
                    fix_patch=ds.get("fix_patch"),
                    exploit_test=ds.get("exploit_test"),
                )
            )
    return out


# At the same version, "introduced" should come before the closing events
EVENT_ORDER = {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}


def sort_events(
    events: list[dict[str, str]], adapter: EcosystemAdapter
) -> list[dict[str, str]]:
    """Order a range's OSV events by the version each one carries.

    Every event has exactly one key (`introduced`, `fixed`, `last_affected`, or `limit`), so
    the sort key is that key's value, whatever the key is. "0" parses as the lowest version,
    which matches its OSV meaning ("from the beginning"). Ties at the same version are broken
    by EVENT_ORDER, so `introduced` comes before the closing events.
    """

    def key(event: dict[str, str]) -> tuple:
        ((kind, ver),) = event.items()  # each event has exactly one key
        return (adapter.parse_version(ver), EVENT_ORDER.get(kind, 99))

    return sorted(events, key=key)


def version_in_range(
    version: str, range_events: list[dict[str, str]], adapter: EcosystemAdapter
) -> bool:
    """Is `version` inside one OSV ECOSYSTEM range (a single events list)?

    Walks the events in version order, tracking whether `version` is inside an interval:
    `introduced` opens one (inclusive), `fixed` closes it (exclusive), and `last_affected`
    closes it (inclusive). One range can hold several intervals. An interval that is never
    closed is open-ended, so the version is still affected.

    `limit` events are ignored: they're meant for GIT ranges, and ignoring one can only
    over-report (call a version affected), never hide a vulnerable one.
    """
    v = adapter.parse_version(version)
    affected = False
    for event in sort_events(range_events, adapter):
        ((kind, ver),) = event.items()
        ev = adapter.parse_version(ver)
        if kind == "introduced" and v >= ev:
            affected = True
        elif kind == "fixed" and v >= ev:  # noqa: SIM114
            affected = False
        elif kind == "last_affected" and v > ev:
            affected = False
    return affected


def is_affected(version: str, advisory: Advisory, adapter: EcosystemAdapter) -> bool:
    """Does `advisory` affect `version`? OSV ECOSYSTEM semantics, see
    https://ossf.github.io/osv-schema/#affectedranges

    Affected if `version` falls in **any** of the advisory's ranges, or appears in its explicit
    `versions` list. A version the adapter can't parse raises; it is never treated as safe.
    """

    return (
        any(
            version_in_range(version, range_events, adapter)
            for range_events in advisory.ranges
        )
        or version in advisory.versions
    )


def fix_candidates(
    current: str,
    advisories: list[Advisory],
    available: list[str],
    adapter: EcosystemAdapter,
) -> list[str]:
    """Upgrade targets that fix all of a package's open advisories at once.

    Returns the `available` versions above `current` that **none** of `advisories` affect,
    sorted ascending, so `[0]` is the least upgrade. An empty list means there is no upstream
    fix, and the planner reports the finding as unresolved.
    """
    clean = [
        v
        for v in available
        if adapter.parse_version(v) > adapter.parse_version(current)
        and not any(is_affected(v, adv, adapter) for adv in advisories)
    ]
    return sorted(clean, key=adapter.parse_version)
