"""OSV advisories: loading (done) and ECOSYSTEM range evaluation (TODO: yours)."""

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


def is_affected(version: str, advisory: Advisory, adapter: EcosystemAdapter) -> bool:
    """TODO(you): OSV ECOSYSTEM range semantics. See https://ossf.github.io/osv-schema/#affectedranges

    - `advisory.ranges` is a list of ranges; each range is a list of events, like
      [{"introduced": "0"}, {"fixed": "1.2.3"}] or [{"introduced": "0"}, {"last_affected": "0.9.1"}].
    - Sort a range's events by version (adapter.parse_version); "0" means "from the beginning".
    - affected  <=>  >= an `introduced` and (< the following `fixed` or <= the following `last_affected`).
      An `introduced` with nothing after it means "still affected".
    - Also affected if `version` is in `advisory.versions`.
    - Compare via adapter.parse_version only; no packaging imports here.
    """

    print(advisory.versions)


def fix_candidates(
    current: str,
    advisories: list[Advisory],
    available: list[str],
    adapter: EcosystemAdapter,
) -> list[str]:
    """TODO(you): available versions > current that are affected by NONE of `advisories`,
    sorted ascending (so [0] is the least upgrade). Fix all of a package's advisories at once."""
    raise NotImplementedError
