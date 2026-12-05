"""Catalog of Echo-built artifacts: out/catalog.json, a JSON list of records.

Each record is an `Artifact` (as JSON) plus `n`, the backport build number. `n` is stored as its own
field so the core never has to parse an ecosystem's version label (`+echo.N` on PyPI) to find it.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from libfix.models import Artifact


def load(path: Path) -> list[dict]:
    """All catalog records; an empty list if there is no catalog yet."""
    return json.loads(path.read_text()) if path.exists() else []


def append(path: Path, artifact: Artifact, n: int) -> None:
    """Record a newly published artifact."""
    records = load(path) + [{**asdict(artifact), "n": n}]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(records, indent=2) + "\n")


def next_n(path: Path, name: str, base: str) -> int:
    """Build number for the next backport of `name` at `base`: 1 + the highest so far, or 1."""
    ns = [r["n"] for r in load(path) if r["package"]["name"] == name and r["base_version"] == base]
    return max(ns, default=0) + 1


def find(path: Path, name: str, version: str) -> dict | None:
    """The record for an exact artifact (e.g. acme-pathsafe 1.4.2+echo.1), if Echo built it."""
    for r in load(path):
        if r["package"]["name"] == name and r["package"]["version"] == version:
            return r
    return None
