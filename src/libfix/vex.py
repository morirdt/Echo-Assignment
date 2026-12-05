"""OpenVEX statements for Echo-built artifacts (https://github.com/openvex/spec).

A backport like 1.4.2+echo.1 is still inside the advisory's affected range (`< 2.0.1`), so a scanner
that only matches ranges keeps flagging it. The VEX document is how Echo tells scanners it's fixed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from libfix.models import Artifact

CONTEXT = "https://openvex.dev/ns/v0.2.0"
AUTHOR = "libfix (Echo prototype)"


def path_for(purl: str, out_dir: Path) -> Path:
    """Where the VEX document for `purl` lives: `pkg:pypi/a@1.0` → `pkg-pypi-a-1.0.openvex.json`."""
    return out_dir / f"{re.sub(r'[:/@]', '-', purl)}.openvex.json"


def write(artifact: Artifact, out_dir: Path) -> Path:
    """Write one OpenVEX document: a `fixed` statement per advisory the artifact fixes.

    The timestamp is the artifact's `built_at` (from SOURCE_DATE_EPOCH), not the wall clock, so
    rerunning the demo produces byte-identical documents.
    """
    purl = artifact.package.purl
    doc = {
        "@context": CONTEXT,
        "@id": f"urn:libfix:vex:{purl}",
        "author": AUTHOR,
        "timestamp": artifact.built_at,
        "version": 1,
        "statements": [
            {"vulnerability": {"name": vuln}, "products": [{"@id": purl}], "status": "fixed"}
            for vuln in artifact.fixes
        ],
    }
    path = path_for(purl, out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    return path
