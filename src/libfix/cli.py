"""libfix CLI: scan | plan | fix | demo."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table

from libfix import advisories as adv
from libfix.detect import detect
from libfix.ecosystems.pypi import PyPIAdapter
from libfix.planner import plan

OUT = Path("out")
FIXTURES = Path("fixtures")
console = Console()


def make_adapter() -> PyPIAdapter:
    return PyPIAdapter(
        index_dirs=[OUT / "index" / "upstream", OUT / "echo-index"],
        cache_dir=OUT / "uv-cache",
        source_dir=FIXTURES / "packages",
    )


def _load(args: argparse.Namespace):
    a = make_adapter()
    lock, intent = a.read_lock(args.lock), a.read_intent(args.intent)
    advisories = adv.load_fixture_advisories(FIXTURES / "advisories", a)
    return a, lock, intent, detect(lock, intent, advisories, a)


def cmd_scan(args: argparse.Namespace) -> int:
    _, _, _, findings = _load(args)
    t = Table("package", "version", "advisories", "direct", title="Findings (SYNTHETIC advisories)")
    for f in findings:
        t.add_row(
            f.package.name,
            f.package.version,
            ", ".join(x.cve for x in f.advisories),
            "yes" if f.direct else "transitive",
        )
    console.print(t)
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    a, lock, intent, findings = _load(args)
    plans = [plan(f, lock, intent, a, args.max_bump) for f in findings]
    t = Table(
        "package",
        "original → target",
        "CVE",
        "type",
        "reason",
        title=f"Plans (max_bump={args.max_bump})",
    )
    for p in plans:
        t.add_row(
            p.finding.package.name,
            f"{p.finding.package.version} → {p.target_version or '–'}",
            ", ".join(x.cve for x in p.finding.advisories),
            p.resolution,
            p.reason,
        )
    console.print(t)
    return 2 if any(p.resolution in ("unresolved", "needs_human") for p in plans) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="libfix")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "plan", "fix"):
        s = sub.add_parser(name)
        s.add_argument("--intent", type=Path, default=FIXTURES / "scenario" / "requirements.in")
        s.add_argument("--lock", type=Path, default=FIXTURES / "scenario" / "requirements.txt")
        s.add_argument("--live", action="store_true", help="detection against real OSV (stretch)")
        if name != "scan":
            s.add_argument("--max-bump", choices=["patch", "minor", "major"], default="minor")
    sub.add_parser("demo")
    args = ap.parse_args(argv)
    handlers = {"scan": cmd_scan, "plan": cmd_plan}
    if args.cmd not in handlers:
        console.print(f"[yellow]`{args.cmd}` is not implemented yet[/]")
        return 1
    try:
        return handlers[args.cmd](args)
    except NotImplementedError:
        console.print("[yellow]A TODO stub was hit. Implement advisories/detect/planner first.[/]")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
