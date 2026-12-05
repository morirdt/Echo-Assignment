"""libfix CLI: scan | plan | fix | demo."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table

from libfix import advisories as adv
from libfix import report
from libfix.detect import detect
from libfix.fix import fix
from libfix.ecosystems.pypi import PyPIAdapter
from libfix.models import Finding, Plan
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
    if not any((OUT / "index" / "upstream").glob("*.whl")):
        # Without it every package looks unfixable: fail with the real cause instead.
        raise SystemExit(
            "The upstream index (out/index/upstream) is empty. Build it with\n"
            "  uv run python scripts/build_upstream_index.py\n"
            "or run `libfix demo`, which builds it from scratch."
        )
    a = make_adapter()
    lock, intent = a.read_lock(args.lock), a.read_intent(args.intent)
    return a, lock, intent, adv.load_fixture_advisories(FIXTURES / "advisories", a)


def _findings_table(findings: list[Finding], title: str) -> Table:
    t = Table("package", "version", "advisories", "direct", "naive scanner", "status", title=title)
    for f in findings:
        t.add_row(
            f.package.name,
            f.package.version,
            ", ".join([x.cve for x in f.advisories] + list(f.fixed_by_echo)),
            "yes" if f.direct else "transitive",
            "vulnerable",
            f.status,
        )
    return t


def _plans_table(plans: list[Plan], title: str) -> Table:
    t = Table("package", "original → result", "CVE", "type", "reason", title=title)
    for p in plans:
        t.add_row(
            p.finding.package.name,
            f"{p.finding.package.version} → {p.target_version or '–'}",
            ", ".join(x.cve for x in p.finding.advisories),
            p.resolution,
            p.reason,
        )
    return t


def cmd_scan(args: argparse.Namespace) -> int:
    a, lock, intent, advisories = _load(args)
    findings = detect(lock, intent, advisories, a, OUT / "catalog.json")
    console.print(_findings_table(findings, "Findings (SYNTHETIC advisories)"))
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    a, lock, intent, advisories = _load(args)
    findings = detect(lock, intent, advisories, a, OUT / "catalog.json")
    plans = [plan(f, lock, intent, a, args.max_bump) for f in findings if f.advisories]
    console.print(_plans_table(plans, f"Plans (max_bump={args.max_bump})"))
    return 2 if any(p.resolution in ("unresolved", "needs_human") for p in plans) else 0


def cmd_fix(args: argparse.Namespace) -> int:
    a, lock, intent, advisories = _load(args)
    r = fix(lock, intent, advisories, a, OUT, args.max_bump)
    report_path = report.write(r, args.max_bump, OUT / "report.json")
    console.print(_plans_table(r.plans, f"Fixes (max_bump={args.max_bump})"))
    if not r.resolution.ok:
        console.print(f"[red]Re-resolution with the fixes failed:[/]\n{r.resolution.conflict}")
        return 2
    t = Table("package", "before", "after", title="Lock diff (re-resolved with both indexes)")
    for name, (old, new) in r.lock_diff.items():
        t.add_row(name, old or "–", new or "–")
    console.print(t)
    if r.unexpected:
        console.print(f"[red]Moved without being targeted: {', '.join(r.unexpected)}[/]")
    console.print(_findings_table(r.rescan, "Rescan of the new lock (catalog-aware)"))
    console.print(f"Wrote {report_path}, {OUT}/constraints.txt and {OUT}/requirements.fixed.txt")
    return 0 if r.ok else 2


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
    handlers = {"scan": cmd_scan, "plan": cmd_plan, "fix": cmd_fix}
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
