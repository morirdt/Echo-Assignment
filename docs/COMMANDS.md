# `libfix` commands

How each command works, step by step, and which module does what. The advisories are
**synthetic** (`CVE-2099-000N`) and the packages are fictional `acme-*` toys; see `CLAUDE.md` §5.

```
libfix scan  [--intent FILE] [--lock FILE]
libfix plan  [--intent FILE] [--lock FILE] [--max-bump patch|minor|major]
libfix fix   [--intent FILE] [--lock FILE] [--max-bump patch|minor|major]
libfix demo                                   # from scratch: wipe out/, build, fix
```

Run them from the repo root (`uv run libfix …`): paths such as `out/` and `fixtures/` are relative.

## Common to every command

| Option | Default | Meaning |
|---|---|---|
| `--intent` | `fixtures/scenario/requirements.in` | What the project asks for (top-level requirements) |
| `--lock` | `fixtures/scenario/requirements.txt` | What's installed: every package pinned with `==` |
| `--max-bump` | `minor` | The largest upgrade policy allows (`plan` and `fix` only) |
| `--live` | off | Accepted but **not implemented yet** (stretch goal: real OSV advisories) |

**Before anything runs**, the CLI checks that the upstream package index (`out/index/upstream/`)
holds wheels. Without it, every package would look unfixable, so the command stops and says how
to build it: `uv run python scripts/build_upstream_index.py`.

Then each command loads the same inputs (`cli._load`):
- the lock and the intent, read by the PyPI adapter (`ecosystems/pypi.py`); option lines in the
  intent (`-r`, `-e`, `--index-url`, …) are skipped;
- the OSV advisories in `fixtures/advisories/` (`advisories.load_fixture_advisories`); only
  `ECOSYSTEM` ranges are kept.

**Exit codes:** `0` when everything is fixed or needs no action, `2` when anything is
`unresolved` or `needs_human` (a CI gate can use it), `1` for setup errors such as a missing index.

---

## `libfix scan`: what is vulnerable?

Detection only. Nothing is built or changed.

1. **Detect** (`detect.detect`): for each package in the **lock** (not the intent: the lock is
   what's installed), find every advisory whose range contains the pinned version
   (`advisories.is_affected`, OSV semantics: `introduced` / `fixed` / `last_affected`, several
   intervals per range). Advisories are deduplicated by id.
2. **Direct or transitive:** a package named in the intent is direct; anything else came in as a
   dependency of something else.
3. **Catalog-aware:** if the installed version is an Echo build listed in `out/catalog.json`
   (e.g. `1.4.2+echo.1`), the advisories it fixes are marked `fixed_by_echo`, citing its VEX
   document. The package stays in the list, because its version is still inside the advisory's
   range: the table shows what a naive range-only scanner says next to what's actually true.

**Output:** a table of findings: package, version, advisories, direct/transitive, the naive
scanner's verdict (always `vulnerable`), and the status (`vulnerable` or `fixed_by_echo`).
**Exit code:** always `0`; `scan` reports, it doesn't judge.

On the demo scenario: 5 findings (yaml, urlparse, pathsafe, template, crypto-lite), all
`vulnerable`.

---

## `libfix plan`: how would each one be fixed?

A dry run: decides a fix for every finding with open advisories, without building anything.
The planner (`planner.plan`) works through these steps for each finding:

1. **Candidates** (`advisories.fix_candidates`): versions above the installed one that **none**
   of the package's advisories affect (fix all of them at once). None → `unresolved`.
2. **Target** = the smallest candidate (least upgrade, not latest).
3. **Strict resolve:** run the real resolver (`uv pip compile`) on the intent, with every other
   package pinned to its locked version and the target pinned to the candidate.
4. **Relaxed resolve**, only if strict fails: pin only the target; other packages may move, but
   the resolver prefers their locked versions. The **cascade** is everything that would move.
5. **Policy**, applied after resolving: the target's own upgrade and every upgrade in the
   cascade must be within `--max-bump`.
   - Another package beyond policy → backport ("bump to 2.0.1 requires cascade acme-report
     3.1.0→4.0.0 (major); rejected by policy").
   - Only the target beyond policy → backport ("policy: fix only in a major …").
   - Both resolves fail → backport, citing the resolver's conflict.
   - Otherwise → `bump`. For a transitive package the deliverable is a **constraint**, not a new
     top-level requirement.
6. **Backport** only if every open advisory has a fix patch; otherwise `needs_human`.

Every plan carries a human-readable `reason` and the resolver evidence (the strict and relaxed
attempts, the conflict text, the cascade). Constraints are passed to uv as constraints, never as
`--override`: overrides ignore the packages' declared dependencies.

**Output:** one row per finding: package, original → target, CVE, plan type, reason.
**Exit code:** `2` if any plan is `unresolved` or `needs_human`.

On the demo scenario with `--max-bump minor`:

| Package | Plan | Why |
|---|---|---|
| acme-yaml | bump → 1.2.3 | smallest fixing version (not 1.3.0 or 2.0.0) |
| acme-urlparse | bump → 1.0.4 | transitive: shipped as a constraint |
| acme-pathsafe | backport | 2.0.1 forces acme-report 3.1.0 → 4.0.0, a major |
| acme-template | backport | the fix exists only in a major (3.2.0 → 4.0.0) |
| acme-crypto-lite | unresolved | no upstream fix (`last_affected`) |

With `--max-bump major`, pathsafe and template become bumps instead.

---

## `libfix fix`: fix it, and prove it

Runs the plans, then checks the result with the resolver and a rescan (`fix.fix`).

1. **Detect and plan** exactly as in `scan` and `plan`.
2. **Bumps** need no build: the target version becomes a constraint.
3. **Backports** (`backport.backport`), each step through the adapter:
   1. copy the package's source for the installed version into `out/work/<name>-<version>/src`,
      as a fresh git repository;
   2. apply each advisory's fix patch with `git apply --check`, then `git apply`; a patch that
      doesn't apply → `needs_human`, with git's error as the reason;
   3. set the version to `X.Y.Z+echo.N` (a PEP 440 local version label; N = 1 + the highest
      build number in the catalog for that version);
   4. build the wheel **twice** with a fixed timestamp and compare the hashes (`reproducible`);
   5. compare the dependency metadata (`Requires-Dist`, `Provides-Extra`, `Requires-Python`)
      with the upstream wheel; any difference **stops the run**, because it could change
      someone's resolution;
   6. run the advisory's exploit test against the upstream wheel (expected to fail: vulnerable)
      and the new wheel (expected to pass: fixed); still failing after → `needs_human`, nothing
      published;
   7. publish: copy the wheel to `out/echo-index/`, write the OpenVEX document to `out/vex/`,
      and add the artifact to `out/catalog.json`.
4. **Re-resolve** the whole environment with one constraint per fix
   (`acme-pathsafe==1.4.2+echo.1`, …), against both the upstream index and the Echo index. The old
   pins are only *preferred*, so if nothing but the targets moves, that's evidence, not something
   forced. Packages that move without being targeted are listed and fail the run.
5. **Lock diff:** the original lock vs the re-resolved one.
6. **Rescan** the new lock, catalog-aware: backported packages show `fixed_by_echo` (naive
   scanner: `vulnerable`).

**Output:** the plans as executed (backports show their `+echo.N` version), the lock diff, and the
rescan.
**Exit code:** `0` only if every finding was fixed, the re-resolve succeeded and nothing
unexpected moved; otherwise `2`.

**Files written:**

| Path | What it is |
|---|---|
| `out/constraints.txt` | The deliverable: one pin per bump or backport |
| `out/requirements.fixed.txt` | The new lock, as re-resolved |
| `out/echo-index/*.whl` | The published Echo builds |
| `out/catalog.json` | Every Echo build, with its evidence (hashes, checks, exploit results) |
| `out/vex/*.openvex.json` | One OpenVEX document per build: `fixed` for each advisory |
| `out/work/` | Scratch: patched sources and the two builds |

On the demo scenario: 2 bumps, 2 backports, crypto-lite unresolved (exit `2`). The lock diff
contains only yaml, urlparse, pathsafe and template, and the rescan shows only CVE-2099-0005
still open.

**Running it twice** without clearing `out/` builds `+echo.2`, because the input lock still pins
the upstream versions. To start over, run `demo`, or remove only the generated results
(`rm -rf out/echo-index out/work out/vex out/catalog.json`), which keeps the upstream index.

---

## `libfix demo`: the whole thing, from scratch

The command for the presentation (`cli.cmd_demo`). It takes no options.

1. **Safety check:** it must run from the repo root (where `fixtures/` lives). `out/` is a
   relative path, so this stops it from wiping an `out/` directory somewhere else.
2. **Wipe `out/`**, including the uv cache, so no build from an earlier run can be reused.
3. **Rebuild the upstream index** (`scripts/build_upstream_index.py`): the 15 toy wheels.
4. **Run `fix`** on the demo scenario with `--max-bump minor`, printing the same three tables
   and writing the same files.
5. **Summary** from `out/report.json`: the count per plan type, the CVEs still open, and the
   exit code.

**Exit code:** the same as `fix`. On the demo scenario that's `2` (crypto-lite has no fix):
`bump 2 · backport 2 · unresolved 1 · needs_human 0`, still open: CVE-2099-0005.

It takes about 4 seconds, runs fully offline, and is deterministic: two runs produce
byte-identical `report.json`, `catalog.json` and VEX documents.
