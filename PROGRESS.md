# PROGRESS.md: implementation tracker for `libfix`

This file tracks **where the implementation stands**. `CLAUDE.md` is the design spec, and
its §5 scenario table is the acceptance contract. This file covers who does what, what is
done, and what is next.

**Rules for any session (human or agent) that works on this repo:**
- Read this file after `CLAUDE.md` and before changing code.
- Items marked **(you)** are Mori's to implement. Don't implement them unasked. Review them,
  explain them, or write tests for them if asked. Items marked **(scaffold)** are already done.
- When an item is finished, tick its box, update the "Current state" section, and add a line to
  the "Log" at the bottom with the date. Keep entries short.
- Check status with `uv run pytest -q`. Each checkpoint names the tests that define "done".

---

## Current state (update this section)

- **As of:** 2026-12-05
- **Checkpoint reached:** **D** ✅ and **E (README)** ✅. The core prototype is complete.
  `rm -rf out && uv run libfix demo` runs offline in ~4s and is deterministic.
- **Fresh-clone test:** passed (2026-12-05). A clean clone set up exactly as the README says runs
  `demo` and all 49 tests; its `report.json` and Echo wheels are byte-identical to the working
  copy's, so the builds are reproducible across directories.
- **Tests:** 53 passed, 0 failed (~10s).
- **`src/` size:** ~1,200 lines in total, about two thirds code (over the ~800 guide).
- **Docs:** `README.md` (run instructions, demo output, design notes, non-goals) and
  `docs/COMMANDS.md` (each command step by step).
- **Next:** update CLAUDE.md §7.3 to the resolve-first order; decide on `uv.lock` (a fresh clone
  creates it on the first `uv run`; committing it pins the dev tools); then stretch goals.
- **Setup on a new machine:** install `uv` (`curl -LsSf https://astral.sh/uv/install.sh | sh`), then
  `uv venv --python 3.12 && uv pip install -e '.[dev]' && uv run python scripts/build_upstream_index.py`.
  Dependencies live in `pyproject.toml` only. No `requirements*.txt` files are needed.
- **Known issues (minor):**
  - CLAUDE.md §7.3 still describes checking policy before resolving; the code resolves first
    (see Checkpoint B). Update §7.3 to match before the presentation.
  - `PackageRef.purl` doesn't percent-encode the version (`1.4.2+echo.1`, not `1.4.2%2Becho.1`).
    The purl spec probably requires encoding `+`; if so, a scanner building encoded purls wouldn't
    match our VEX `@id`. Check the spec, then fix it in `models.py` or note it in the README.
  - Running `fix` twice without clearing `out/` builds `+echo.2`, because the input lock still pins
    the upstream versions. Reusing a catalog build that fixes the same advisories would be better.
    `demo` wipes `out/` first, so the presentation isn't affected.
  - In `report.json`, `patch_sha256` hashes all of a package's patches together, while each record
    names only its own advisory's patch. They agree in the fixtures (one patch per package).

---

## Checkpoint 1: Scaffold ✅ (scaffold)

Goal: `uv pip compile` against `out/index/upstream` reproduces the lock.

- [x] `pyproject.toml`, console script `libfix`, dev extra (`pytest`, `hatchling`)
- [x] `models.py` dataclasses (`PackageRef`, `Advisory`, `Finding`, `Resolution`, `Plan`, `PatchResult`, `Artifact`)
- [x] `ecosystems/base.py` `EcosystemAdapter` Protocol (adds `bump_kind`, `pin`, and `preferences` on `resolve`)
- [x] `ecosystems/pypi.py`: `normalize_name`, `parse_version`, `bump_kind`, `pin`, `read_lock`, `read_intent`, `available_versions`, `resolve` (uv, constraints only, never `--override`)
- [x] Fixture packages (7 names, 15 versions), advisories `CVE-2099-0001..0005`, patches `0003`/`0004`, exploit tests `0003`/`0004`, scenario `.in`/`.txt`
- [x] `scripts/build_upstream_index.py` → `out/index/upstream/*.whl`
- [x] `cli.py`: `scan` and `plan` wired up. `fix` and `demo` print "not implemented yet".
- [x] `advisories.load_fixture_advisories` (keeps only ECOSYSTEM ranges and ignores GIT ranges)

**Done when:** `uv run pytest tests/test_resolve.py tests/test_pep440.py` is green. ✅

---

## Checkpoint A: Detect ✅ (you, ~25m)

Goal: `libfix scan` lists 5 findings.

- [x] **(you)** `advisories.is_affected(version, advisory, adapter)`: OSV ECOSYSTEM semantics (CLAUDE.md §7.1)
  - [x] For **each** range in `advisory.ranges` (a list of events lists), sort its events by the
        version each one carries (`introduced`/`fixed`/`last_affected`), using `adapter.parse_version`.
  - [x] Go through the events in order, tracking whether you're inside an affected interval:
        `introduced` opens one, `fixed` closes it (exclusive), `last_affected` closes it
        (inclusive). One range can hold **several** intervals.
  - [x] An interval with no closing event is open-ended, so the version is still affected.
  - [x] Affected if **any** range matches, **or** the version is in `advisory.versions`.
  - [x] No `packaging` import in the core. Compare only through the adapter.
- [x] **(you)** `advisories.fix_candidates(current, advisories, available, adapter)`: versions
      `> current` that **none** of the advisories affect, sorted ascending.
- [x] **(you)** `detect.detect(lock, intent, advisories, adapter)`: one `Finding` per vulnerable
      locked package, with **all** of its advisories. `direct` = the name appears in the intent.
      Getting the name out of a requirement string is ecosystem-specific, so add an adapter method
      (e.g. `requirement_name`) rather than a regex in the core.
- [x] Remove the `univers` import and fix the `Advisory.ranges` hint (`list[list[dict]]`).
- [x] Move the finished `is_affected` out of `main.py` and delete `main.py`.

**Done when:** `uv run pytest tests/test_advisories.py tests/test_scenarios.py::test_checkpoint_a_five_findings`
is green, and `uv run libfix scan` shows yaml, urlparse (transitive), pathsafe (transitive),
template, and crypto-lite.

---

## Checkpoint B: Plan ✅ (written by Claude at your request, ~40m). This alone is a credible demo.

Goal: `libfix plan` matches the §5 table.

- [x] `planner.cascade_diff(before, after)` → `{name: (old, new)}`, using `""` for an
      added or removed side.
- [x] `planner.plan(finding, lock, intent, adapter, max_bump)`. **Resolve first, then apply
      policy.** This differs from the order in CLAUDE.md §7.3, which checks policy first; the §5
      table and the tests need resolver evidence for pathsafe and template, whose targets are
      themselves major bumps.
  1. [x] No candidates → `unresolved` ("no upstream version outside affected ranges").
  2. [x] Target = `candidates[0]` (least upgrade).
  3. [x] **Strict:** `resolve(intent, [pins of every other locked pkg] + [target pin])`.
  4. [x] **Relaxed** (only if strict is UNSAT): `resolve(intent, [target pin], preferences=lock)`.
         UNSAT → backport, citing the conflict.
  5. [x] **Policy** over the target's own bump and every bump in the cascade (`BUMP_ORDER`).
         Another package beyond policy → backport ("bump to 2.0.1 requires cascade acme-report
         3.1.0→4.0.0 (major) …"). Only the target beyond policy → backport ("policy: fix only in a
         major (3.2.0 → 4.0.0) …"). Otherwise → `bump`; a transitive target ships as a constraint.
  6. [x] Backport only if every advisory has `fix_patch`, else `needs_human`.
  - [x] `resolver_evidence = {"strict": {"ok", "conflict"?}, "relaxed": {"ok", "cascade"|"conflict"}}`
  - [x] Constraint strings only via `adapter.pin()`. No `"=="` literals in the core.
  - [x] For a backport, `target_version` stays `None` until Checkpoint C builds `+echo.N`.

**Done when:** `uv run pytest tests/test_scenarios.py` is green (yaml bump 1.2.3, urlparse bump
1.0.4, pathsafe backport with an `acme-report 3.1.0→4.0.0` cascade, template backport,
crypto-lite unresolved), and `uv run libfix plan` exits 2 because of crypto-lite.

---

## Checkpoint C: Backport ✅ (~45m)

Goal: `1.4.2+echo.1` exists and both checks pass. The steps follow CLAUDE.md §7.5.

Adapter (`ecosystems/pypi.py`): ✅ all six done. The adapter now takes `source_dir`
(`fixtures/packages`), and `SOURCE_DATE_EPOCH` is one shared constant, also used by
`scripts/build_upstream_index.py`.
- [x] **(you)** `fetch_source`: fresh copy of `fixtures/packages/<name>/<ver>/` into `dest`, `git init`
      and a commit with a fixed identity. Returns `dest`.
- [x] **(you)** `apply_patch`: `git apply --check`, then `git apply`, patch path resolved to absolute.
      On failure → `PatchResult(ok=False, detail=stderr)`.
- [x] **(you)** `set_backport_version`: one-line regex replacement of `version = "<base>"`, so the
      work repo's diff is the patch plus one line. Raises if there's no static version `<base>`.
- [x] **(you)** `build`: `uv build --wheel --no-build-isolation --python sys.executable` with the fixed
      `SOURCE_DATE_EPOCH`. `out` must be an empty directory (it expects exactly one wheel).
- [x] `read_dependency_metadata` (written by Claude at your request): `Requires-Dist`,
      `Provides-Extra`, `Requires-Python` from the wheel's `METADATA`, lists sorted.
- [x] `run_exploit_test` (written by Claude at your request): the wheel goes on `PYTHONPATH` (no venv,
      fully offline), and the test runs from a temp copy. Exit 0 → True, 1 → False, anything else
      raises (the test couldn't run, which isn't evidence either way).

Core (written by Claude at your request):
- [x] Adapter additions: `find_artifact(name, version)` (the upstream wheel, for the "before"
      checks) and `source_date_epoch` (the fixed build timestamp), both in the Protocol.
- [x] `backport.py`: fetch → apply (fail → `needs_human`) → N from the catalog → version → build
      twice into fresh dirs → three gates: exploit fail before / pass after, byte-identical builds,
      metadata equal to the upstream wheel (any failure → `needs_human`, nothing published) →
      publish to `echo-index/` → catalog → VEX. Returns the `Artifact` or the changed plan.
- [x] `catalog.py`: `load`, `append`, `next_n`, `find` (`find` is for D's rescan). `n` is stored as
      its own field, so the core never parses `+echo.N`.
- [x] `vex.py`: `write` and `path_for`; one `fixed` statement per advisory, timestamp = `built_at`.
- [x] `tests/test_backport.py`: pathsafe and template verified and published; second run gives
      `+echo.2`; a patch that doesn't apply gives `needs_human` and publishes nothing.

**Done when:** `out/echo-index/acme_pathsafe-1.4.2+echo.1-py3-none-any.whl` and
`acme_template-3.2.0+echo.1` are built, and both have exploit_before=fail, exploit_after=pass,
and metadata_invariant=true.

---

## Checkpoint D: Verify + report + demo ✅ (~20m)

Goal: `libfix demo` runs clean from scratch (CLAUDE.md §7.6, §8, §9).

- [x] `detect` reads the catalog (written by Claude at your request): advisories an installed
      Echo build fixes move to `Finding.fixed_by_echo` (id → VEX document); `Finding.status` is
      `vulnerable` or `fixed_by_echo`. `Artifact.vex` records the VEX path, so the catalog can
      cite it. `scan` shows a "naive scanner" column next to the status.
- [x] `fix` command (written by Claude at your request), logic in `src/libfix/fix.py`: plan →
      backport → constraints → re-resolve with both indexes, **preferring** the old pins (only the
      targets are constrained) → lock diff (anything untargeted that moves fails the run) →
      catalog-aware rescan. Writes `out/constraints.txt` and `out/requirements.fixed.txt`.
      Returns a `FixResult`; exit 0 only if every finding is fixed.
- [x] `scan`, `plan` and `fix` stop with a clear message when the upstream index is missing
      (otherwise every package looks unfixable).
- [x] Fixed `build` running uv with `cwd=src` (broke with the CLI's relative `out/`).
- [x] `tests/test_fix.py`: executed plans, only targets move, rescan, deliverables written.
- [x] `report.py` (written by Claude at your request): `out/report.json` per §9, built from
      `FixResult`, written by `fix` (also when re-resolution fails). Adds a `verification` section
      beyond §9: resolve ok, unexpected changes, CVEs still open, CVEs fixed by Echo (with VEX).
      The terminal tables stay in the CLI.
- [x] `demo` command (written by Claude at your request): refuses to run outside the repo root
      (`out/` is relative), wipes `out/` including the uv cache, runs
      `scripts/build_upstream_index.py`, runs `fix` with the scenario defaults, prints a summary
      from `report.json`. Same exit code as `fix`. Removed the dead stub handling in `main`.

**Done when:** `rm -rf out && uv run libfix demo` shows bump 2, backport 2, unresolved 1, and exits 2.
The re-scan shows only CVE-2099-0005 open.

---

## Checkpoint E: README ✅ (~10m)

- [x] Run instructions, sample output, and the synthetic-advisory disclaimer
- [x] Design notes: core/adapter split and how npm would plug in, no `--override`, constraints for
      transitive fixes, why the local label `+echo.N` works (§7.7), the reason for VEX, the
      proxy-index note (dependency confusion), PyPI refusing local versions, non-goals (§12)
- [x] Fresh-clone test: setup as documented, `demo`, tests; output identical to the working copy

---

## Stretch (in order, only if time remains)

- [ ] Scenario 6: a patch with context drift → `needs_human`, with the `git apply` error as the reason
- [ ] `--live` detection against the OSV API (`querybatch` + `vulns/{id}`). The flag was removed
      from the CLI until this exists; add it back with the implementation.
- [ ] Live bump planning against real PyPI

---

## Log

- 2026-12-04: Scaffold complete (Checkpoint 1). Added `requirements.txt`/`requirements-dev.txt`. Started A: drafted `is_affected` in `main.py`. (The requirements files were never committed; they were dropped from the checklist.)
- 2026-12-04: Set up on a second machine (uv 0.13.12, CPython 3.12.16). Baseline: 10 passed, 13 failed, 7 errors, as expected.
- 2026-12-04: `is_affected` (multi-interval walk; `limit` ignored on purpose, documented) and `fix_candidates` done; `test_advisories.py` green. A parse failure now raises instead of reporting "not affected". Removed `main.py`.
- 2026-12-05: Checkpoint A reached. `detect` done (`direct` via the new adapter method `requirement_name`, parsed with `packaging`'s `Requirement`); `read_intent` skips option lines (`-r`, `-e`, ...). Added `tests/test_pypi_adapter.py` and `[tool.ruff] line-length = 100`.
- 2026-12-05: Checkpoint B reached. Planner written by Claude at Mori's request: resolve first, then policy over the target + cascade. All 39 tests pass; `libfix plan` exits 2.
- 2026-12-05: Formatted the repo with ruff at line length 100 (formatting-only commit). Checkpoint C adapter methods done; pathsafe and template backports verified by hand.
- 2026-12-05: Checkpoint C reached. Catalog, VEX, `backport.py` and its e2e tests written by Claude at Mori's request. Both backports verified (exploit fail → pass, reproducible, metadata unchanged). 43 tests pass.
- 2026-12-05: Checkpoint D in progress. Catalog-aware `detect`, the `fix` command and its e2e tests written by Claude at Mori's request; `libfix fix` gives 2 bumps, 2 backports, crypto-lite unresolved, only targets in the lock diff. Added the index check and `docs/COMMANDS.md`. 48 tests pass.
- 2026-12-05: `report.py` written by Claude at Mori's request; `fix` writes `out/report.json` (summary bump 2, backport 2, unresolved 1). 49 tests pass. Only `demo` left in D.
- 2026-12-05: Checkpoint D reached. `demo` written by Claude at Mori's request: bump 2, backport 2, unresolved 1, exit 2; only CVE-2099-0005 open after the fix. `docs/COMMANDS.md` updated.
- 2026-12-05: Removed the unimplemented `--live` flag from the CLI, docs and README; the stretch item stays.
- 2026-12-05: README written by Claude at Mori's request (Checkpoint E). Fresh-clone test passed: same results, byte-identical report and wheels.
- 2026-12-06: Added `acme-colors 1.1.0` to the scenario at Mori's request: direct, no advisories, so detection skips it and the fix leaves it alone. 16 wheels; 50 tests pass; demo results unchanged.
- 2026-12-06: At Mori's request, all three backport checks are now enforced gates (the deck and epic say so): a non-reproducible build or changed dependency metadata gives `needs_human` and publishes nothing (before, reproducibility was only recorded and a metadata change raised). So does a missing exploit test. 3 new tests; 53 pass; demo results unchanged.
