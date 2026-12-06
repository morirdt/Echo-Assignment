# CLAUDE.md — `libfix` prototype (Echo home assignment)

> **Progress tracking:** read `PROGRESS.md` before changing code. It says which checkpoint we're at,
> which items are the user's to implement (marked "(you)"; don't implement them unasked), and
> how to update it.

## 1. Context (read first)

This repo is a **prototype for a job-interview home assignment** from Echo, a company that ships
from-source, 0-CVE container base images. The assignment: design and prototype the
**CVE-handling component for language-level packages** (the "remaining ~20%" of CVEs that come
from `pip`/`npm`/Maven packages installed on top of Echo's base images).

The chosen ecosystem is **Python / PyPI**.

The prototype must demonstrate, end to end:
1. **Detecting** a vulnerable package in a Python environment.
2. **Resolving it automatically** via:
   - a **version bump** to a fixed upstream version, and
   - a **(simulated) backport patch** applied to the old version, rebuilt as an Echo artifact.
3. **Emitting structured output** with at least: original version, CVE, resolution type,
   resulting version/artifact.

What the reviewers care about (optimize for these, in this order):
- **Technical depth, especially dependency resolution.** This is the main thing being judged.
- **Elegance.** Small, clean, readable code with a clear core/adapter split.
- **Generalization.** The design must obviously extend to npm/Maven/Go without copy-paste.
- **Execution.** It has to actually run, reliably, during a live presentation.

### Hard constraints
- **Time budget: ~2.5 hours of implementation total.** It doesn't need to be production-grade.
  Prefer a working thin slice over a half-built thick one. Don't gold-plate.
- **The demo must run offline and be deterministic.** Default mode uses local fixtures only.
  The network is only used in the optional `--live` mode.
- Keep dependencies minimal: `packaging`, `rich` (optional, for tables), `pytest`. Ask before adding
  anything else. `uv` and `git` are expected to be on PATH.
- Python 3.12. Use `uv` for the env (`uv venv`, `uv pip install -e .[dev]`).

---

## 2. The core idea, in one paragraph

Scanners flag vulnerable packages by matching the installed version against advisory ranges.
`libfix` does the same matching, then **plans a fix that the dependency resolver accepts**. First
it tries the smallest upstream version that fixes *all* open advisories for that package, and it
validates that choice by running a **real resolver (`uv pip compile`)** over the whole
environment. If the bump is unsatisfiable, or it's only satisfiable through a cascade that
breaks policy (for example, it forces a major-version bump of another package), `libfix`
**backports** instead. It applies the upstream fix as a patch to the *currently pinned* version's
source, rebuilds it reproducibly as `X.Y.Z+echo.N`, verifies that the dependency metadata is
byte-identical (so resolution doesn't change), verifies that the exploit test now passes, publishes
it to a local "Echo index", records it in a catalog, and emits a **VEX statement**. Without that
statement, naive scanners would still flag `1.4.2+echo.1` as vulnerable, because it's still inside
the advisory's affected range.

---

## 3. Architecture

```
          requirements.in (intent)        requirements.txt (lock)
                     │                              │
                     └──────────────┬───────────────┘
                                    ▼
 advisories (OSV JSON)  ──►  [detect]  ──►  Finding[]   (pkg, version, advisories)
 catalog (Echo VEX)     ──►      │         (catalog/VEX suppresses already-fixed artifacts)
                                 ▼
                             [planner]  ── uses ──►  Ecosystem adapter: resolve()
                                 │                     (uv pip compile, real resolver)
                ┌────────────────┼─────────────────┐
                ▼                ▼                 ▼
           BUMP plan       BACKPORT plan      UNRESOLVED (reason)
                │                │
                │                ▼
                │           [backport]  fetch src → apply patch → set +echo.N
                │                │      → build (reproducible) → verify:
                │                │        • metadata invariant (Requires-Dist etc.)
                │                │        • exploit test fails before / passes after
                │                │        • double-build hash equality
                │                ▼
                │           echo index (local find-links dir) + catalog.json + VEX
                ▼                ▼
             [verify]  re-resolve the full env with the fixes applied → diff vs original lock
                                 │
                                 ▼
                          [report]  out/report.json + terminal table
```

### Core vs adapter (this split is the "generalization" story, so keep it strict)

- **Core (ecosystem-agnostic):** data models, OSV advisory model and range evaluation (it calls
  the adapter for version comparison), planner policy, catalog, VEX, report, CLI.
- **Adapter (`ecosystems/pypi.py`):** everything Python-specific — name normalization (PEP 503),
  version parsing/ordering (PEP 440 via `packaging`), lock parsing, resolver invocation (`uv`),
  source fetch, patch application, build, local version label, wheel-metadata reading.
- **Rule:** no Python-packaging-specific logic outside `ecosystems/pypi.py`. A quick self-check is
  that `grep -rniE "pep|wheel|uv |pypi|requires-dist" src/libfix --exclude-dir=ecosystems` returns
  nothing meaningful.

```python
# ecosystems/base.py
class EcosystemAdapter(Protocol):
    name: str                                      # "PyPI" (OSV ecosystem string)
    def normalize_name(self, name: str) -> str
    def parse_version(self, v: str) -> Any         # comparable object
    def read_lock(self, path: Path) -> dict[str, str]            # name -> version
    def read_intent(self, path: Path) -> list[str]               # raw requirement strings
    def available_versions(self, name: str) -> list[str]
    def resolve(self, intent: list[str], constraints: list[str]) -> Resolution  # ok | conflict
    def fetch_source(self, name: str, version: str, dest: Path) -> Path
    def apply_patch(self, src: Path, patch: Path) -> PatchResult
    def set_backport_version(self, src: Path, base: str, n: int) -> str  # "1.4.2+echo.1"
    def build(self, src: Path, out: Path) -> Artifact
    def read_dependency_metadata(self, artifact: Path) -> dict   # for the invariant check
    def run_exploit_test(self, artifact: Path, test: Path) -> bool
```

Adding npm later means writing `ecosystems/npm.py` (semver ordering, `package-lock.json`,
`npm install --package-lock-only` as the resolver). The core doesn't change. The Echo version
scheme for npm is an open decision: semver has no equivalent of a PEP 440 local label. Mention this in the README.

---

## 4. Repository layout

```
Echo-Assignment/
├── CLAUDE.md
├── README.md                  # how to run + sample output + design notes (short)
├── pyproject.toml             # package "libfix", console script `libfix = libfix.cli:main`
├── src/libfix/
│   ├── cli.py                 # argparse: scan | plan | fix | demo
│   ├── models.py              # dataclasses (see §6)
│   ├── advisories.py          # load OSV JSON (fixtures) or query OSV API (--live); range eval
│   ├── detect.py              # lock × advisories → Finding[]; consults catalog/VEX
│   ├── planner.py             # bump candidates, strict/relaxed resolution, policy → Plan
│   ├── backport.py            # orchestrates adapter steps + verifications → Artifact
│   ├── catalog.py             # out/catalog.json read/write (patched artifacts)
│   ├── vex.py                 # emit OpenVEX JSON for backported artifacts
│   ├── report.py              # out/report.json + rich table
│   └── ecosystems/
│       ├── base.py            # EcosystemAdapter Protocol
│       └── pypi.py            # the only Python-packaging-aware module
├── fixtures/
│   ├── packages/              # toy package sources, one dir per name/version (see §5)
│   │   └── acme-pathsafe/1.4.2/{pyproject.toml, src/acme_pathsafe/__init__.py}
│   ├── advisories/            # OSV-format JSON, one file per advisory
│   ├── patches/               # upstream "fix commits" as unified diffs
│   ├── exploits/              # one pytest file per advisory: asserts the vuln is gone
│   └── scenario/
│       ├── requirements.in    # top-level intent
│       └── requirements.txt   # fully pinned lock (what's "installed")
├── scripts/
│   └── build_upstream_index.py  # builds all fixture packages into out/index/upstream/*.whl
├── tests/
└── out/                       # generated; gitignored (index/, echo-index/, report.json, ...)
```

---

## 5. Demo scenario (synthetic, deterministic)

All packages are **fictional toy packages** (prefix `acme-`) built locally into a find-links
directory, so `uv` runs a **real resolution** against a controlled universe. Advisory IDs are
clearly synthetic (`CVE-2099-000N`). Say so in the README and the output. Never present them as
real CVEs.

Each toy package is a few lines of real code, built with **hatchling** (reproducible by default).
Dependencies are declared in `pyproject.toml` so the resolver sees genuine `Requires-Dist`
metadata.

### Package universe (`out/index/upstream/`)

| Package | Versions available | Declared deps |
|---|---|---|
| `acme-yaml` | 1.2.0, 1.2.3, 1.3.0, 2.0.0 | – |
| `acme-http` | 2.0.0 | `acme-urlparse>=1.0,<2` |
| `acme-urlparse` | 1.0.0, 1.0.4, 1.1.0 | – |
| `acme-pathsafe` | 1.4.2, 2.0.1 (2.x renames the API: breaking) | – |
| `acme-report` | 3.1.0, 4.0.0 | 3.1.0: `acme-pathsafe>=1.4,<2` · 4.0.0: `acme-pathsafe>=2` |
| `acme-template` | 3.2.0, 4.0.0 | – |
| `acme-crypto-lite` | 0.9.1 | – |
| `acme-colors` | 1.1.0 | – |

### Intent and lock

`fixtures/scenario/requirements.in`:
```
acme-yaml>=1.2
acme-http==2.0.0
acme-report>=3.1
acme-template>=3.2
acme-crypto-lite
acme-colors>=1.0
```
`fixtures/scenario/requirements.txt` (the lock, i.e. what's installed today):
```
acme-yaml==1.2.0
acme-http==2.0.0
acme-urlparse==1.0.0      # transitive, via acme-http
acme-report==3.1.0
acme-pathsafe==1.4.2      # transitive, via acme-report
acme-template==3.2.0
acme-crypto-lite==0.9.1
acme-colors==1.1.0        # no advisories: detection skips it
```

### Advisories and expected outcomes (these are the acceptance tests)

| # | Advisory | Affected | Fixed in | Expected resolution | What it demonstrates |
|---|---|---|---|---|---|
| 1 | CVE-2099-0001 `acme-yaml` | `<1.2.3` | 1.2.3 | **BUMP → 1.2.3** (not 1.3.0 or 2.0.0) | least-upgrade: smallest fixing version, not "latest" |
| 2 | CVE-2099-0002 `acme-urlparse` | `<1.0.4` | 1.0.4 | **BUMP → 1.0.4 via constraint** | transitive fix: don't add a top-level dep; add a constraint and keep the rest of the lock fixed |
| 3 | CVE-2099-0003 `acme-pathsafe` (path traversal in `safe_join`) | `<2.0.1` | 2.0.1 | **BACKPORT → 1.4.2+echo.1** | strict resolve is UNSAT (`acme-report 3.1.0` caps `<2`); relaxed resolve finds a cascade (`acme-report` 3.1.0→4.0.0, **major**), policy rejects → backport |
| 4 | CVE-2099-0004 `acme-template` | `<4.0.0` | 4.0.0 | **BACKPORT → 3.2.0+echo.1** | resolver says the bump is fine, but **policy** (`max_bump=minor`) rejects a major jump. Resolution ≠ policy. |
| 5 | CVE-2099-0005 `acme-crypto-lite` | `<=0.9.1` (`last_affected`) | – | **UNRESOLVED** (`no upstream fix`) | honest about limits; uses the `last_affected` OSV event |

**Stretch (only if time remains):** scenario 6, a patch that doesn't apply cleanly (context drift)
→ `NEEDS_HUMAN` with the `git apply` error as the reason.

### The vulnerability in scenario 3 (make it real, tiny and testable)
- `acme_pathsafe.safe_join(base, user_path)` in 1.4.2 does `os.path.join(base, user_path)` with no
  check, so `safe_join("/srv", "../etc/passwd")` escapes `/srv`.
- `fixtures/patches/CVE-2099-0003.patch` is a unified diff against 1.4.2 that resolves the real path
  and raises `ValueError` if it's outside `base`. 2.0.1 has the same fix plus a renamed API, which is
  why bumping is breaking.
- `fixtures/exploits/CVE-2099-0003_test.py` asserts that `safe_join("/srv", "../etc/passwd")` raises.
  It must **fail on 1.4.2 and pass on 1.4.2+echo.1**. The backport pipeline runs it both ways
  and records both results. That proves the patch fixes the vulnerability; a successful
  build alone doesn't.
- Do the same, minimally, for scenario 4 (`acme-template`, e.g. unescaped output in `render`).

---

## 6. Data model (`models.py`, plain dataclasses + `asdict` for JSON)

```python
@dataclass(frozen=True)
class PackageRef:          # ecosystem-agnostic identity
    ecosystem: str         # "PyPI"
    name: str              # normalized
    version: str
    @property
    def purl(self) -> str: # "pkg:pypi/acme-pathsafe@1.4.2"

@dataclass
class Advisory:            # subset of OSV
    id: str                # "CVE-2099-0003"
    aliases: list[str]
    package: str
    ranges: list[dict]     # OSV "ECOSYSTEM" ranges: [{"introduced": "0"}, {"fixed": "2.0.1"}]
    fix_patch: str | None  # path to patch (fixture-only extension, under "database_specific")
    exploit_test: str | None

@dataclass
class Finding:
    package: PackageRef
    advisories: list[Advisory]
    direct: bool           # top-level in requirements.in vs transitive

@dataclass
class Plan:
    finding: Finding
    resolution: Literal["bump", "backport", "unresolved", "needs_human"]
    target_version: str | None
    reason: str            # ALWAYS human-readable, cites resolver/policy evidence
    resolver_evidence: dict  # strict/relaxed attempt results, conflict text, cascade diff

@dataclass
class Artifact:
    package: PackageRef    # resulting version, e.g. 1.4.2+echo.1
    base_version: str
    fixes: list[str]       # advisory ids
    patch_sha256: str
    artifact_sha256: str
    reproducible: bool     # double build produced identical hash
    metadata_invariant: bool
    exploit_before: str    # "fail" (vulnerable) | "pass"
    exploit_after: str
    built_at: str          # SOURCE_DATE_EPOCH-derived, not wall clock
```

---

## 7. Component behaviour, in detail

### 7.1 Advisories and range evaluation (`advisories.py`)
- Read OSV JSON from `fixtures/advisories/`. In `--live` mode, call the OSV API:
  `POST https://api.osv.dev/v1/querybatch` with
  `{"queries":[{"package":{"name":..,"ecosystem":"PyPI"},"version":..}]}`. It returns only vuln IDs,
  so then `GET https://api.osv.dev/v1/vulns/{id}` for each to get the full record. Prefer the
  `CVE-*` alias for the `cve` output field and fall back to the OSV/GHSA id.
- Implement OSV `ECOSYSTEM` range semantics yourself (small and shows understanding):
  sort events by version (using the adapter's ordering); `introduced: "0"` means "from the
  beginning"; a version is affected if it's ≥ an `introduced` and < the following `fixed`, or ≤ the
  following `last_affected`. Also honour the explicit `versions` list if present. Ignore `GIT`
  ranges (document that).
- **Fixed-version candidates** = available versions that are > current and **not affected by any**
  of the package's open advisories. Fix all of the package's advisories at once, not one at a time.

### 7.2 Detection (`detect.py`)
- Run detection on the **lock**, not on the intent. The lock is what's actually installed.
- `direct` = the normalized name appears in `requirements.in`.
- **Catalog-aware:** if the installed version exists in the catalog as an Echo artifact that fixes
  advisory X, mark it `status: "fixed_by_echo"` instead of vulnerable, and cite the VEX statement.
  Also show what a *naive* range-only scanner would say (`naive_scanner: "vulnerable"`). That
  contrast is a key point in the demo.

### 7.3 Planner (`planner.py`): the heart of the prototype

For each finding:
1. **No candidates** → `unresolved` (reason: `no upstream version outside affected ranges`).
2. Pick the **smallest** candidate (least upgrade). Then the policy check: compute the bump kind
   (`patch` | `minor` | `major`) vs current; if it exceeds `--max-bump` (default `minor`) → go
   straight to backport, reason `policy: fix only in a major (3.2.0 → 4.0.0)`.
3. **Strict resolution** (minimal-diff): intent = `requirements.in`; constraints = **every pin in the
   lock except the target** + `target==candidate`. Run `adapter.resolve()`.
   - OK → `bump`. For a transitive target, the deliverable is a **constraint**
     (`acme-urlparse==1.0.4` in `constraints.txt`), not a new top-level requirement. Say so in
     the reason.
4. **Strict UNSAT** → **relaxed resolution**: constraints = only `target==candidate` (everything
   else may float within the intent). Compute the **cascade diff** vs the lock.
   - UNSAT again → `backport`, reason includes the resolver's conflict message (trimmed).
   - OK but the cascade contains any bump beyond policy (e.g. `acme-report 3.1.0 → 4.0.0`, major)
     → `backport`, reason: `bump requires cascade: acme-report 3.1.0→4.0.0 (major), rejected by policy`.
   - OK and the cascade is within policy → `bump` with the cascade listed in the evidence.
5. A backport is only planned if a patch exists for every open advisory; otherwise `needs_human`.

**Never use `uv`'s `--override` to force a version.** Overrides ignore declared metadata, which
amounts to lying to the resolver: it "succeeds" while installing a combination the package
authors said doesn't work. Put this in a code comment and the README. Constraints only.

### 7.4 PyPI adapter: resolver invocation
- `uv pip compile <intent.in> -c <constraints.txt> --no-index --find-links out/index/upstream
  [--find-links out/echo-index] --python-version 3.12 -o <tmp>/resolved.txt --quiet`
  (check `uv pip compile --help` for exact flag names before relying on them).
- Parse the output pins into `dict[name, version]`. On non-zero exit, return
  `Resolution(ok=False, conflict=<stderr>)`.
- Use a **dedicated cache**: `UV_CACHE_DIR=out/uv-cache`, wiped by `libfix demo`. Otherwise uv
  can serve a stale wheel when a fixture is rebuilt under the same version.
- In the real product this would be a single proxy index with explicit precedence, not
  `--extra-index-url` (dependency-confusion risk). Note it in the README; for the demo, two
  find-links dirs is fine.

### 7.5 Backport pipeline (`backport.py` + adapter)
Steps, each recorded in the artifact/evidence:
1. `fetch_source`: copy `fixtures/packages/<name>/<base>/` to `out/work/<name>-<base>/` and
   `git init` + commit it, so the patch application is a real `git apply`.
2. `git apply --check` then `git apply` of the advisory's patch. On failure → `needs_human`
   with the stderr.
3. `set_backport_version` → `X.Y.Z+echo.N` (PEP 440 **local version label**). N = 1 + the highest
   existing N in the catalog for that base version.
4. `build` with `SOURCE_DATE_EPOCH` fixed (e.g. the base release's date, or a constant),
   via `uv build --wheel` (or `python -m build --wheel`) using hatchling. **Build twice and compare
   sha256.** Record `reproducible: true|false`; don't fail the demo if false, but report it.
5. **Metadata invariant:** read `METADATA` from the original and the patched wheels; assert
   `Requires-Dist` and `Requires-Python` are identical. This guarantees the backport can't
   change anyone's resolution. If it differs → fail loudly.
6. **Exploit test:** install the original wheel into a throwaway venv and run the exploit test
   (expect it to fail, i.e. vulnerable), then the patched one (expect it to pass). Record both.
7. Publish: copy the wheel to `out/echo-index/`, append it to `out/catalog.json`, write
   `out/vex/<purl-safe>.openvex.json` with status `fixed` for each advisory (OpenVEX: `@context`,
   `@id`, `author`, `timestamp`, `statements[{vulnerability:{name}, products:[{@id: purl}],
   status:"fixed"}]`).

### 7.6 Post-fix verification (`fix` command, after all plans execute)
- Build the new constraints (bump targets + `name==X.Y.Z+echo.N` for backports) and re-resolve
  with **both** indexes. Print the **before/after lock diff**. Expected: only the targeted
  packages change, and backports differ only by the `+echo.N` label.
- Re-run detection on the new lock. Expected: everything fixed except CVE-2099-0005, and the
  backported packages show `naive_scanner: vulnerable` / `status: fixed_by_echo (VEX)`.

### 7.7 PEP 440 facts the code relies on (cover them with tests)
- `SpecifierSet("==1.4.2").contains("1.4.2+echo.1")` → **True** (a specifier without a local
  label ignores the candidate's local label). This is why customers' existing pins accept Echo's
  backport with no edits.
- `Version("1.4.2+echo.1") > Version("1.4.2")` → True, so given both, a resolver prefers Echo's.
- `SpecifierSet("<2,>=1.4").contains("1.4.2+echo.1")` → True: upper caps still accept it.
- `SpecifierSet("==1.4.2+echo.1")` pins the exact Echo build.
- Name normalization: `re.sub(r"[-_.]+", "-", name).lower()` (PEP 503).
- PyPI.org refuses uploads with local versions, so these artifacts only live on Echo's index.
  That's a deliberate property (no collision with upstream), and worth a line in the README.

If `packaging` or `uv` behaves differently than stated here, **trust the tool, fix the test, and tell me**.
Don't paper over it.

---

## 8. CLI

```
libfix scan  --intent fixtures/scenario/requirements.in --lock fixtures/scenario/requirements.txt [--live]
libfix plan  ... [--max-bump patch|minor|major]          # dry run: plans + reasons, no builds
libfix fix   ... [--max-bump ...]                         # executes plans, verifies, writes out/
libfix demo                                               # clean out/, build upstream index, run fix, print summary
```
- `--live`: detection only, against real OSV, for a real `requirements.txt` (e.g. a few old pins
  like `requests`, `urllib3`, `jinja2` at multi-year-old versions). Don't hardcode real CVE IDs
  anywhere; take whatever OSV returns. Bump planning against real PyPI (drop `--no-index`) is a
  stretch goal.
- Exit code: 0 if everything ended as `bump`/`backport`/`fixed_by_echo`, 2 if anything is
  `unresolved`/`needs_human`. A CI gate could use it.

---

## 9. Output contract (`out/report.json`)

One record per (package, advisory). The fields the assignment requires come first:

```json
{
  "tool": "libfix 0.1.0",
  "mode": "fixtures",
  "synthetic_advisories": true,
  "policy": {"max_bump": "minor"},
  "results": [
    {
      "package": "acme-pathsafe",
      "purl": "pkg:pypi/acme-pathsafe@1.4.2",
      "original_version": "1.4.2",
      "cve": "CVE-2099-0003",
      "resolution_type": "backport",
      "resulting_version": "1.4.2+echo.1",
      "artifact": {
        "path": "out/echo-index/acme_pathsafe-1.4.2+echo.1-py3-none-any.whl",
        "sha256": "…",
        "reproducible": true,
        "metadata_invariant": true,
        "exploit_before": "fail",
        "exploit_after": "pass",
        "patch": "fixtures/patches/CVE-2099-0003.patch",
        "patch_sha256": "…",
        "vex": "out/vex/pkg-pypi-acme-pathsafe-1.4.2+echo.1.openvex.json"
      },
      "direct": false,
      "reason": "bump to 2.0.1 requires cascade acme-report 3.1.0→4.0.0 (major); rejected by policy max_bump=minor",
      "resolver_evidence": {
        "strict": {"ok": false, "conflict": "acme-report==3.1.0 depends on acme-pathsafe>=1.4,<2 …"},
        "relaxed": {"ok": true, "cascade": {"acme-report": ["3.1.0", "4.0.0"]}}
      }
    }
  ],
  "lock_diff": {"acme-yaml": ["1.2.0", "1.2.3"], "acme-pathsafe": ["1.4.2", "1.4.2+echo.1"], "…": []},
  "summary": {"bump": 2, "backport": 2, "unresolved": 1, "needs_human": 0}
}
```
The terminal table shows: package · original → result · CVE · type · one-line reason.

---

## 10. Build order (with checkpoints; stop at any checkpoint if time runs out)

1. **Scaffold (15m):** pyproject, models, adapter Protocol, CLI skeleton, fixture packages +
   `build_upstream_index.py`. Checkpoint: `uv pip compile` against `out/index/upstream` resolves the lock.
2. **Detect (25m):** OSV range eval + `scan`. Tests for range semantics (`introduced`/`fixed`/
   `last_affected`) and the PEP 440 facts in §7.7. **Checkpoint A: `scan` lists 5 findings.**
3. **Plan (40m):** candidates, policy, strict/relaxed resolution, cascade diff, reasons.
   Tests: each scenario's expected `resolution` and target (§5 table). **Checkpoint B: `plan` output
   matches the table. This alone is a credible demo.**
4. **Backport (45m):** fetch → apply → version → double build → metadata invariant →
   exploit before/after → publish → catalog → VEX. **Checkpoint C: `1.4.2+echo.1` exists, and both
   checks pass.**
5. **Verify + report (20m):** re-resolve with the Echo index, lock diff, catalog-aware re-scan,
   `report.json`, table, `demo` command. **Checkpoint D: `libfix demo` runs clean from scratch.**
6. **README (10m):** run instructions, sample output, the design notes called out in this file.
7. Stretch, in this order: scenario 6 (`needs_human`), `--live` detection, live bump planning.

---

## 11. Coding conventions

- Small pure functions; side effects (subprocess, filesystem) live in the adapter and `backport.py`.
- Every decision produces a `reason` string. No silent branches.
- `subprocess.run([...], check=False, capture_output=True, text=True)`; never `shell=True`.
  Surface stderr in evidence, trimmed to the useful lines.
- Type hints everywhere; dataclasses, not dicts, inside the core; JSON only at the edges.
- Tests with `pytest`. Scenario tests may be slower (they call `uv`); mark them `@pytest.mark.e2e`.
- No logging framework; use `rich` console output in the CLI and plain return values in the library.
- Keep the whole `src/` under ~800 lines. If something grows big, it's probably out of scope.

## 12. Explicit non-goals (also listed in the README)

- Native/compiled extensions and platform wheel matrices (manylinux/musllinux/arm64).
- A real package index server, auth, or signing (artifacts are hashed; provenance is a record).
- Lockfile formats beyond `requirements.txt` (no `poetry.lock`/`uv.lock`), and `--require-hashes`
  flows. Note that hashed locks must be regenerated against the Echo index.
- Automated discovery of fix commits from upstream git history (patches are fixtures).
- Scanner integration beyond emitting OpenVEX.
- Vulnerabilities in the customer's own code, or CVEs with no upstream fix (reported, not fixed).

## 13. Things to ask me about instead of guessing
- Adding any dependency beyond those listed in §1.
- Changing the scenario table in §5 (it's the acceptance contract and the deck depends on it).
- Any place where real tool behaviour contradicts §7.7.