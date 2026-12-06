# libfix: resolver-safe fixes for vulnerable Python packages

A prototype of the CVE-handling component for **language-level packages** (here, PyPI): the
packages installed with `pip` on top of a base image. For each vulnerable package it plans a fix
that the dependency resolver accepts, executes it, and proves the result:

- **Bump** to the smallest upstream version that fixes every open advisory, validated by running
  a real resolver (`uv pip compile`) over the whole environment.
- **Backport** when the bump is unsatisfiable or breaks policy: apply the upstream fix as a patch
  to the *installed* version, rebuild it reproducibly as `X.Y.Z+echo.N`, verify it, and publish it
  with an OpenVEX statement.
- **Report** everything as structured JSON: original version, CVE, resolution type, resulting
  version or artifact, and the evidence behind each decision.

> **All advisories are synthetic** (`CVE-2099-000N`) and all packages are fictional (`acme-*`),
> built locally so the demo is offline and deterministic. None of them are real CVEs.

## Run it

Requires [`uv`](https://docs.astral.sh/uv/) and `git` on `PATH`.

```bash
uv venv --python 3.12
uv pip install -e '.[dev]'
uv run libfix demo        # from scratch: wipe out/, build the toy index, fix, verify
uv run pytest -q          # 53 tests, ~10s
```

`libfix demo` takes about 4 seconds, uses no network, and gives the same output every run. The
other commands (`scan`, `plan`, `fix`) are explained step by step in
[`docs/COMMANDS.md`](docs/COMMANDS.md).

## What the demo shows

The scenario: a project asks for six packages (`requirements.in`) and has eight installed
(`requirements.txt`), with five advisories against them. `libfix demo` produces:

| Package | Installed → result | CVE | Resolution | Why |
|---|---|---|---|---|
| acme-yaml | 1.2.0 → 1.2.3 | CVE-2099-0001 | bump | smallest fixing version, not latest (1.3.0, 2.0.0 exist) |
| acme-urlparse | 1.0.0 → 1.0.4 | CVE-2099-0002 | bump | transitive: shipped as a constraint, not a new top-level requirement |
| acme-pathsafe | 1.4.2 → 1.4.2+echo.1 | CVE-2099-0003 | backport | 2.0.1 forces `acme-report` 3.1.0 → 4.0.0, a major upgrade |
| acme-template | 3.2.0 → 3.2.0+echo.1 | CVE-2099-0004 | backport | the resolver accepts 4.0.0, but policy (`--max-bump minor`) doesn't |
| acme-crypto-lite | 0.9.1 → – | CVE-2099-0005 | unresolved | no upstream fix exists (`last_affected`) |
| acme-colors | 1.1.0 → 1.1.0 | – | none needed | no advisory affects it: never a finding, untouched by the fix |

Then it proves the result:

```
Lock diff (re-resolved with both indexes)
  acme-pathsafe   1.4.2  →  1.4.2+echo.1
  acme-template   3.2.0  →  3.2.0+echo.1
  acme-urlparse   1.0.0  →  1.0.4
  acme-yaml       1.2.0  →  1.2.3

Rescan of the new lock (catalog-aware)
  acme-crypto-lite  0.9.1         CVE-2099-0005  naive scanner: vulnerable  status: vulnerable
  acme-pathsafe     1.4.2+echo.1  CVE-2099-0003  naive scanner: vulnerable  status: fixed_by_echo
  acme-template     3.2.0+echo.1  CVE-2099-0004  naive scanner: vulnerable  status: fixed_by_echo

Summary: bump 2 · backport 2 · unresolved 1 · needs_human 0
Still open after the fix: CVE-2099-0005
Exit code 2 (something is left for a human)
```

Each backport must pass three gates before it's published: the exploit test **fails** on the
original wheel and **passes** on the backport, two builds are byte-identical, and the dependency
metadata is unchanged. If any gate fails, the finding becomes `needs_human` and nothing is
published. Output lands in `out/`: `report.json`, `constraints.txt`, `requirements.fixed.txt`,
the Echo index (`echo-index/`), `catalog.json`, and one OpenVEX document per backport (`vex/`).

## Design notes

### Plan with the resolver, then apply policy

For each vulnerable package the planner picks the **smallest** version outside every advisory's
affected range, then asks the real resolver whether the environment accepts it:

1. **Strict:** every other package stays at its locked version. If that resolves, it's a bump.
2. **Relaxed** (only if strict fails): only the target is fixed; the rest may move, preferring
   their locked versions. What moves is the **cascade**.
3. **Policy** (`--max-bump`, default `minor`) is applied to the target and the whole cascade.
   Anything beyond it, or no solution at all, means backport.

Resolving before applying policy means every decision carries evidence, and the report can tell
"the resolver can't" (pathsafe: `acme-report 3.1.0` requires `acme-pathsafe<2`) apart from
"policy won't" (template: the resolver accepts 4.0.0). Every plan has a human-readable reason.

### Constraints, never overrides

Fixes are passed to the resolver as **constraints**. `uv`'s `--override` is never used: it
ignores the dependencies packages declare, so it "succeeds" with a combination their authors said
doesn't work. A transitive fix (urlparse) becomes a constraint (`acme-urlparse==1.0.4`), not a new
top-level requirement the project would then have to maintain.

### Why `+echo.N` works

Backports use a PEP 440 **local version label**. The repo tests the facts this relies on
(`tests/test_pep440.py`):

- `==1.4.2` accepts `1.4.2+echo.1`, so existing pins take the backport with no edits;
- upper bounds such as `<2,>=1.4` accept it too, so dependents' requirements still hold;
- `1.4.2+echo.1` sorts above `1.4.2`, and `==1.4.2+echo.1` selects exactly the Echo build.

PyPI refuses uploads with local versions, so these builds can only come from Echo's index and can
never collide with an upstream release.

### Why VEX

`1.4.2+echo.1` is still inside the advisory's affected range (`< 2.0.1`), so a scanner that only
compares versions keeps flagging it. Each backport gets an **OpenVEX** document declaring the
advisory `fixed` for that exact build, and `libfix scan` itself is catalog-aware: it shows the
naive scanner's verdict next to the real status.

### Core and adapter

Everything specific to Python packaging lives in one module, `src/libfix/ecosystems/pypi.py`:
name normalization, version ordering, lock and requirement parsing, the `uv` resolver, source
fetching, patching, building, wheel metadata and the exploit test runner. The core (advisory
ranges, detection, planner, backport orchestration, catalog, VEX, report, CLI) only talks to the
`EcosystemAdapter` protocol in `ecosystems/base.py`.

Adding **npm** means writing `ecosystems/npm.py`: semver ordering, `package-lock.json`, and
`npm install --package-lock-only` as the resolver. Maven and Go follow the same pattern. The core
doesn't change.

The one real decision per ecosystem is the **Echo version scheme**, and it's still open for npm.
Semver has no equivalent of `+echo.N`. Build metadata (`1.4.2+echo.1`) is ignored when versions
are compared, so a pin accepts it but can't tell it apart from upstream `1.4.2`, and it ranks no
higher. A pre-release (`1.4.2-echo.1`) sorts *below* `1.4.2` and isn't matched by ordinary ranges.
PEP 440's local label gets both properties at once: existing pins accept it, and it ranks above
the upstream release.

### In production

- **One index, explicit precedence.** The demo resolves against two local directories (upstream
  and Echo). A real deployment would serve both through a single proxy index with explicit
  precedence rather than `--extra-index-url`, which invites dependency confusion.
- **Source from the release tag.** Fixtures stand in for fetching upstream source at the release
  tag, which is what upstream fix commits (the patches) are written against.

## Limitations and non-goals

- No native or compiled extensions, and no platform wheel matrix (manylinux, musllinux, arm64).
- No real package index server, authentication or signing: artifacts are hashed, and provenance
  is a record in `catalog.json`.
- Only `requirements.txt` locks (no `poetry.lock` or `uv.lock`) and no `--require-hashes` flows;
  hashed locks would have to be regenerated against the Echo index.
- Fix patches are fixtures; finding fix commits in upstream history isn't automated.
- Scanner integration stops at emitting OpenVEX.
- Vulnerabilities in the project's own code, and CVEs without an upstream fix, are reported but
  not fixed.
- Advisories come from local OSV fixtures only; querying the real OSV API is not implemented.
- Running `libfix fix` twice without clearing `out/` builds `+echo.2` instead of reusing
  `+echo.1`; `libfix demo` always starts clean.

## Layout

```
src/libfix/            core: advisories, detect, planner, backport, catalog, vex, fix, report, cli
src/libfix/ecosystems/ base.py (the adapter protocol), pypi.py (the only Python-specific module)
fixtures/              toy package sources, OSV advisories, fix patches, exploit tests, scenario
scripts/               build_upstream_index.py: builds the toy packages into out/index/upstream
tests/                 unit tests and end-to-end tests (marked e2e)
docs/COMMANDS.md       what each command does, step by step
```
