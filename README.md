# OSS Supply Chain Guardian

Audit the open-source dependencies you actually ship — before an attacker
does. One command inventories your lockfiles across five ecosystems, matches
every pinned version against the public [OSV.dev](https://osv.dev)
vulnerability database, scores the risk **explainably** (every point has a
named reason), and emits a CycloneDX SBOM, a SARIF report for GitHub Code
Scanning, a self-contained HTML report, and a CI policy verdict.

Pure Python standard library. No dependencies, no API key, no account.

![Live report overview](docs/screenshots/01-report-overview.png)
*Real output: scanning `examples/legacy-app` against live OSV.dev data on
2026-12-14. 9 packages, all 9 with known vulnerabilities, 151 de-duplicated
advisories, policy gate failed as it should.*

## The problem, with evidence

Modern software is mostly other people's code, and that code is now a primary
attack surface:

- The OpenSSF malicious-packages dataset logged **192,730 malicious package
  reports in 2025**, 99.3% of them on npm; the damaging incidents were
  account takeovers of already-trusted packages (chalk/debug, Nx, the
  Shai-Hulud worm), not typosquats.
  ([safeguard.sh analysis of OpenSSF data](https://safeguard.sh/resources/blog/open-source-supply-chain-attacks-by-ecosystem-2025-2026))
- Sonatype's 2026 State of the Software Supply Chain counted **454,600+ new
  malicious packages in 2025** and 9.8 trillion downloads across Maven
  Central, PyPI, npm and NuGet.
- A breach that begins with a supply-chain compromise cost **$4.96M on
  average in 2026** and took 258 days to identify and contain (IBM Cost of a
  Data Breach 2026, via
  [CyberReviewed](https://cyberreviewed.com/research/software-supply-chain-attack-statistics-2026/)).

Who hits this daily: any small team or solo developer shipping a Python/Node/
Rust/Go/Ruby app who cannot afford a commercial SCA seat, and any maintainer
who needs an SBOM + SARIF trail for a security review.

## Why not just use an existing scanner?

Excellent tools exist (OSV-Scanner, Dependabot, Trivy, Snyk). This project is
deliberately different in three ways:

1. **Explainable risk, not a severity dump.** A flat list of 151 CVEs does
   not tell a maintainer what to fix first. Every package gets a 0–100 score
   whose points are itemized (`+55 worst known vulnerability is critical`,
   `+18 version is not pinned`, `+45 MALICIOUS package`…), so the ranking can
   be argued with, tuned, and defended in a review.
2. **Policy as code with expiring exceptions.** Fail CI on severity, risk
   ceiling, unpinned versions, or denied licenses — and allowlist a CVE only
   with a reason and an expiry date, after which it stops protecting you.
3. **Zero-install, auditable, offline-capable.** Standard library only
   (~1,550 lines of source you can actually read), disk cache with TTL, and an
   `--offline` mode that fails loudly instead of silently reporting "clean"
   when data is unavailable. Only package name + ecosystem + version ever
   leave the machine; your source code never does.

## 1.1.0 — origin awareness (2026-12-24)

A git checkout, a local path, a workspace member or a `go.mod` replace
target is **not** the same-named registry release — matching registry
advisories against it can report a fork "clean" (or flag it) based on a
different artifact. 1.1.0 carries every package's `origin` and
`origin_ref` through inventory, reports and the SBOM, only sends registry
releases to OSV, scores non-registry origins +15 with a named reason, and
can fail CI on them (`deny_non_registry` / `--deny-non-registry`).

Measured before fixing, on 16 real public manifests (rails/gitlab/mastodon
`Gemfile.lock`, ripgrep `Cargo.lock`, kubernetes/prometheus `go.mod`,
babel `yarn.lock`, npm `package-lock.json`, poetry `poetry.lock`, seven
`requirements.txt`; convenience sample): **277 non-registry packages, of
which 1.0.0 treated 267 as registry releases and dropped 10** — e.g.
mastodon's git-sourced `webpush`, rails' path gems, kubernetes'
`k8s.io/api` replaced by `./staging/...`, babel's workspace packages.
After the fix: **277/277 origin-preserved, 0 dropped**. The same run
found the Yarn Berry parser double-counting every resolved package
(babel: 2,172 records for 1,172 blocks). Reproduce with
`scripts/origin_benchmark.py`; numbers in `docs/origin.json`.

![Origin benchmark](docs/screenshots/04-origin-benchmark.png)
*PIL rendering of the real benchmark output in `docs/origin.json` —
labelled as a rendering, not a terminal capture.*

## 1.2.0 — strict policy contract (2026-12-26)

The policy file is the gate; a coerced policy silently widens or narrows
it. Measured before fixing on a fixed 27-document grid (3 valid controls,
24 one-field-invalid variants) against a critical-CVE finding, legacy
1.1.0 accepted or crashed unnamed on **22 of 24** invalid policies: an
allowlist entry without `expires` suppressed the critical CVE
**permanently** (still suppressed when evaluated in 2035), an entry
without `reason` suppressed it undocumented, a typo'd
`deny_license_categories: ["copy-left"]` passed the gate while denying
nothing, `"deny_licenses": "GPL"` iterated characters into 3 spurious
violations, `"require_pinned": "false"` enabled the pin check, and 6
variants crashed with unnamed exceptions the CLI does not catch.
1.2.0 validates the whole policy by field name — absent means documented
default, present-but-invalid is refused: allowlist entries require
exactly `id` + non-empty `reason` + ISO `expires`, flags must be real
booleans, `max_risk_score` an integer, deny lists lists of non-empty
strings, categories from the known set, `fail_on_severity` one of
`low|medium|high|critical|never`. After the fix: **24/24 invalid refused
by name, valid controls byte-identical outcomes**. Reproduce with
`scripts/policy_contract_benchmark.py`; numbers in
`docs/policy-contract.json`. Headline scan numbers unchanged, not re-run.

![Policy contract benchmark](docs/screenshots/05-policy-contract.png)
*PIL rendering of the real benchmark output in `docs/policy-contract.json`
— labelled as a rendering, not a terminal capture.*

## 1.3.0 — policy-weakening gate (2026-12-27)

`scan` cannot see a *policy* regression. Measured on 1.2.0 before
fixing: `gate` was an invalid choice, and a weakened policy
(`fail_on_severity` high → never, risk ceiling 90 → 100, pin check
dropped, copyleft denial removed, an allowlist exception added)
flipped the same high-severity copyleft finding from **FAIL to PASS**
with nothing naming the change. 1.3.0 adds
`oss-guardian gate --baseline policy.json --candidate policy.json`
(no scan, no network): it fails by name — exit 1 — when the candidate
protects less than the baseline in any dimension (severity raised,
risk ceiling raised, `require_pinned`/`deny_non_registry` dropped,
a denied license pattern or category removed, an allowlist exception
added or its expiry extended). Strengthening always passes and is
listed; `--allow-protective-change` downgrades weakenings to named
warnings for an operator-approved relaxation; an invalid or missing
policy is refused by name (exit 2). The composite Action gains a gate
mode (`baseline-policy` / `candidate-policy` inputs), and CI runs the
shipped Action on the passing pair and asserts the regressed fixture
exits 1. Reproduce with `scripts/ci_gate_benchmark.py`; numbers in
`docs/ci-gate.json`. Residual, declared: this is policy vs policy, not
a scan; deny-pattern coverage is exact-string, so replacing `GPL`
with a broader pattern is reported as a removal plus an addition for a
human to judge. Headline scan numbers unchanged, not re-run.

![Policy-weakening gate](docs/screenshots/06-policy-gate.png)
*PIL rendering of the real gate output on `examples/ci-gate/` —
labelled as a rendering, not a terminal capture.*

## What it does

| Stage | Detail |
|---|---|
| **Inventory** | `requirements*.txt` (pins, ranges, extras, markers, `-r` includes, editable/VCS/direct-URL), `Pipfile.lock`, `poetry.lock`, `package-lock.json` (v1/v2/v3, scoped, link/workspace), `yarn.lock` (v1 + Berry workspace/portal/link/patch), `Cargo.lock`, `go.mod` (direct/indirect, replace), `Gemfile.lock` (GEM/GIT/PATH). Unpinned and non-registry entries stay in the inventory as findings, with their origin. |
| **Match** | OSV.dev `querybatch` (≤1,000 per request, pagination followed) for registry releases only — non-registry artifacts are reported, never matched against same-named releases. Advisory details fetched with bounded parallelism (8 in flight), retries with backoff, TTL disk cache. |
| **Normalize** | GHSA/PYSEC/CVE records for the same flaw are merged by CVE id; CVSS v3.1 base scores are *computed from the vector* (FIRST.org equations), not guessed; `MAL-` malicious-package advisories are critical by definition; fixed versions extracted per ecosystem. |
| **Score** | Explainable 0–100 risk per package + license classification (permissive / weak-copyleft / copyleft / unknown), optional license enrichment from PyPI/npm registries. |
| **Report** | Terminal summary, JSON, self-contained HTML (no scripts, no external requests, all metadata escaped), SARIF 2.1.0 for GitHub Code Scanning, CycloneDX 1.5 SBOM with purls. |
| **Gate** | JSON policy file: `fail_on_severity`, `max_risk_score`, `require_pinned`, `deny_non_registry`, `deny_licenses`, `deny_license_categories`, expiring `allowlist`. Stable exit codes: `0` pass, `1` violations, `2` input error, `3` data unavailable. |

![Package findings with remediation](docs/screenshots/02-package-findings.png)
*Per-package findings: advisory, severity, computed CVSS, summary, and the
exact version that fixes it — plus why the risk score is what it is.*

![Risk explanations](docs/screenshots/03-risk-explanations.png)

## Quick start

```bash
git clone https://github.com/sharifalmahmodi/oss-supply-chain-guardian
cd oss-supply-chain-guardian

# Scan the bundled legacy example against live OSV.dev data
PYTHONPATH=src python3 -m oss_guardian scan examples/legacy-app \
  --policy examples/legacy-app/policy.json --licenses \
  --html report.html --json report.json \
  --sarif report.sarif --sbom sbom.json
echo "exit code: $?"   # 1 — the example is intentionally vulnerable

# Scan your own project
PYTHONPATH=src python3 -m oss_guardian scan /path/to/your/project --fail-on high

# Inventory or SBOM only (no network)
PYTHONPATH=src python3 -m oss_guardian inventory /path/to/your/project
PYTHONPATH=src python3 -m oss_guardian sbom /path/to/your/project --output sbom.json
```

Or install it: `pip install .` then run `oss-guardian scan .`

### GitHub Action

```yaml
- uses: sharifalmahmodi/oss-supply-chain-guardian@main
  with:
    path: .
    fail-on: high
    policy: policy.json   # optional
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: oss-guardian-report.sarif
```

### Policy example

```json
{
  "fail_on_severity": "high",
  "max_risk_score": 90,
  "require_pinned": true,
  "deny_non_registry": false,
  "deny_license_categories": ["copyleft"],
  "allowlist": [
    {"id": "CVE-2021-0001", "reason": "code path unreachable, tracked in #42",
     "expires": "2027-03-01"}
  ]
}
```

## Measured results (real run, 2026-12-14)

Input: `examples/legacy-app` — 7 pinned PyPI packages + 2 pinned npm
packages, all real published versions with public advisories. Data: live
OSV.dev API + PyPI/npm license metadata.

| Metric | Measured |
|---|---|
| Packages scanned | 9 (7 PyPI, 2 npm) |
| Packages with known vulnerabilities | **9 / 9** |
| Advisories after GHSA/PYSEC/CVE de-duplication | **151** (18 critical, 74 high, 46 medium, 9 low, 4 unknown) |
| Highest risk package | `pillow@8.1.0` — 82/100, 71 advisories, recommended upgrade `>= 13.0.0` |
| Policy violations (`fail_on: high`) | 92 → exit code 1 |
| OSV requests | 1 batch + 81 detail fetches (181 served from cache on the measured run) |
| Wall time | 67 s including license enrichment on a partially warm cache |

Reproduce: the exact command above; numbers will drift as OSV publishes new
advisories for these old versions — that drift is the point of the tool.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

37 offline tests (no network; OSV transport is faked): every parser incl.
edge cases, CVSS vectors against FIRST.org reference scores, alias
de-duplication, batch pagination + cache, offline cold-cache failure, risk
scoring, policy gate + allowlist expiry, HTML escaping of untrusted package
metadata, SARIF/SBOM shape, and the full CLI end to end. CI runs them on
Python 3.10–3.12.

## Security & privacy

- Only `name + ecosystem + version` is sent to OSV.dev (and, with
  `--licenses`, package names to PyPI/npm). No source, no paths, no secrets,
  no telemetry.
- Manifests are parsed, never executed; `-r` includes cannot escape the
  scanned tree; HTML output escapes all package metadata.
- Network failure is exit code `3`, never a fake "clean" report. `--offline`
  uses only the TTL cache and says so when it is cold.
- A clean report means *no known advisories matched* — not a guarantee of
  safety. Reachability analysis (is the vulnerable function actually called?)
  is out of scope; treat findings as "upgrade or justify", not proof of
  exploitability.

## Limitations

- Ecosystems: PyPI, npm, crates.io, Go, RubyGems (Maven planned). Transitive
  resolution comes from lockfiles; a bare `requirements.txt` cannot reveal
  transitive deps — commit a lockfile.
- Non-registry artifacts (git/path/workspace/replaced) are inventoried and
  scored, but not advisory-matched: no public database describes your fork.
  Audit those checkouts themselves.
- License classification is heuristic text matching, not legal advice.
- Risk weights are a transparent default, not a universal truth — read
  `src/oss_guardian/risk.py` and tune them to your threat model.

## Roadmap

- Maven (`pom.xml` / Gradle lockfiles) and NuGet (`packages.lock.json`)
- Diff mode: only *new* advisories since the last scan (CI noise control)
- EPSS / known-exploited (KEV) enrichment for prioritization
- Reachability hints for Python imports

## Development note

Built with AI assistance; every test, measurement and screenshot in this
repository comes from actually running the code, and all of it is
reproducible with the commands above.

## License

MIT — see [LICENSE](LICENSE).
