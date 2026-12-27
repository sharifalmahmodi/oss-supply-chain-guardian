# Changelog

## 1.3.0 — 2026-12-27

Policy-weakening gate. `scan` cannot see a policy regression.

- New `oss-guardian gate --baseline --candidate [--allow-protective-change]
  [--format text|json]`: fails by name (exit 1) when the candidate policy
  protects less than the baseline — `fail_on_severity` raised,
  `max_risk_score` raised, `require_pinned`/`deny_non_registry` dropped,
  a `deny_licenses` pattern or `deny_license_categories` entry removed,
  an allowlist exception added or its expiry extended. Strengthening
  passes and is listed; invalid/missing policies are refused by name
  (exit 2, this tool's input-error code).
- Measured on 1.2.0 before fixing: `gate` invalid choice; the weakened
  policy above flipped the same high-severity copyleft finding from
  FAIL to PASS silently. After: identical PASS, regressed FAIL with six
  named violations, strengthened-only PASS, refusals by name
  (`docs/ci-gate.json`, `scripts/ci_gate_benchmark.py`).
- Composite Action gate mode (`baseline-policy`/`candidate-policy`
  inputs, scan unchanged otherwise); CI `policy-gate` job runs the
  shipped Action on the passing pair and asserts the regressed fixture
  in `examples/ci-gate/` exits 1. 37 tests (2 new).
- Residual, declared: policy vs policy, no scan; deny-pattern coverage
  is exact-string. Headline scan numbers unchanged, not re-run.

## 1.2.0 — 2026-12-26

Strict policy contract. A coerced policy silently widens or narrows the
CI gate its author wrote.

- Allowlist entries now require exactly `id`, a non-empty `reason` and an
  ISO-date `expires`; in 1.1.0 an entry without `expires` suppressed its
  CVE permanently (measured: still suppressed when evaluated in 2035) and
  an entry without `reason` suppressed it undocumented.
- Whole-policy validation by field name, shared by `Policy.from_file` and
  `Policy.evaluate`: real booleans for flags (`"false"` no longer enables
  a check), integer `max_risk_score` (no bool/float/string), deny lists
  must be lists of non-empty strings (a bare `"GPL"` string no longer
  iterates characters), `deny_license_categories` entries must be known
  categories (a typo like `"copy-left"` no longer denies nothing
  silently), `fail_on_severity` one of low/medium/high/critical/never
  (`"unknown"` refused), top-level policy must be a JSON object.
- Measured on a fixed 27-document grid before fixing: legacy accepted or
  crashed unnamed on 22/24 invalid policies (6 unnamed crashes); after:
  24/24 refused by name, valid controls unchanged
  (`docs/policy-contract.json`, `scripts/policy_contract_benchmark.py`).

## 1.1.0 — 2026-12-24

Origin awareness. A git/path/workspace/replaced artifact is not the
same-named registry release, and registry advisories must not be matched
against it.

- Every package now carries `origin` (`registry`, `git`, `path`,
  `workspace`, `link`, `url`, `file`, `directory`, `replaced`,
  `editable`, `patch`, `portal`) and `origin_ref`, shown in inventory,
  JSON, terminal and HTML reports and as CycloneDX properties.
- Parsers keep what they used to drop or mislabel: editable/VCS and
  direct-URL requirements, Poetry/Pipfile git/directory/url sources,
  Cargo workspace (no-source) and git-source packages, Gemfile.lock
  GIT/PATH sections, `go.mod` replace directives, npm link/workspace
  entries, Yarn Berry workspace/portal/link/patch resolutions.
- OSV matching and license enrichment only query registry releases.
  Non-registry packages score +15 with a named reason; the new policy
  key `deny_non_registry` (CLI `--deny-non-registry`) fails CI on them.
- Yarn Berry packages are no longer double-counted (version line +
  resolution line each emitted a record in 1.0.0).
- Measured on 16 real public manifests: 277 non-registry packages,
  267 previously treated as registry releases and 10 dropped, now
  277/277 origin-preserved (`docs/origin.json`,
  `scripts/origin_benchmark.py`).
- `Package.key` now includes origin, so a workspace copy and a registry
  release with the same name/version stay distinct.

## 1.0.0 — 2026-12-15

Initial release: five-ecosystem lockfile inventory, OSV.dev matching,
explainable risk scores, policy gate with expiring allowlist, SARIF,
HTML and CycloneDX SBOM reports, GitHub Action.
