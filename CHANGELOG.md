# Changelog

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
