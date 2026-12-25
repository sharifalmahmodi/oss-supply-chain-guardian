"""Policy-contract benchmark: legacy 1.1.0 semantics vs the strict 1.2.0 gate.

A fixed grid of policy documents (valid controls + one-field-invalid
variants) is loaded and evaluated against one critical-CVE finding (plus
unpinned / git-origin variants where the field needs them) at a fixed date,
and at 2035 for the no-expiry allowlist case.

The legacy column is a labelled reproduction of the 1.1.0 code paths
(`Policy.from_file` / `validate` / `_allowlisted` / `evaluate` as shipped);
it was verified row-for-row against the unmodified 1.1.0 package before the
fix landed. The fixed column imports the current package.

Writes docs/policy-contract.json and prints a summary table.
Run: PYTHONPATH=src python3 scripts/policy_contract_benchmark.py
"""
from __future__ import annotations

import json
import sys
import tempfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from oss_guardian.models import SEVERITY_ORDER, Finding, Package, Vulnerability  # noqa: E402
from oss_guardian.risk import Policy, score_finding  # noqa: E402

TODAY = date(2026, 12, 26)
FAR = date(2035, 1, 1)


def finding(kind: str = "pinned") -> Finding:
    if kind == "unpinned":
        return score_finding(Finding(
            Package("pypi", "demo", None, license="GPL-3.0"), []))
    if kind == "git":
        return score_finding(Finding(Package(
            "pypi", "demo", "1.0", license="GPL-3.0", origin="git",
            origin_ref="https://example.invalid/demo.git"), []))
    pkg = Package("pypi", "demo", "1.0", license="GPL-3.0")
    vuln = Vulnerability(id="CVE-2026-0001", severity_label="critical",
                         cvss_score=9.8, fixed_versions=["1.1"])
    return score_finding(Finding(pkg, [vuln]))


CASES = [
    ("valid_default", {}, TODAY, "pinned"),
    ("valid_full", {"fail_on_severity": "high", "max_risk_score": 90,
                    "require_pinned": True, "deny_non_registry": False,
                    "deny_licenses": ["AGPL"],
                    "deny_license_categories": ["copyleft"],
                    "allowlist": [{"id": "CVE-2026-0001", "reason": "tracked #42",
                                   "expires": "2027-03-01"}]}, TODAY, "pinned"),
    ("valid_allowlist_expired", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "tracked",
         "expires": "2026-01-01"}]}, TODAY, "pinned"),
    ("allowlist_no_expires", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "tracked"}]}, TODAY, "pinned"),
    ("allowlist_no_expires_far_future", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "tracked"}]}, FAR, "pinned"),
    ("allowlist_no_reason", {"allowlist": [
        {"id": "CVE-2026-0001", "expires": "2027-03-01"}]}, TODAY, "pinned"),
    ("allowlist_empty_reason", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "  ",
         "expires": "2027-03-01"}]}, TODAY, "pinned"),
    ("allowlist_bad_expires", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "x", "expires": "soon"}]}, TODAY, "pinned"),
    ("allowlist_missing_id", {"allowlist": [
        {"reason": "x", "expires": "2027-03-01"}]}, TODAY, "pinned"),
    ("allowlist_entry_string", {"allowlist": ["CVE-2026-0001"]}, TODAY, "pinned"),
    ("allowlist_dict_not_list", {"allowlist": {"id": "CVE-2026-0001"}},
     TODAY, "pinned"),
    ("allowlist_extra_key", {"allowlist": [
        {"id": "CVE-2026-0001", "reason": "x", "expires": "2027-03-01",
         "expire": "2020-01-01"}]}, TODAY, "pinned"),
    ("deny_licenses_string", {"fail_on_severity": "never",
                              "deny_licenses": "GPL"}, TODAY, "pinned"),
    ("deny_licenses_empty_string", {"fail_on_severity": "never",
                                    "deny_licenses": [""]}, TODAY, "pinned"),
    ("deny_licenses_number", {"deny_licenses": [123]}, TODAY, "pinned"),
    ("deny_categories_string", {"fail_on_severity": "never",
                                "deny_license_categories": "copyleft"},
     TODAY, "pinned"),
    ("deny_categories_typo", {"fail_on_severity": "never",
                              "deny_license_categories": ["copy-left"]},
     TODAY, "pinned"),
    ("require_pinned_string_false", {"fail_on_severity": "never",
                                     "require_pinned": "false"},
     TODAY, "unpinned"),
    ("deny_non_registry_string_false", {"fail_on_severity": "never",
                                        "deny_non_registry": "false"},
     TODAY, "git"),
    ("max_risk_string", {"max_risk_score": "90"}, TODAY, "pinned"),
    ("max_risk_float", {"max_risk_score": 90.5}, TODAY, "pinned"),
    ("max_risk_bool", {"max_risk_score": True}, TODAY, "pinned"),
    ("max_risk_null", {"max_risk_score": None}, TODAY, "pinned"),
    ("fail_on_unknown", {"fail_on_severity": "unknown"}, TODAY, "pinned"),
    ("fail_on_capitalised", {"fail_on_severity": "High"}, TODAY, "pinned"),
    ("top_level_list", [], TODAY, "pinned"),
    ("top_level_string", "high", TODAY, "pinned"),
]
VALID = {"valid_default", "valid_full", "valid_allowlist_expired"}


# --- labelled reproduction of the shipped 1.1.0 policy paths -------------- #
class LegacyPolicy:
    def __init__(self, **kw):
        self.fail_on_severity = kw.get("fail_on_severity", "high")
        self.max_risk_score = kw.get("max_risk_score", 100)
        self.require_pinned = kw.get("require_pinned", False)
        self.deny_non_registry = kw.get("deny_non_registry", False)
        self.deny_licenses = kw.get("deny_licenses", [])
        self.deny_license_categories = kw.get("deny_license_categories", [])
        self.allowlist = kw.get("allowlist", [])

    @classmethod
    def from_doc(cls, data):
        known = {"fail_on_severity", "max_risk_score", "require_pinned",
                 "deny_non_registry", "deny_licenses",
                 "deny_license_categories", "allowlist"}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown policy keys {sorted(unknown)}")
        policy = cls(**data)
        if policy.fail_on_severity not in (*SEVERITY_ORDER, "never"):
            raise ValueError("fail_on_severity must be one of ... or 'never'")
        if not 0 <= policy.max_risk_score <= 100:
            raise ValueError("max_risk_score must be between 0 and 100")
        return policy

    def _allowlisted(self, vuln_ids, today):
        for entry in self.allowlist:
            if entry.get("id") not in vuln_ids:
                continue
            expires = entry.get("expires")
            if expires:
                try:
                    if date.fromisoformat(str(expires)) < today:
                        continue
                except ValueError:
                    continue
            return True
        return False

    def evaluate(self, findings, today):
        violations = []
        threshold = SEVERITY_ORDER.get(self.fail_on_severity, 99)
        for f in findings:
            pkg = f.package
            label = f"{pkg.name}@{pkg.version or 'unpinned'}"
            for vuln in f.vulnerabilities:
                if SEVERITY_ORDER[vuln.severity_label] >= threshold:
                    ids = {vuln.id, *vuln.aliases, *vuln.cve_ids}
                    if self._allowlisted(ids, today):
                        continue
                    violations.append(f"{label}: {vuln.display_id} is "
                                      f"{vuln.severity_label}")
            if f.risk_score > self.max_risk_score:
                violations.append(f"{label}: risk score {f.risk_score} "
                                  f"> policy max {self.max_risk_score}")
            if self.require_pinned and pkg.version is None:
                violations.append(f"{label}: version is not pinned")
            if self.deny_non_registry and not pkg.is_registry:
                violations.append(f"{label}: non-registry origin denied")
            license_text = (pkg.license or "").lower()
            for denied in self.deny_licenses:
                if denied.lower() in license_text:
                    violations.append(f"{label}: license matches '{denied}'")
            if f.license_category in self.deny_license_categories:
                violations.append(f"{label}: license category denied")
        return (not violations), violations


def run_legacy(doc, today, kind):
    try:
        policy = LegacyPolicy.from_doc(doc)
    except ValueError as exc:
        return {"outcome": "refused_named", "detail": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"outcome": "unnamed_crash_load",
                "detail": f"{type(exc).__name__}: {exc}"}
    try:
        passed, violations = policy.evaluate([finding(kind)], today)
    except Exception as exc:  # noqa: BLE001
        return {"outcome": "unnamed_crash_evaluate",
                "detail": f"{type(exc).__name__}: {exc}"}
    return {"outcome": "accepted", "passed": passed,
            "violations": len(violations)}


def run_fixed(doc, today, kind):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        try:
            policy = Policy.from_file(path)
            passed, violations = policy.evaluate([finding(kind)], today=today)
        except ValueError as exc:
            return {"outcome": "refused_named", "detail": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"outcome": "unnamed_crash",
                    "detail": f"{type(exc).__name__}: {exc}"}
    return {"outcome": "accepted", "passed": passed,
            "violations": len(violations)}


def main() -> int:
    rows = []
    for name, doc, today, kind in CASES:
        rows.append({"case": name, "valid_control": name in VALID,
                     "legacy_1_1_0": run_legacy(doc, today, kind),
                     "fixed_1_2_0": run_fixed(doc, today, kind)})
    invalid = [r for r in rows if not r["valid_control"]]
    summary = {
        "grid_cases": len(rows),
        "valid_controls": len(rows) - len(invalid),
        "valid_controls_unchanged": all(
            r["legacy_1_1_0"].get("passed") == r["fixed_1_2_0"].get("passed")
            and r["legacy_1_1_0"].get("violations")
            == r["fixed_1_2_0"].get("violations")
            for r in rows if r["valid_control"]),
        "legacy_invalid_accepted_or_unnamed_crash": sum(
            1 for r in invalid
            if r["legacy_1_1_0"]["outcome"] != "refused_named"),
        "legacy_unnamed_crashes": sum(
            1 for r in invalid
            if r["legacy_1_1_0"]["outcome"].startswith("unnamed_crash")),
        "fixed_invalid_refused_by_name": sum(
            1 for r in invalid
            if r["fixed_1_2_0"]["outcome"] == "refused_named"),
        "invalid_cases": len(invalid),
    }
    out = {"measured_on": "2026-12-26",
           "note": "legacy column is a labelled reproduction of shipped "
                   "1.1.0 policy paths, verified against the unmodified "
                   "package before the fix; fixed column imports current code",
           "summary": summary, "rows": rows}
    dest = Path(__file__).resolve().parent.parent / "docs" / "policy-contract.json"
    dest.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    for r in rows:
        leg, fix = r["legacy_1_1_0"], r["fixed_1_2_0"]
        print(f"{r['case']:36} legacy={leg['outcome']:24} "
              f"passed={leg.get('passed')} v={leg.get('violations')}  "
              f"fixed={fix['outcome']:24} passed={fix.get('passed')} "
              f"v={fix.get('violations')}")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
