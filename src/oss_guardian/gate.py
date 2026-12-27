"""Policy-weakening gate (1.3.0): baseline policy vs candidate policy.

`scan` cannot see a *policy* regression: raising `fail_on_severity`
from high to never, lifting the risk ceiling, dropping the pin check,
removing a denied license category, or adding an allowlist exception
flips the same finding from FAIL to PASS while scan still exits 0
(measured on 1.2.0, where `gate` was an invalid choice). The gate
compares two policy files dimension by dimension and fails by name
when the candidate protects less than the baseline. Strengthening is
always allowed. No scan and no network: this is policy vs policy.
"""

from __future__ import annotations

from datetime import date

from .risk import Policy

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3,
                  "never": 4}


def _allowlist_by_id(policy: Policy) -> dict[str, dict]:
    return {entry["id"].strip(): entry for entry in policy.allowlist}


def compare_policies(base: Policy, cand: Policy, *,
                     allow_protective_change: bool = False) -> dict:
    """Return {passed, violations, warnings, strengthenings}.

    Both policies are validated first (strict contract, 1.2.0), so an
    invalid policy raises ValueError naming the field instead of being
    compared as if it meant something.
    """
    base.validate()
    cand.validate()
    violations: list[str] = []
    strengthenings: list[str] = []

    if _SEVERITY_RANK[cand.fail_on_severity] > \
            _SEVERITY_RANK[base.fail_on_severity]:
        violations.append(
            f"fail_on_severity weakened: {base.fail_on_severity} -> "
            f"{cand.fail_on_severity} (fewer severities fail CI)")
    elif cand.fail_on_severity != base.fail_on_severity:
        strengthenings.append(
            f"fail_on_severity strengthened: {base.fail_on_severity} -> "
            f"{cand.fail_on_severity}")

    if cand.max_risk_score > base.max_risk_score:
        violations.append(
            f"max_risk_score weakened: {base.max_risk_score} -> "
            f"{cand.max_risk_score} (higher risk now passes)")
    elif cand.max_risk_score < base.max_risk_score:
        strengthenings.append(
            f"max_risk_score strengthened: {base.max_risk_score} -> "
            f"{cand.max_risk_score}")

    for name in ("require_pinned", "deny_non_registry"):
        before, after = getattr(base, name), getattr(cand, name)
        if before and not after:
            violations.append(f"{name} weakened: true -> false "
                              f"(check dropped)")
        elif after and not before:
            strengthenings.append(f"{name} strengthened: false -> true")

    for name in ("deny_licenses", "deny_license_categories"):
        before = {item.strip().lower() for item in getattr(base, name)}
        after = {item.strip().lower() for item in getattr(cand, name)}
        for removed in sorted(before - after):
            violations.append(f"{name} weakened: '{removed}' no longer "
                              f"denied")
        for added in sorted(after - before):
            strengthenings.append(f"{name} strengthened: '{added}' now "
                                  f"denied")

    base_allow = _allowlist_by_id(base)
    cand_allow = _allowlist_by_id(cand)
    for vuln_id in sorted(set(cand_allow) - set(base_allow)):
        entry = cand_allow[vuln_id]
        violations.append(
            f"allowlist weakened: exception added for {vuln_id} "
            f"(expires {entry['expires'].strip()})")
    for vuln_id in sorted(set(base_allow) & set(cand_allow)):
        before = date.fromisoformat(base_allow[vuln_id]["expires"].strip())
        after = date.fromisoformat(cand_allow[vuln_id]["expires"].strip())
        if after > before:
            violations.append(
                f"allowlist weakened: {vuln_id} expiry extended "
                f"{before.isoformat()} -> {after.isoformat()}")
        elif after < before:
            strengthenings.append(
                f"allowlist strengthened: {vuln_id} expiry shortened "
                f"{before.isoformat()} -> {after.isoformat()}")
    for vuln_id in sorted(set(base_allow) - set(cand_allow)):
        strengthenings.append(
            f"allowlist strengthened: exception for {vuln_id} removed")

    warnings: list[str] = []
    if violations and allow_protective_change:
        warnings = [f"protective change allowed by operator: {item}"
                    for item in violations]
        violations = []
    return {"passed": not violations, "violations": violations,
            "warnings": warnings, "strengthenings": strengthenings}
