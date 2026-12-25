"""Explainable risk scoring, license classification and CI policy.

The score is deliberately *not* a black box: every point is produced by a
named rule and returned in ``risk_reasons`` so a reviewer can argue with it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .models import SEVERITY_ORDER, Finding

# --------------------------------------------------------------------------- #
# Licenses
# --------------------------------------------------------------------------- #

_PERMISSIVE = ("mit", "apache", "bsd", "isc", "zlib", "unlicense", "cc0",
               "python software foundation", "psf", "boost", "mpl-2", "mozilla public")
_WEAK_COPYLEFT = ("lgpl", "epl", "eclipse public", "cddl", "mpl-1", "artistic")
_STRONG_COPYLEFT = ("gpl", "agpl", "gnu general public", "gnu affero")


def classify_license(license_text: str | None) -> str:
    if not license_text:
        return "unknown"
    text = license_text.lower()
    # Check strong copyleft before permissive substrings ("GPL" contains no
    # permissive token, but "LGPL" must not be read as plain GPL).
    if any(token in text for token in ("agpl", "gnu affero")):
        return "copyleft"
    if "lgpl" in text or "lesser general" in text:
        return "weak-copyleft"
    if any(token in text for token in _STRONG_COPYLEFT):
        return "copyleft"
    if any(token in text for token in _WEAK_COPYLEFT):
        return "weak-copyleft"
    if any(token in text for token in _PERMISSIVE):
        return "permissive"
    return "unknown"


# --------------------------------------------------------------------------- #
# Risk score
# --------------------------------------------------------------------------- #

_SEVERITY_POINTS = {"critical": 55, "high": 40, "medium": 22, "low": 8, "unknown": 12}


def score_finding(finding: Finding) -> Finding:
    pkg = finding.package
    score = 0
    reasons: list[str] = []

    if finding.vulnerabilities:
        worst = finding.max_severity
        points = _SEVERITY_POINTS[worst]
        score += points
        reasons.append(f"+{points} worst known vulnerability is {worst} "
                       f"({len(finding.vulnerabilities)} advisories)")
        extra = min(15, 3 * (len(finding.vulnerabilities) - 1))
        if extra:
            score += extra
            reasons.append(f"+{extra} multiple advisories on the same package")
        if any(v.malicious for v in finding.vulnerabilities):
            score += 45
            reasons.append("+45 package version is reported MALICIOUS (MAL- advisory)")
        if not any(v.fixed_versions for v in finding.vulnerabilities):
            score += 8
            reasons.append("+8 no fixed version published yet")
    if not pkg.is_registry:
        score += 15
        ref = f": {pkg.origin_ref}" if pkg.origin_ref else ""
        reasons.append(f"+15 non-registry origin ({pkg.origin}{ref}); registry "
                       "advisories do not describe this artifact")
    elif pkg.version is None:
        score += 18
        reasons.append("+18 version is not pinned; what installs tomorrow is unknown")
    if pkg.is_registry and not pkg.integrity and pkg.ecosystem in ("npm", "crates", "pypi"):
        score += 4
        reasons.append("+4 no integrity hash recorded in the manifest")
    if pkg.direct and finding.vulnerabilities:
        score += 5
        reasons.append("+5 direct dependency (your code imports the risk surface)")

    finding.license_category = classify_license(pkg.license)
    if finding.license_category == "copyleft":
        score += 10
        reasons.append(f"+10 strong copyleft license ({pkg.license})")
    elif finding.license_category == "unknown" and pkg.license:
        score += 3
        reasons.append(f"+3 unrecognized license text ({pkg.license})")

    finding.risk_score = max(0, min(100, score))
    finding.risk_reasons = reasons or ["no known vulnerability or policy risk signals"]
    return finding


def risk_band(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    if score > 0:
        return "low"
    return "clean"


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #

LICENSE_CATEGORIES = ("permissive", "weak-copyleft", "copyleft", "unknown")
FAIL_ON_VALUES = ("low", "medium", "high", "critical", "never")


@dataclass
class Policy:
    fail_on_severity: str = "high"        # low|medium|high|critical|never
    max_risk_score: int = 100             # fail if any package exceeds this
    require_pinned: bool = False
    deny_non_registry: bool = False  # fail on git/path/workspace/replaced origins
    deny_licenses: list[str] = field(default_factory=list)   # substrings, case-insensitive
    deny_license_categories: list[str] = field(default_factory=list)
    # [{"id": "CVE-...", "reason": "...", "expires": "2027-01-01"}]
    # All three fields are required: an exception without a reason or an
    # expiry date is refused, never silently permanent.
    allowlist: list[dict] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"{path}: cannot read policy ({exc})") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{path}: policy must be a JSON object, "
                             f"got {type(data).__name__}")
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"{path}: unknown policy keys {sorted(unknown)}; "
                             f"valid keys are {sorted(known)}")
        policy = cls(**data)
        try:
            policy.validate()
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        return policy

    def validate(self) -> None:
        """Strict contract: absent = documented default, present-but-invalid
        is refused by field name. Nothing is coerced by truthiness or
        iteration, because a coerced policy silently widens or narrows the
        gate the author wrote."""
        if self.fail_on_severity not in FAIL_ON_VALUES:
            raise ValueError(f"fail_on_severity must be one of "
                             f"{list(FAIL_ON_VALUES)}, got {self.fail_on_severity!r}")
        if isinstance(self.max_risk_score, bool) or \
                not isinstance(self.max_risk_score, int) or \
                not 0 <= self.max_risk_score <= 100:
            raise ValueError("max_risk_score must be an integer between 0 and "
                             f"100, got {self.max_risk_score!r}")
        for name in ("require_pinned", "deny_non_registry"):
            value = getattr(self, name)
            if not isinstance(value, bool):
                raise ValueError(f"{name} must be true or false, got {value!r}")
        for name in ("deny_licenses", "deny_license_categories"):
            value = getattr(self, name)
            if not isinstance(value, list) or any(
                    not isinstance(item, str) or not item.strip()
                    for item in value):
                raise ValueError(f"{name} must be a list of non-empty strings, "
                                 f"got {value!r}")
        bad_categories = [c for c in self.deny_license_categories
                          if c not in LICENSE_CATEGORIES]
        if bad_categories:
            raise ValueError("deny_license_categories entries must be one of "
                             f"{list(LICENSE_CATEGORIES)}, got {bad_categories!r} "
                             "(a typo here would silently deny nothing)")
        if not isinstance(self.allowlist, list):
            raise ValueError(f"allowlist must be a list of objects, "
                             f"got {self.allowlist!r}")
        for index, entry in enumerate(self.allowlist):
            where = f"allowlist[{index}]"
            if not isinstance(entry, dict):
                raise ValueError(f"{where} must be an object with id, reason "
                                 f"and expires, got {entry!r}")
            unknown = set(entry) - {"id", "reason", "expires"}
            if unknown:
                raise ValueError(f"{where} has unknown keys {sorted(unknown)}; "
                                 "valid keys are ['expires', 'id', 'reason']")
            for key in ("id", "reason", "expires"):
                value = entry.get(key)
                if not isinstance(value, str) or not value.strip():
                    raise ValueError(f"{where}.{key} is required and must be a "
                                     f"non-empty string, got {value!r}")
            try:
                date.fromisoformat(entry["expires"].strip())
            except ValueError:
                raise ValueError(f"{where}.expires must be an ISO date "
                                 f"(YYYY-MM-DD), got {entry['expires']!r}") from None

    def _allowlisted(self, vuln_ids: set[str], today: date) -> bool:
        # validate() has already guaranteed id/reason/expires on every entry,
        # so an exception can never be permanent or undocumented.
        for entry in self.allowlist:
            if entry["id"].strip() not in vuln_ids:
                continue
            if date.fromisoformat(entry["expires"].strip()) < today:
                continue  # expired exceptions stop protecting you
            return True
        return False

    def evaluate(self, findings: list[Finding],
                 today: date | None = None) -> tuple[bool, list[str]]:
        """Return (passed, human-readable violations)."""
        self.validate()
        today = today or date.today()
        violations: list[str] = []
        threshold = SEVERITY_ORDER.get(self.fail_on_severity, 99)
        for finding in findings:
            pkg = finding.package
            label = f"{pkg.name}@{pkg.version or 'unpinned'}"
            for vuln in finding.vulnerabilities:
                if SEVERITY_ORDER[vuln.severity_label] >= threshold:
                    ids = {vuln.id, *vuln.aliases, *vuln.cve_ids}
                    if self._allowlisted(ids, today):
                        continue
                    violations.append(
                        f"{label}: {vuln.display_id} is {vuln.severity_label} "
                        f"(policy fails on >= {self.fail_on_severity})")
            if finding.risk_score > self.max_risk_score:
                violations.append(f"{label}: risk score {finding.risk_score} "
                                  f"> policy max {self.max_risk_score}")
            if self.require_pinned and pkg.version is None:
                violations.append(f"{label}: version is not pinned (policy requires pins)")
            if self.deny_non_registry and not pkg.is_registry:
                violations.append(
                    f"{label}: non-registry origin ({pkg.origin}"
                    f"{': ' + pkg.origin_ref if pkg.origin_ref else ''}) "
                    "denied by policy")
            license_text = (pkg.license or "").lower()
            for denied in self.deny_licenses:
                if denied.lower() in license_text:
                    violations.append(f"{label}: license '{pkg.license}' matches "
                                      f"denied pattern '{denied}'")
            if finding.license_category in self.deny_license_categories:
                violations.append(f"{label}: license category "
                                  f"'{finding.license_category}' is denied by policy")
        return (not violations), violations


_VERSION_PARTS = re.compile(r"\d+|[a-zA-Z]+")


def version_key(version: str) -> tuple:
    """Loose version ordering for 'upgrade to at least X' suggestions."""
    parts = []
    for token in _VERSION_PARTS.findall(version):
        parts.append((0, int(token), "") if token.isdigit() else (1, 0, token.lower()))
    return tuple(parts)


def recommended_upgrade(finding: Finding) -> str | None:
    fixed = [v for vuln in finding.vulnerabilities for v in vuln.fixed_versions]
    if not fixed:
        return None
    return max(fixed, key=version_key)
