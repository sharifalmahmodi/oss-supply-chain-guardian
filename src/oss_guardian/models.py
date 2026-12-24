"""Core data models for oss-supply-chain-guardian.

Everything in this package is standard-library only, so the tool can run in
locked-down CI images without installing anything.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from urllib.parse import quote

# OSV ecosystem names are case-sensitive; these are the exact strings the
# OSV.dev API expects for the ecosystems we parse.
ECOSYSTEMS = {
    "pypi": "PyPI",
    "npm": "npm",
    "crates": "crates.io",
    "go": "Go",
    "rubygems": "RubyGems",
    "maven": "Maven",
}

# purl type per internal ecosystem key (https://github.com/package-url/purl-spec)
PURL_TYPES = {
    "pypi": "pypi",
    "npm": "npm",
    "crates": "cargo",
    "go": "golang",
    "rubygems": "gem",
    "maven": "maven",
}

SEVERITY_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize_name(ecosystem: str, name: str) -> str:
    """Canonical package name used for de-duplication and OSV queries."""
    name = name.strip()
    if ecosystem == "pypi":
        # PEP 503 normalization
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "npm":
        return name.lower()
    return name


ORIGINS = {"registry", "git", "path", "workspace", "link", "url", "file",
           "directory", "replaced", "editable", "patch", "portal"}


@dataclass
class Package:
    ecosystem: str  # internal key, e.g. "pypi"
    name: str
    version: str | None  # None when the manifest does not pin a version
    source_file: str = ""
    direct: bool = True
    pinned: bool = True
    license: str | None = None
    integrity: str | None = None
    # Where the artifact actually comes from. Anything other than
    # "registry" is a different artifact from the same-named registry
    # release, so registry advisories must not be matched against it.
    origin: str = "registry"
    origin_ref: str | None = None  # URL / path / replacement target

    def __post_init__(self) -> None:
        self.name = normalize_name(self.ecosystem, self.name)
        if self.version is not None:
            self.version = self.version.strip().lstrip("v=") or None
        self.pinned = self.version is not None and self.pinned
        if self.origin not in ORIGINS:
            self.origin = "url"
        if self.origin_ref is not None:
            self.origin_ref = str(self.origin_ref).strip() or None

    @property
    def is_registry(self) -> bool:
        return self.origin == "registry"

    @property
    def osv_ecosystem(self) -> str:
        return ECOSYSTEMS[self.ecosystem]

    @property
    def key(self) -> tuple[str, str, str | None, str]:
        # Origin is part of identity: a workspace copy and a registry
        # release with the same name/version are different artifacts.
        return (self.ecosystem, self.name, self.version, self.origin)

    @property
    def purl(self) -> str:
        ptype = PURL_TYPES[self.ecosystem]
        if self.ecosystem == "npm" and self.name.startswith("@"):
            namespace, _, rest = self.name.partition("/")
            path = f"{quote(namespace, safe='')}/{quote(rest, safe='')}"
        elif self.ecosystem == "go":
            path = "/".join(quote(part, safe="") for part in self.name.split("/"))
        else:
            path = quote(self.name, safe="")
        base = f"pkg:{ptype}/{path}"
        return f"{base}@{quote(self.version, safe='')}" if self.version else base

    def to_dict(self) -> dict:
        data = asdict(self)
        data["purl"] = self.purl
        return data


@dataclass
class Vulnerability:
    id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    severity_label: str = "unknown"  # low|medium|high|critical|unknown
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str | None = None
    modified: str | None = None
    malicious: bool = False
    withdrawn: bool = False

    @property
    def cve_ids(self) -> list[str]:
        ids = [self.id, *self.aliases]
        return sorted({i for i in ids if i.startswith("CVE-")})

    @property
    def display_id(self) -> str:
        cves = self.cve_ids
        return cves[0] if cves else self.id

    def to_dict(self) -> dict:
        data = asdict(self)
        data["cve_ids"] = self.cve_ids
        return data


@dataclass
class Finding:
    package: Package
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    risk_score: int = 0  # 0..100, explainable via risk_reasons
    risk_reasons: list[str] = field(default_factory=list)
    license_category: str = "unknown"  # permissive|copyleft|weak-copyleft|unknown

    @property
    def max_severity(self) -> str:
        if not self.vulnerabilities:
            return "unknown"
        return max(
            (v.severity_label for v in self.vulnerabilities),
            key=lambda s: SEVERITY_ORDER.get(s, 0),
        )

    def to_dict(self) -> dict:
        return {
            "package": self.package.to_dict(),
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "risk_score": self.risk_score,
            "risk_reasons": self.risk_reasons,
            "license_category": self.license_category,
            "max_severity": self.max_severity,
        }
