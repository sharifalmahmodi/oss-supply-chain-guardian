"""Optional license enrichment from public registries (PyPI / npm).

Off by default: a scan should not surprise anyone with extra network calls.
When enabled, only the package name is sent, results are cached, and any
failure leaves the license as "unknown" instead of failing the scan.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import quote

from .models import Package
from .osv import USER_AGENT, DiskCache


def _get_json(url: str, timeout: float) -> dict | None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


def fetch_license(pkg: Package, cache: DiskCache, timeout: float = 15.0) -> str | None:
    if pkg.license:
        return pkg.license
    key = f"license:{pkg.ecosystem}:{pkg.name}@{pkg.version or 'latest'}"
    cached = cache.get(key)
    if cached is not None:
        return cached.get("license")
    license_text: str | None = None
    if pkg.ecosystem == "pypi":
        version = f"/{quote(pkg.version)}" if pkg.version else ""
        data = _get_json(f"https://pypi.org/pypi/{quote(pkg.name)}{version}/json", timeout)
        if data:
            info = data.get("info") or {}
            license_text = info.get("license") or None
            if not license_text:
                for classifier in info.get("classifiers") or []:
                    if classifier.startswith("License ::"):
                        license_text = classifier.rsplit("::", 1)[-1].strip()
                        break
    elif pkg.ecosystem == "npm":
        data = _get_json(f"https://registry.npmjs.org/{quote(pkg.name, safe='@')}", timeout)
        if data:
            license_text = data.get("license")
            if isinstance(license_text, dict):
                license_text = license_text.get("type")
    if license_text:
        license_text = str(license_text).strip()[:200] or None
    cache.put(key, {"license": license_text})
    return license_text


def enrich_licenses(packages: list[Package], cache: DiskCache) -> int:
    """Fill missing licenses in place; returns how many were resolved."""
    resolved = 0
    for pkg in packages:
        if pkg.license or not pkg.is_registry or pkg.ecosystem not in ("pypi", "npm"):
            continue
        found = fetch_license(pkg, cache)
        if found:
            pkg.license = found
            resolved += 1
    return resolved
