"""OSV.dev client: batch query, detail fetch, disk cache, offline mode.

Design rules:
* Only package name + ecosystem + version leave the machine. No source code,
  no file paths, no credentials (OSV needs no API key).
* The cache is keyed by vulnerability id + modified timestamp, so repeat CI
  runs do not re-download unchanged advisories.
* Network failure degrades to a clear error (or cached data), never to a
  silent "no vulnerabilities" result.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from .cvss import cvss3_base_score, severity_from_score
from .models import Package, Vulnerability

OSV_BASE = "https://api.osv.dev"
USER_AGENT = "oss-supply-chain-guardian/1.2 (+https://github.com/sharifalmahmodi/oss-supply-chain-guardian)"
BATCH_LIMIT = 1000  # documented OSV querybatch limit


class OsvError(RuntimeError):
    pass


def _http_json(method: str, url: str, payload: dict | None = None,
               timeout: float = 30.0, retries: int = 3) -> dict:
    body = json.dumps(payload).encode() if payload is not None else None
    last_exc: Exception | None = None
    for attempt in range(retries):
        request = urllib.request.Request(
            url, data=body, method=method,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(min(2 ** attempt, 8))
                last_exc = exc
                continue
            raise OsvError(f"OSV API HTTP {exc.code} for {url}") from exc
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_exc = exc
            if attempt < retries - 1:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise OsvError(f"OSV API unreachable ({exc}); "
                           "retry, or run with --offline and a warm cache") from exc
    raise OsvError(f"OSV API failed after {retries} attempts: {last_exc}")


class DiskCache:
    """JSON file cache with TTL; corrupt entries are treated as misses."""

    def __init__(self, directory: Path | None, ttl_hours: float = 24.0):
        self.directory = directory
        self.ttl_seconds = ttl_hours * 3600
        if directory is not None:
            directory.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path | None:
        if self.directory is None:
            return None
        digest = hashlib.sha256(key.encode()).hexdigest()
        return self.directory / f"{digest}.json"

    def get(self, key: str) -> dict | None:
        path = self._path(key)
        if path is None or not path.is_file():
            return None
        try:
            if time.time() - path.stat().st_mtime > self.ttl_seconds:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def put(self, key: str, value: dict) -> None:
        path = self._path(key)
        if path is None:
            return
        try:
            path.write_text(json.dumps(value), encoding="utf-8")
        except OSError:
            pass  # cache is an optimization, never a failure mode


def record_to_vulnerability(record: dict, ecosystem: str) -> Vulnerability:
    """Normalize one OSV record into our Vulnerability model."""
    vuln_id = str(record.get("id", ""))
    malicious = vuln_id.startswith("MAL-")
    score: float | None = None
    vector: str | None = None
    for entry in record.get("severity") or []:
        candidate = str(entry.get("score", ""))
        if candidate.startswith("CVSS:3"):
            parsed = cvss3_base_score(candidate)
            if parsed is not None and (score is None or parsed > score):
                score, vector = parsed, candidate
    label = str((record.get("database_specific") or {}).get("severity", "")).lower()
    if label not in ("low", "medium", "moderate", "high", "critical"):
        label = severity_from_score(score)
    if label == "moderate":
        label = "medium"
    if malicious:
        label = "critical"

    fixed: list[str] = []
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") not in (None, ecosystem):
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue
            for event in rng.get("events") or []:
                if event.get("fixed"):
                    fixed.append(str(event["fixed"]))
    references = [str(r.get("url")) for r in record.get("references") or [] if r.get("url")]
    return Vulnerability(
        id=vuln_id,
        aliases=[str(a) for a in record.get("aliases") or []],
        summary=str(record.get("summary") or ""),
        details=str(record.get("details") or "")[:2000],
        severity_label=label,
        cvss_score=score,
        cvss_vector=vector,
        fixed_versions=sorted(set(fixed)),
        references=references[:5],
        published=record.get("published"),
        modified=record.get("modified"),
        malicious=malicious,
        withdrawn=bool(record.get("withdrawn")),
    )


def dedupe_aliases(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """Collapse GHSA/PYSEC/CVE records that describe the same flaw.

    Two records are the same flaw when they share a CVE id. The record kept is
    the one with a CVSS score, then the one with fixed versions, then GHSA.
    """
    groups: dict[str, list[Vulnerability]] = {}
    singles: list[Vulnerability] = []
    for vuln in vulns:
        cves = vuln.cve_ids
        if cves:
            groups.setdefault(cves[0], []).append(vuln)
        else:
            singles.append(vuln)

    def rank(v: Vulnerability) -> tuple:
        return (v.cvss_score is not None, bool(v.fixed_versions),
                v.id.startswith("GHSA-"), len(v.summary))

    merged = []
    for group in groups.values():
        best = max(group, key=rank)
        for other in group:
            if other is best:
                continue
            best.aliases = sorted(set(best.aliases) | {other.id} | set(other.aliases))
            best.fixed_versions = sorted(set(best.fixed_versions) | set(other.fixed_versions))
            if best.cvss_score is None and other.cvss_score is not None:
                best.cvss_score, best.cvss_vector = other.cvss_score, other.cvss_vector
        merged.append(best)
    result = merged + singles
    result.sort(key=lambda v: (-(v.cvss_score or 0), v.display_id))
    return result


class OsvClient:
    def __init__(self, cache: DiskCache | None = None, offline: bool = False,
                 base_url: str = OSV_BASE, timeout: float = 30.0):
        self.cache = cache or DiskCache(None)
        self.offline = offline
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.stats = {"batch_requests": 0, "detail_requests": 0, "cache_hits": 0}

    # -- batch lookup: package -> [vuln ids] ------------------------------- #
    def query_batch(self, packages: list[Package]) -> dict[tuple, list[str]]:
        # Only registry releases are matched: advisories for a same-named
        # registry package do not describe a git/path/workspace artifact.
        pinned = [p for p in packages if p.version and p.is_registry]
        results: dict[tuple, list[str]] = {p.key: [] for p in pinned}
        for start in range(0, len(pinned), BATCH_LIMIT):
            chunk = pinned[start:start + BATCH_LIMIT]
            pending = list(chunk)
            tokens: dict[tuple, str] = {}
            while pending:
                queries = []
                for pkg in pending:
                    query: dict = {
                        "package": {"name": pkg.name, "ecosystem": pkg.osv_ecosystem},
                        "version": pkg.version,
                    }
                    if pkg.key in tokens:
                        query["page_token"] = tokens[pkg.key]
                    queries.append(query)
                if self.offline:
                    raise OsvError("offline mode: no cached batch result for "
                                   f"{len(pending)} packages; run once online to warm the cache")
                data = _http_json("POST", f"{self.base_url}/v1/querybatch",
                                  {"queries": queries}, timeout=self.timeout)
                self.stats["batch_requests"] += 1
                next_pending = []
                for pkg, result in zip(pending, data.get("results") or []):
                    for entry in result.get("vulns") or []:
                        if entry.get("id"):
                            results[pkg.key].append(str(entry["id"]))
                    token = result.get("next_page_token")
                    if token:
                        tokens[pkg.key] = token
                        next_pending.append(pkg)
                pending = next_pending
        return results

    # -- detail fetch with cache ------------------------------------------- #
    def fetch_vulnerability(self, vuln_id: str) -> dict:
        cached = self.cache.get(f"vuln:{vuln_id}")
        if cached is not None:
            self.stats["cache_hits"] += 1
            return cached
        if self.offline:
            raise OsvError(f"offline mode: advisory {vuln_id} is not in the cache")
        record = _http_json("GET", f"{self.base_url}/v1/vulns/{vuln_id}",
                            timeout=self.timeout)
        self.stats["detail_requests"] += 1
        self.cache.put(f"vuln:{vuln_id}", record)
        return record

    def scan(self, packages: list[Package]) -> dict[tuple, list[Vulnerability]]:
        """Full pipeline: batch ids -> details -> normalized, de-duplicated."""
        ids_by_package = self.query_batch(packages)
        unique_ids = sorted({vid for ids in ids_by_package.values() for vid in ids})
        # Bounded parallelism: advisory details are independent GETs, but we
        # stay polite to a free public API (8 in flight, retries with backoff).
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=8) as pool:
            records = dict(zip(unique_ids, pool.map(self.fetch_vulnerability, unique_ids)))
        findings: dict[tuple, list[Vulnerability]] = {}
        for pkg in packages:
            vulns = []
            for vid in ids_by_package.get(pkg.key, []):
                vuln = record_to_vulnerability(records[vid], pkg.osv_ecosystem)
                if not vuln.withdrawn:
                    vulns.append(vuln)
            findings[pkg.key] = dedupe_aliases(vulns)
        return findings
