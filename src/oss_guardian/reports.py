"""Report renderers: terminal, JSON, HTML, SARIF 2.1.0, CycloneDX SBOM.

The HTML report is a single self-contained file (inline CSS, no scripts, no
external requests) so it can be attached to a CI run or emailed safely.
All interpolated values are HTML-escaped: package metadata is untrusted input.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone

from .models import Finding
from .risk import recommended_upgrade, risk_band

TOOL_NAME = "oss-supply-chain-guardian"
TOOL_VERSION = "1.1.0"
TOOL_URI = "https://github.com/sharifalmahmodi/oss-supply-chain-guardian"


def summarize(findings: list[Finding]) -> dict:
    severities = Counter()
    for finding in findings:
        for vuln in finding.vulnerabilities:
            severities[vuln.severity_label] += 1
    return {
        "packages_scanned": len(findings),
        "packages_with_vulnerabilities": sum(1 for f in findings if f.vulnerabilities),
        "total_advisories": sum(len(f.vulnerabilities) for f in findings),
        "malicious_packages": sum(
            1 for f in findings if any(v.malicious for v in f.vulnerabilities)),
        "unpinned_packages": sum(1 for f in findings if f.package.version is None),
        "non_registry_packages": sum(
            1 for f in findings if not f.package.is_registry),
        "advisories_by_severity": dict(sorted(severities.items())),
        "ecosystems": dict(sorted(Counter(f.package.ecosystem for f in findings).items())),
        "highest_risk_score": max((f.risk_score for f in findings), default=0),
    }


def build_report(findings: list[Finding], *, sources: list[str],
                 warnings: list[str], policy_passed: bool,
                 violations: list[str], osv_stats: dict) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_source": "OSV.dev (https://osv.dev) — public vulnerability database",
        "manifests": sources,
        "warnings": warnings,
        "summary": summarize(findings),
        "policy": {"passed": policy_passed, "violations": violations},
        "osv_requests": osv_stats,
        "findings": [
            {**f.to_dict(), "recommended_upgrade": recommended_upgrade(f),
             "risk_band": risk_band(f.risk_score)}
            for f in sorted(findings, key=lambda x: -x.risk_score)
        ],
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------- #
# Terminal
# --------------------------------------------------------------------------- #

def render_terminal(report: dict, *, color: bool = False) -> str:
    summary = report["summary"]
    lines = [
        f"OSS Supply Chain Guardian {TOOL_VERSION}",
        f"Manifests: {', '.join(report['manifests']) or '(none)'}",
        f"Packages scanned: {summary['packages_scanned']}  "
        f"with known vulnerabilities: {summary['packages_with_vulnerabilities']}  "
        f"advisories: {summary['total_advisories']}  "
        f"unpinned: {summary['unpinned_packages']}  "
        f"non-registry origin: {summary.get('non_registry_packages', 0)}",
        "",
    ]
    risky = [f for f in report["findings"] if f["risk_score"] > 0]
    if not risky:
        lines.append("No known vulnerabilities or policy risks found.")
    for finding in risky:
        pkg = finding["package"]
        lines.append(
            f"[{finding['risk_band'].upper():8}] {pkg['name']}@{pkg['version'] or 'unpinned'}"
            f" ({pkg['ecosystem']}"
            f"{'' if pkg.get('origin', 'registry') == 'registry' else ', origin: ' + pkg['origin']})"
            f"  risk {finding['risk_score']}/100")
        for vuln in finding["vulnerabilities"]:
            cvss = f" CVSS {vuln['cvss_score']}" if vuln["cvss_score"] is not None else ""
            fixed = (f"  fix: upgrade to {', '.join(vuln['fixed_versions'])}"
                     if vuln["fixed_versions"] else "  fix: none published")
            lines.append(f"    {vuln['cve_ids'][0] if vuln['cve_ids'] else vuln['id']}"
                         f" [{vuln['severity_label']}{cvss}] {vuln['summary'][:110]}{fixed}")
        if finding["recommended_upgrade"]:
            lines.append(f"    -> recommended upgrade: >= {finding['recommended_upgrade']}")
        for reason in finding["risk_reasons"]:
            lines.append(f"    why: {reason}")
    lines.append("")
    if report["policy"]["passed"]:
        lines.append("POLICY: PASS")
    else:
        lines.append(f"POLICY: FAIL ({len(report['policy']['violations'])} violations)")
        lines.extend(f"  - {v}" for v in report["policy"]["violations"])
    for warning in report["warnings"]:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_CSS = """
:root{--bg:#0f172a;--card:#ffffff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;
--crit:#b91c1c;--high:#ea580c;--med:#d97706;--low:#2563eb;--ok:#15803d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;
background:#f1f5f9;color:var(--ink)}
header{background:var(--bg);color:#fff;padding:28px 36px}
header h1{margin:0 0 6px;font-size:26px}header p{margin:0;color:#cbd5e1;font-size:14px}
main{max-width:1080px;margin:24px auto;padding:0 20px 48px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
.card .num{font-size:30px;font-weight:700}.card .lbl{color:var(--muted);font-size:13px}
.verdict{border-radius:12px;padding:16px 20px;font-weight:600;margin-bottom:20px}
.pass{background:#dcfce7;color:#14532d}.fail{background:#fee2e2;color:#7f1d1d}
section.pkg{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:18px 20px;margin-bottom:14px}
.pkg h2{margin:0 0 4px;font-size:18px}.pkg .meta{color:var(--muted);font-size:13px;margin-bottom:10px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;color:#fff;font-size:12px;
font-weight:700;vertical-align:middle}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}
.low{background:var(--low)}.clean{background:var(--ok)}.unknown{background:#475569}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}code{background:#f1f5f9;padding:1px 6px;border-radius:6px}
.why{color:var(--muted);font-size:13px;margin:10px 0 0;padding-left:18px}
.fix{color:var(--ok);font-weight:600}footer{color:var(--muted);font-size:13px;text-align:center}
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(report: dict) -> str:
    summary = report["summary"]
    verdict_class = "pass" if report["policy"]["passed"] else "fail"
    verdict_text = ("POLICY PASS — no violation of the configured gate."
                    if report["policy"]["passed"] else
                    f"POLICY FAIL — {len(report['policy']['violations'])} violation(s): "
                    + "; ".join(report["policy"]["violations"][:4]))
    cards = [
        (summary["packages_scanned"], "packages scanned"),
        (summary["packages_with_vulnerabilities"], "with known vulnerabilities"),
        (summary["total_advisories"], "advisories (de-duplicated)"),
        (summary["unpinned_packages"], "unpinned versions"),
        (summary.get("non_registry_packages", 0), "non-registry origin"),
        (summary["highest_risk_score"], "highest risk score / 100"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="num">{_esc(num)}</div>'
        f'<div class="lbl">{_esc(lbl)}</div></div>' for num, lbl in cards)

    sections = []
    for finding in report["findings"]:
        if finding["risk_score"] == 0 and not finding["vulnerabilities"]:
            continue
        pkg = finding["package"]
        rows = []
        for vuln in finding["vulnerabilities"]:
            ident = vuln["cve_ids"][0] if vuln["cve_ids"] else vuln["id"]
            cvss = f"{vuln['cvss_score']}" if vuln["cvss_score"] is not None else "—"
            fixed = (f'<span class="fix">upgrade to {_esc(", ".join(vuln["fixed_versions"]))}</span>'
                     if vuln["fixed_versions"] else "no fix published")
            rows.append(
                f"<tr><td><code>{_esc(ident)}</code></td>"
                f'<td><span class="badge {_esc(vuln["severity_label"])}">'
                f'{_esc(vuln["severity_label"])}</span></td>'
                f"<td>{_esc(cvss)}</td><td>{_esc(vuln['summary'])}</td><td>{fixed}</td></tr>")
        table = ("<table><tr><th>Advisory</th><th>Severity</th><th>CVSS</th>"
                 "<th>Summary</th><th>Remediation</th></tr>" + "".join(rows) + "</table>"
                 ) if rows else "<p>No known advisories; risk comes from policy signals below.</p>"
        why = "".join(f"<li>{_esc(reason)}</li>" for reason in finding["risk_reasons"])
        upgrade = (f'<p class="fix">Recommended upgrade: &gt;= '
                   f'{_esc(finding["recommended_upgrade"])}</p>'
                   if finding["recommended_upgrade"] else "")
        sections.append(
            f'<section class="pkg"><h2>{_esc(pkg["name"])}@{_esc(pkg["version"] or "unpinned")} '
            f'<span class="badge {_esc(finding["risk_band"])}">risk {_esc(finding["risk_score"])}/100</span></h2>'
            f'<div class="meta">{_esc(pkg["ecosystem"])} · '
            f'{"direct" if pkg["direct"] else "transitive"} · '
            f'license: {_esc(pkg["license"] or "unknown")} '
            f'({_esc(finding["license_category"])}) · origin: '
            f'{_esc(pkg.get("origin", "registry"))}'
            f'{(" (" + _esc(pkg["origin_ref"]) + ")") if pkg.get("origin_ref") else ""} · '
            f'<code>{_esc(pkg["purl"])}</code></div>'
            f"{table}{upgrade}<ul class=\"why\">{why}</ul></section>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OSS Supply Chain Guardian report</title><style>{_CSS}</style></head>
<body>
<header><h1>OSS Supply Chain Guardian</h1>
<p>Dependency risk report · data: OSV.dev · generated {_esc(report['generated_at'])} ·
manifests: {_esc(', '.join(report['manifests']))}</p></header>
<main>
<div class="cards">{cards_html}</div>
<div class="verdict {verdict_class}">{_esc(verdict_text)}</div>
{''.join(sections) or '<section class="pkg"><h2>All clear</h2><p>No known vulnerabilities or policy risks found.</p></section>'}
<footer>Generated by {TOOL_NAME} {TOOL_VERSION}. Vulnerability data: OSV.dev.
A clean report means no <em>known</em> advisories matched — not a guarantee of safety.</footer>
</main></body></html>
"""


# --------------------------------------------------------------------------- #
# SARIF + CycloneDX SBOM
# --------------------------------------------------------------------------- #

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "unknown": "warning"}


def render_sarif(report: dict) -> str:
    rules, results, seen = [], [], set()
    for finding in report["findings"]:
        pkg = finding["package"]
        for vuln in finding["vulnerabilities"]:
            rule_id = vuln["cve_ids"][0] if vuln["cve_ids"] else vuln["id"]
            if rule_id not in seen:
                seen.add(rule_id)
                rules.append({
                    "id": rule_id,
                    "name": rule_id.replace("-", ""),
                    "shortDescription": {"text": vuln["summary"] or rule_id},
                    "fullDescription": {"text": (vuln["details"] or vuln["summary"])[:1000]},
                    "helpUri": vuln["references"][0] if vuln["references"] else "https://osv.dev",
                    "properties": {"security-severity": str(vuln["cvss_score"] or 5.0),
                                   "tags": ["security", "supply-chain"]},
                })
            results.append({
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(vuln["severity_label"], "warning"),
                "message": {"text": f"{pkg['name']}@{pkg['version']} is affected by "
                                    f"{rule_id} ({vuln['severity_label']}): {vuln['summary']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": pkg["source_file"] or "manifest"}}}],
                "properties": {"purl": pkg["purl"], "risk_score": finding["risk_score"],
                               "fixed_versions": vuln["fixed_versions"]},
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION,
                                "informationUri": TOOL_URI, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_sbom(findings: list[Finding]) -> str:
    """CycloneDX 1.5 JSON SBOM of the scanned inventory."""
    components = []
    for finding in findings:
        pkg = finding.package
        component: dict = {
            "type": "library",
            "bom-ref": pkg.purl,
            "name": pkg.name,
            "purl": pkg.purl,
            "properties": [
                {"name": "oss-guardian:ecosystem", "value": pkg.ecosystem},
                {"name": "oss-guardian:direct", "value": str(pkg.direct).lower()},
                {"name": "oss-guardian:risk-score", "value": str(finding.risk_score)},
                {"name": "oss-guardian:origin", "value": pkg.origin},
            ],
        }
        if pkg.version:
            component["version"] = pkg.version
        if pkg.origin_ref:
            component["properties"].append(
                {"name": "oss-guardian:origin-ref", "value": pkg.origin_ref})
            if pkg.origin_ref.startswith(("http://", "https://", "git+")):
                component["externalReferences"] = [
                    {"type": "vcs" if pkg.origin in ("git", "editable") else "distribution",
                     "url": pkg.origin_ref}]
        if pkg.license:
            component["licenses"] = [{"license": {"name": pkg.license}}]
        if pkg.integrity and "-" in pkg.integrity:
            algo, _, digest = pkg.integrity.partition("-")
            component["hashes"] = [{"alg": algo.upper().replace("SHA", "SHA-"),
                                     "content": digest}]
        components.append(component)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "oss-supply-chain-guardian", "name": TOOL_NAME,
                       "version": TOOL_VERSION}],
        },
        "components": components,
    }
    return json.dumps(sbom, indent=2) + "\n"
