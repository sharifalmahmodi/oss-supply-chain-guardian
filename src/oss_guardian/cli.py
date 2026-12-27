"""Command-line interface.

Exit codes (stable, CI-friendly):
  0  policy passed
  1  policy violations found (scan) / candidate policy weaker than baseline (gate)
  2  usage / input error (no manifests, unreadable policy, ...)
  3  vulnerability data unavailable (network down, cold offline cache)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .licenses import enrich_licenses
from .models import Finding
from .osv import DiskCache, OsvClient, OsvError
from .parsers import collect_packages, discover_manifests
from .reports import (build_report, render_html, render_json, render_sarif,
                      render_sbom, render_terminal)
from .gate import compare_policies
from .risk import Policy, score_finding


def _default_cache_dir() -> Path:
    return Path.home() / ".cache" / "oss-supply-chain-guardian"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oss-guardian",
        description="Audit open-source dependencies against OSV.dev, score the "
                    "risk explainably, and gate CI with a policy file.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan manifests and report risk")
    scan.add_argument("path", nargs="?", default=".",
                      help="project directory or a single manifest file")
    scan.add_argument("--policy", type=Path, help="JSON policy file")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"],
                      help="override policy fail_on_severity")
    scan.add_argument("--require-pinned", action="store_true",
                      help="fail when any dependency version is not pinned")
    scan.add_argument("--deny-non-registry", action="store_true",
                      help="fail on git/path/workspace/replaced origins")
    scan.add_argument("--licenses", action="store_true",
                      help="enrich missing licenses from PyPI/npm registries")
    scan.add_argument("--offline", action="store_true",
                      help="never touch the network; use only the disk cache")
    scan.add_argument("--cache-dir", type=Path, default=_default_cache_dir())
    scan.add_argument("--cache-ttl-hours", type=float, default=24.0)
    scan.add_argument("--timeout", type=float, default=30.0)
    scan.add_argument("--json", type=Path, help="write JSON report here")
    scan.add_argument("--html", type=Path, help="write HTML report here")
    scan.add_argument("--sarif", type=Path, help="write SARIF 2.1.0 report here")
    scan.add_argument("--sbom", type=Path, help="write CycloneDX SBOM here")
    scan.add_argument("--quiet", action="store_true", help="suppress terminal report")

    gate = sub.add_parser(
        "gate", help="fail if a candidate policy protects less than a "
                     "baseline policy (no scan, no network)")
    gate.add_argument("--baseline", type=Path, required=True,
                      help="baseline JSON policy file")
    gate.add_argument("--candidate", type=Path, required=True,
                      help="candidate JSON policy file")
    gate.add_argument("--allow-protective-change", action="store_true",
                      help="report weakenings as warnings, exit 0")
    gate.add_argument("--format", choices=["text", "json"], default="text")

    inv = sub.add_parser("inventory", help="list discovered dependencies (no network)")
    inv.add_argument("path", nargs="?", default=".")

    sbom = sub.add_parser("sbom", help="write a CycloneDX SBOM (no network)")
    sbom.add_argument("path", nargs="?", default=".")
    sbom.add_argument("--output", type=Path, help="output file (default: stdout)")
    return parser


def _load_packages(path: str) -> tuple[list, list[Path], list[str]]:
    root = Path(path)
    if not root.exists():
        raise ValueError(f"path does not exist: {path}")
    manifests = discover_manifests(root)
    if not manifests:
        raise ValueError(
            f"no supported manifests under {path} (looked for requirements*.txt, "
            "Pipfile.lock, poetry.lock, package-lock.json, yarn.lock, "
            "Cargo.lock, go.mod, Gemfile.lock)")
    packages, warnings = collect_packages(manifests)
    return packages, manifests, warnings


def _write(path: Path | None, content: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        packages, manifests, warnings = _load_packages(args.path)
        policy = Policy.from_file(args.policy) if args.policy else Policy()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.fail_on:
        policy.fail_on_severity = args.fail_on
    if args.require_pinned:
        policy.require_pinned = True
    if args.deny_non_registry:
        policy.deny_non_registry = True

    cache = DiskCache(args.cache_dir, ttl_hours=args.cache_ttl_hours)
    if args.licenses and not args.offline:
        enrich_licenses(packages, cache)

    client = OsvClient(cache=cache, offline=args.offline, timeout=args.timeout)
    try:
        vulns_by_package = client.scan(packages)
    except OsvError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    findings = [score_finding(Finding(pkg, vulns_by_package.get(pkg.key, [])))
                for pkg in packages]
    passed, violations = policy.evaluate(findings)
    report = build_report(
        findings,
        sources=[str(m) for m in manifests],
        warnings=warnings,
        policy_passed=passed,
        violations=violations,
        osv_stats=client.stats,
    )
    if not args.quiet:
        print(render_terminal(report), end="")
    _write(args.json, render_json(report))
    _write(args.html, render_html(report))
    _write(args.sarif, render_sarif(report))
    _write(args.sbom, render_sbom(findings))
    return 0 if passed else 1


def cmd_gate(args: argparse.Namespace) -> int:
    try:
        baseline = Policy.from_file(args.baseline)
        candidate = Policy.from_file(args.candidate)
        result = compare_policies(
            baseline, candidate,
            allow_protective_change=args.allow_protective_change)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        for item in result["strengthenings"]:
            print(f"strengthened: {item}")
        for item in result["warnings"]:
            print(f"warning: {item}")
        for item in result["violations"]:
            print(f"violation: {item}")
        print("POLICY GATE PASS" if result["passed"]
              else "POLICY GATE FAIL — candidate protects less than "
                   "baseline")
    return 0 if result["passed"] else 1


def cmd_inventory(args: argparse.Namespace) -> int:
    try:
        packages, manifests, warnings = _load_packages(args.path)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for manifest in manifests:
        print(f"# {manifest}")
    for pkg in packages:
        print(f"{pkg.purl}\t{'direct' if pkg.direct else 'transitive'}"
              f"\torigin:{pkg.origin}"
              f"{'(' + pkg.origin_ref + ')' if pkg.origin_ref else ''}"
              f"\t{pkg.license or 'license:unknown'}")
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"{len(packages)} packages", file=sys.stderr)
    return 0


def cmd_sbom(args: argparse.Namespace) -> int:
    try:
        packages, _manifests, _warnings = _load_packages(args.path)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = [score_finding(Finding(pkg, [])) for pkg in packages]
    content = render_sbom(findings)
    if args.output:
        _write(args.output, content)
    else:
        print(content, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = {"scan": cmd_scan, "gate": cmd_gate,
               "inventory": cmd_inventory, "sbom": cmd_sbom}[args.command]
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
