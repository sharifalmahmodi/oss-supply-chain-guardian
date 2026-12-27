"""Offline test suite: parsers, CVSS, OSV normalization, risk, policy,
reports and the CLI. No network is touched; OSV transport is faked."""

import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from oss_guardian import cli, osv  # noqa: E402
from oss_guardian.cvss import cvss3_base_score, severity_from_score  # noqa: E402
from oss_guardian.models import Finding, Package, Vulnerability  # noqa: E402
from oss_guardian.osv import DiskCache, OsvClient, dedupe_aliases, record_to_vulnerability  # noqa: E402
from oss_guardian.parsers import (collect_packages, parse_cargo_lock,  # noqa: E402
                                  parse_gemfile_lock, parse_go_mod,
                                  parse_package_lock, parse_requirements,
                                  parse_yarn_lock)
from oss_guardian.reports import build_report, render_html, render_sarif, render_sbom  # noqa: E402
from oss_guardian.risk import Policy, classify_license, recommended_upgrade, score_finding  # noqa: E402


class TestParsers(unittest.TestCase):
    def test_requirements_pins_ranges_extras_markers(self):
        pkgs = parse_requirements(
            "requests==2.19.1\nDjango>=4.0,<5.0\nuvicorn[standard]==0.30.0 ; python_version>'3.8'\n"
            "# comment\nflask\n-e git+https://example.invalid/repo#egg=thing\n",
            "requirements.txt")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["requests"].version, "2.19.1")
        self.assertIsNone(by_name["django"].version)  # range, not a pin
        self.assertEqual(by_name["uvicorn"].version, "0.30.0")
        self.assertIsNone(by_name["flask"].version)
        # 1.1.0: editable VCS installs are kept, with their origin.
        self.assertEqual(by_name["thing"].origin, "editable")

    def test_requirements_include_and_pinned_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base.txt").write_text("requests==2.32.0\n")
            (root / "requirements.txt").write_text("-r base.txt\nrequests\n")
            packages, warnings = collect_packages([root / "requirements.txt"])
            self.assertEqual(warnings, [])
            self.assertEqual(len(packages), 1)
            self.assertEqual(packages[0].version, "2.32.0")

    def test_package_lock_v3_scoped_and_direct(self):
        lock = json.dumps({"packages": {
            "": {"dependencies": {"@scope/pkg": "^1.0.0"}},
            "node_modules/@scope/pkg": {"version": "1.2.3", "license": "MIT"},
            "node_modules/@scope/pkg/node_modules/dep": {"version": "0.1.0"},
        }})
        pkgs = parse_package_lock(lock, "package-lock.json")
        by_name = {p.name: p for p in pkgs}
        self.assertTrue(by_name["@scope/pkg"].direct)
        self.assertFalse(by_name["dep"].direct)
        self.assertEqual(by_name["@scope/pkg"].purl, "pkg:npm/%40scope/pkg@1.2.3")

    def test_package_lock_v1(self):
        lock = json.dumps({"dependencies": {
            "lodash": {"version": "4.17.20",
                       "dependencies": {"inner": {"version": "1.0.0"}}}}})
        pkgs = parse_package_lock(lock, "package-lock.json")
        self.assertEqual({p.name for p in pkgs}, {"lodash", "inner"})

    def test_yarn_v1_and_berry(self):
        v1 = parse_yarn_lock('lodash@^4.17.21:\n  version "4.17.21"\n', "yarn.lock")
        self.assertEqual((v1[0].name, v1[0].version), ("lodash", "4.17.21"))
        berry = parse_yarn_lock(
            '"lodash@npm:^4.17.21":\n  version: 4.17.21\n'
            '  resolution: "lodash@npm:4.17.21"\n', "yarn.lock")
        self.assertEqual((berry[0].name, berry[0].version), ("lodash", "4.17.21"))

    def test_cargo_go_gem(self):
        cargo = parse_cargo_lock(
            '[[package]]\nname = "serde"\nversion = "1.0.200"\nchecksum = "abc"\n',
            "Cargo.lock")
        self.assertEqual((cargo[0].ecosystem, cargo[0].version), ("crates", "1.0.200"))
        go = parse_go_mod(
            "module example.com/app\n\nrequire (\n"
            "\tgithub.com/pkg/errors v0.9.1\n"
            "\tgolang.org/x/text v0.14.0 // indirect\n)\n", "go.mod")
        self.assertEqual([(p.name, p.direct) for p in go],
                         [("github.com/pkg/errors", True), ("golang.org/x/text", False)])
        gem = parse_gemfile_lock(
            "GEM\n  remote: https://rubygems.org/\n  specs:\n"
            "    rake (13.0.6)\n    nokogiri (1.15.0-x86_64-linux)\n\nPLATFORMS\n",
            "Gemfile.lock")
        self.assertEqual([(p.name, p.version) for p in gem],
                         [("rake", "13.0.6"), ("nokogiri", "1.15.0")])

    def test_bad_json_is_a_warning_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "package-lock.json"
            bad.write_text("{not json")
            packages, warnings = collect_packages([bad])
            self.assertEqual(packages, [])
            self.assertEqual(len(warnings), 1)


class TestCvss(unittest.TestCase):
    def test_known_vectors(self):
        # Reference scores from the FIRST CVSS 3.1 calculator examples.
        self.assertEqual(cvss3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)   # Log4Shell class
        self.assertEqual(cvss3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)   # reflected XSS class
        self.assertEqual(cvss3_base_score(
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)

    def test_garbage_and_bands(self):
        self.assertIsNone(cvss3_base_score("not-a-vector"))
        self.assertEqual(severity_from_score(9.0), "critical")
        self.assertEqual(severity_from_score(4.0), "medium")
        self.assertEqual(severity_from_score(None), "unknown")


GHSA_RECORD = {
    "id": "GHSA-xxxx-yyyy-zzzz",
    "aliases": ["CVE-2021-0001"],
    "summary": "Example flaw <script>alert(1)</script>",
    "severity": [{"type": "CVSS_V3",
                  "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM",
                              "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}],
    "references": [{"url": "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz"}],
    "database_specific": {"severity": "HIGH"},
}
PYSEC_RECORD = {
    "id": "PYSEC-2021-1",
    "aliases": ["CVE-2021-0001"],
    "summary": "Same flaw, second record",
    "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM",
                              "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}],
}


class TestOsvNormalization(unittest.TestCase):
    def test_record_fields_and_fixed_versions(self):
        vuln = record_to_vulnerability(GHSA_RECORD, "PyPI")
        self.assertEqual(vuln.cvss_score, 9.8)
        self.assertEqual(vuln.severity_label, "high")  # GHSA label preserved
        self.assertEqual(vuln.fixed_versions, ["2.32.0"])
        self.assertEqual(vuln.display_id, "CVE-2021-0001")

    def test_malicious_is_critical(self):
        vuln = record_to_vulnerability({"id": "MAL-2025-1234", "summary": "evil"}, "npm")
        self.assertTrue(vuln.malicious)
        self.assertEqual(vuln.severity_label, "critical")

    def test_alias_dedupe_merges_fixed_versions(self):
        merged = dedupe_aliases([
            record_to_vulnerability(GHSA_RECORD, "PyPI"),
            record_to_vulnerability(PYSEC_RECORD, "PyPI")])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].fixed_versions, ["2.31.0", "2.32.0"])
        self.assertIn("PYSEC-2021-1", merged[0].aliases)

    def test_client_batch_pagination_and_cache(self):
        calls = []

        def fake_http(method, url, payload=None, timeout=30.0, retries=3):
            calls.append((method, url))
            if url.endswith("/v1/querybatch"):
                if "page_token" in json.dumps(payload):
                    return {"results": [{"vulns": [{"id": "PYSEC-2021-1"}]}]}
                return {"results": [{"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}],
                                      "next_page_token": "tok"}]}
            return GHSA_RECORD if "GHSA" in url else PYSEC_RECORD

        with tempfile.TemporaryDirectory() as tmp:
            client = OsvClient(cache=DiskCache(Path(tmp)))
            with mock.patch.object(osv, "_http_json", fake_http):
                result = client.scan([Package("pypi", "requests", "2.19.1")])
                # Second scan: details come from cache, batch still queried.
                client.scan([Package("pypi", "requests", "2.19.1")])
            vulns = result[("pypi", "requests", "2.19.1", "registry")]
            self.assertEqual(len(vulns), 1)  # alias de-duplicated
            self.assertGreaterEqual(client.stats["cache_hits"], 2)

    def test_offline_cold_cache_fails_loudly(self):
        client = OsvClient(cache=DiskCache(None), offline=True)
        with self.assertRaises(osv.OsvError):
            client.scan([Package("pypi", "requests", "2.19.1")])


class TestRiskAndPolicy(unittest.TestCase):
    def _finding(self, severity="high", version="1.0.0", license_text="MIT"):
        vuln = Vulnerability(id="CVE-2021-0001", severity_label=severity,
                             cvss_score=8.0, fixed_versions=["1.0.1"])
        return score_finding(Finding(
            Package("pypi", "demo", version, license=license_text), [vuln]))

    def test_score_is_explainable_and_bounded(self):
        finding = self._finding()
        self.assertTrue(0 < finding.risk_score <= 100)
        self.assertTrue(any("high" in r for r in finding.risk_reasons))
        self.assertEqual(recommended_upgrade(finding), "1.0.1")

    def test_unpinned_and_copyleft_raise_risk(self):
        clean = score_finding(Finding(Package("pypi", "a", "1.0", license="MIT"), []))
        risky = score_finding(Finding(
            Package("pypi", "b", None, license="GPL-3.0", pinned=False), []))
        self.assertGreater(risky.risk_score, clean.risk_score)
        self.assertEqual(classify_license("LGPL-2.1"), "weak-copyleft")
        self.assertEqual(classify_license("Apache-2.0"), "permissive")
        self.assertEqual(classify_license(None), "unknown")

    def test_policy_gate_and_allowlist_expiry(self):
        finding = self._finding(severity="critical")
        passed, violations = Policy(fail_on_severity="high").evaluate([finding])
        self.assertFalse(passed)
        self.assertTrue(violations)
        allowed = Policy(fail_on_severity="high", allowlist=[
            {"id": "CVE-2021-0001", "reason": "not reachable", "expires": "2999-01-01"}])
        self.assertTrue(allowed.evaluate([finding], today=date(2026, 12, 14))[0])
        expired = Policy(fail_on_severity="high", allowlist=[
            {"id": "CVE-2021-0001", "reason": "old", "expires": "2020-01-01"}])
        self.assertFalse(expired.evaluate([finding], today=date(2026, 12, 14))[0])

    def test_policy_allowlist_requires_reason_and_expiry(self):
        # 1.2.0: an exception without expiry was silently permanent in 1.1.0.
        for entry in ({"id": "CVE-2021-0001", "reason": "tracked"},
                      {"id": "CVE-2021-0001", "expires": "2999-01-01"},
                      {"id": "CVE-2021-0001", "reason": "  ",
                       "expires": "2999-01-01"},
                      {"id": "CVE-2021-0001", "reason": "x", "expires": "soon"},
                      {"reason": "x", "expires": "2999-01-01"},
                      {"id": "CVE-2021-0001", "reason": "x",
                       "expires": "2999-01-01", "expire": "2020-01-01"}):
            with self.assertRaises(ValueError, msg=str(entry)):
                Policy(allowlist=[entry]).evaluate([self._finding()])

    def test_policy_rejects_coerced_types(self):
        for kwargs in ({"require_pinned": "false"},
                       {"deny_non_registry": "false"},
                       {"max_risk_score": "90"},
                       {"max_risk_score": 90.5},
                       {"max_risk_score": True},
                       {"max_risk_score": None},
                       {"deny_licenses": "GPL"},
                       {"deny_licenses": [""]},
                       {"deny_licenses": [123]},
                       {"deny_license_categories": "copyleft"},
                       {"allowlist": ["CVE-2021-0001"]},
                       {"allowlist": {"id": "CVE-2021-0001"}}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                Policy(**kwargs).evaluate([self._finding()])

    def test_policy_rejects_typo_category_and_unknown_severity(self):
        # A typo'd category used to deny nothing, silently.
        with self.assertRaises(ValueError):
            Policy(deny_license_categories=["copy-left"]).evaluate(
                [self._finding()])
        with self.assertRaises(ValueError):
            Policy(fail_on_severity="unknown").evaluate([self._finding()])

    def test_policy_file_must_be_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            for text in ("[]", '"high"', "42"):
                path = Path(tmp) / "policy.json"
                path.write_text(text)
                with self.assertRaises(ValueError, msg=text):
                    Policy.from_file(path)

    def test_policy_error_names_the_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text('{"allowlist": [{"id": "CVE-1", "reason": "x"}]}')
            with self.assertRaisesRegex(ValueError, r"allowlist\[0\]\.expires"):
                Policy.from_file(path)

    def test_policy_rejects_unknown_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text('{"fail_on_severty": "high"}')
            with self.assertRaises(ValueError):
                Policy.from_file(path)


class TestReportsAndCli(unittest.TestCase):
    def _report(self):
        vuln = record_to_vulnerability(GHSA_RECORD, "PyPI")
        finding = score_finding(Finding(
            Package("pypi", "requests", "2.19.1", source_file="requirements.txt"), [vuln]))
        return build_report([finding], sources=["requirements.txt"], warnings=[],
                            policy_passed=False, violations=["x"], osv_stats={})

    def test_html_escapes_untrusted_metadata(self):
        page = render_html(self._report())
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("POLICY FAIL", page)

    def test_sarif_and_sbom_shape(self):
        sarif = json.loads(render_sarif(self._report()))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CVE-2021-0001")
        finding = score_finding(Finding(Package("npm", "lodash", "4.17.20", license="MIT"), []))
        sbom = json.loads(render_sbom([finding]))
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["components"][0]["purl"], "pkg:npm/lodash@4.17.20")

    def test_cli_inventory_and_missing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "requirements.txt").write_text("requests==2.32.0\n")
            self.assertEqual(cli.main(["inventory", tmp]), 0)
            self.assertEqual(cli.main(["sbom", tmp]), 0)
        self.assertEqual(cli.main(["scan", "/nonexistent/path/xyz"]), 2)

    def test_cli_scan_end_to_end_with_fake_osv(self):
        def fake_http(method, url, payload=None, timeout=30.0, retries=3):
            if url.endswith("/v1/querybatch"):
                return {"results": [{"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]}]}
            return GHSA_RECORD

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("requests==2.19.1\n")
            out = root / "report.json"
            with mock.patch.object(osv, "_http_json", fake_http):
                code = cli.main(["scan", str(root), "--json", str(out),
                                 "--cache-dir", str(root / "cache"), "--quiet"])
            self.assertEqual(code, 1)  # HIGH advisory, default gate is high
            report = json.loads(out.read_text())
            self.assertEqual(report["summary"]["total_advisories"], 1)
            self.assertEqual(report["findings"][0]["recommended_upgrade"], "2.32.0")


if __name__ == "__main__":
    unittest.main()


class TestOrigin(unittest.TestCase):
    """1.1.0: non-registry artifacts keep their origin, never OSV-matched."""

    def test_requirements_editable_and_direct_url_kept(self):
        pkgs = parse_requirements(
            "-e git+https://example.invalid/repo#egg=thing\n"
            "wheelpkg @ https://example.invalid/wheelpkg-1.0-py3-none-any.whl\n"
            "requests==2.32.0\n", "requirements.txt")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["thing"].origin, "editable")
        self.assertEqual(by_name["wheelpkg"].origin, "url")
        self.assertIn("wheelpkg-1.0", by_name["wheelpkg"].origin_ref)
        self.assertEqual(by_name["requests"].origin, "registry")

    def test_cargo_workspace_and_git_sources(self):
        pkgs = parse_cargo_lock(
            '[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "serde"\nversion = "1.0.200"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "abc"\n\n'
            '[[package]]\nname = "fork"\nversion = "0.2.0"\n'
            'source = "git+https://example.invalid/fork#deadbeef"\n',
            "Cargo.lock")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["app"].origin, "workspace")
        self.assertEqual(by_name["serde"].origin, "registry")
        self.assertEqual(by_name["fork"].origin, "git")

    def test_gem_git_and_path_sections(self):
        pkgs = parse_gemfile_lock(
            "GIT\n  remote: https://example.invalid/webpush.git\n"
            "  revision: abc123\n  specs:\n    webpush (1.1.0)\n\n"
            "PATH\n  remote: .\n  specs:\n    mygem (0.1.0)\n\n"
            "GEM\n  remote: https://rubygems.org/\n  specs:\n"
            "    rake (13.0.6)\n", "Gemfile.lock")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["webpush"].origin, "git")
        self.assertIn("abc123", by_name["webpush"].origin_ref)
        self.assertEqual(by_name["mygem"].origin, "path")
        self.assertEqual(by_name["rake"].origin, "registry")

    def test_go_replace_directive(self):
        pkgs = parse_go_mod(
            "module example.com/app\n\nrequire (\n"
            "\tk8s.io/api v0.0.0\n"
            "\tgithub.com/pkg/errors v0.9.1\n)\n\n"
            "replace k8s.io/api => ./staging/src/k8s.io/api\n", "go.mod")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["k8s.io/api"].origin, "replaced")
        self.assertIsNone(by_name["k8s.io/api"].version)
        self.assertEqual(by_name["github.com/pkg/errors"].origin, "registry")

    def test_yarn_berry_workspace_not_double_counted(self):
        pkgs = parse_yarn_lock(
            '"@babel/cli@workspace:packages/babel-cli":\n'
            "  version: 0.0.0-use.local\n"
            '  resolution: "@babel/cli@workspace:packages/babel-cli"\n\n'
            '"lodash@npm:^4.17.21":\n  version: 4.17.21\n'
            '  resolution: "lodash@npm:4.17.21"\n', "yarn.lock")
        self.assertEqual(len(pkgs), 2)
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(by_name["@babel/cli"].origin, "workspace")
        self.assertEqual(by_name["lodash"].origin, "registry")

    def test_package_lock_link_and_workspace(self):
        lock = json.dumps({"packages": {
            "": {"dependencies": {"@npmcli/arborist": "^10.0.0"}},
            "workspaces/arborist": {"name": "@npmcli/arborist",
                                    "version": "10.0.5"},
            "node_modules/@npmcli/arborist": {
                "resolved": "workspaces/arborist", "link": True},
            "node_modules/lodash": {"version": "4.17.21",
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
        }})
        pkgs = parse_package_lock(lock, "package-lock.json")
        by_name = {p.name: p for p in pkgs}
        self.assertEqual(len(pkgs), 2)
        self.assertEqual(by_name["@npmcli/arborist"].origin, "workspace")
        self.assertEqual(by_name["lodash"].origin, "registry")

    def test_osv_never_queries_non_registry(self):
        client = OsvClient(cache=DiskCache(None))
        seen = {}

        def fake_http(method, url, payload=None, timeout=30.0, retries=3):
            seen["queries"] = payload["queries"]
            return {"results": [{"vulns": []} for _ in payload["queries"]]}

        pkgs = [Package("pypi", "requests", "2.32.0"),
                Package("pypi", "thing", "1.0.0", origin="git",
                        origin_ref="git+https://example.invalid/thing")]
        with mock.patch.object(osv, "_http_json", fake_http):
            result = client.query_batch(pkgs)
        self.assertEqual(len(seen["queries"]), 1)
        self.assertEqual(seen["queries"][0]["package"]["name"], "requests")
        self.assertNotIn(pkgs[1].key, result)

    def test_risk_and_policy_for_non_registry(self):
        finding = score_finding(Finding(Package(
            "rubygems", "webpush", "1.1.0", origin="git",
            origin_ref="https://example.invalid/webpush.git@abc")))
        self.assertEqual(finding.risk_score, 15)
        self.assertIn("non-registry origin", finding.risk_reasons[0])
        passed, violations = Policy(deny_non_registry=True).evaluate([finding])
        self.assertFalse(passed)
        self.assertIn("non-registry origin", violations[0])
        sbom = json.loads(render_sbom([finding]))
        props = {p["name"]: p["value"]
                 for p in sbom["components"][0]["properties"]}
        self.assertEqual(props["oss-guardian:origin"], "git")


class TestPolicyGate(unittest.TestCase):
    """1.3.0: a weakened policy must not flip FAIL to PASS silently."""

    def _base(self):
        return Policy(fail_on_severity="high", max_risk_score=90,
                      require_pinned=True, deny_non_registry=True,
                      deny_licenses=["GPL"],
                      deny_license_categories=["copyleft"],
                      allowlist=[{"id": "CVE-1", "reason": "tracked",
                                  "expires": "2027-03-01"}])

    def test_identical_and_strengthened_pass_weakened_fails_by_name(self):
        from oss_guardian.gate import compare_policies
        base = self._base()
        self.assertTrue(compare_policies(base, self._base())["passed"])
        strong = self._base()
        strong.fail_on_severity = "medium"
        strong.max_risk_score = 50
        strong.allowlist = []
        result = compare_policies(base, strong)
        self.assertTrue(result["passed"])
        self.assertEqual(len(result["strengthenings"]), 3)
        weak = self._base()
        weak.fail_on_severity = "never"
        weak.max_risk_score = 100
        weak.require_pinned = False
        weak.deny_licenses = []
        weak.deny_license_categories = []
        weak.allowlist = [{"id": "CVE-1", "reason": "tracked",
                           "expires": "2028-03-01"},
                          {"id": "CVE-2", "reason": "later",
                           "expires": "2027-12-31"}]
        result = compare_policies(base, weak)
        self.assertFalse(result["passed"])
        text = " ".join(result["violations"])
        for needle in ("fail_on_severity", "max_risk_score",
                       "require_pinned", "deny_licenses",
                       "deny_license_categories", "expiry extended",
                       "exception added for CVE-2"):
            self.assertIn(needle, text)
        allowed = compare_policies(base, weak,
                                   allow_protective_change=True)
        self.assertTrue(allowed["passed"])
        self.assertEqual(len(allowed["warnings"]),
                         len(result["violations"]))

    def test_gate_cli_exit_codes(self):
        root = Path(__file__).resolve().parents[1]
        base = str(root / "examples" / "ci-gate" / "baseline.json")
        reg = str(root / "examples" / "ci-gate" / "regressed.json")
        self.assertEqual(cli.main(["gate", "--baseline", base,
                                   "--candidate", base]), 0)
        self.assertEqual(cli.main(["gate", "--baseline", base,
                                   "--candidate", reg]), 1)
        self.assertEqual(cli.main(["gate", "--baseline", base,
                                   "--candidate", reg,
                                   "--allow-protective-change"]), 0)
        self.assertEqual(cli.main(["gate", "--baseline", base,
                                   "--candidate", reg + ".nope"]), 2)
