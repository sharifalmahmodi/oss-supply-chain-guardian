#!/usr/bin/env python3
"""CI policy-weakening gate benchmark (1.3.0). Legacy measured live on
1.2.0 2026-12-27: `gate` invalid choice exit 2; weakened policy
(high->never, risk 90->100, pin check dropped, copyleft denial removed,
allowlist exception added) flipped evaluate() FAIL->PASS on the same
high-severity copyleft finding, silently. Fixed column verified here
via the shipped CLI, including refusals by name. Writes docs/ci-gate.json."""
import copy, json, os, subprocess, sys, tempfile
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
env = {**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")}
def run(*args):
    r = subprocess.run([sys.executable, "-m", "oss_guardian", *args],
                       capture_output=True, text=True, env=env, cwd=ROOT)
    return r.returncode, (r.stdout + r.stderr).strip()
base, reg = "examples/ci-gate/baseline.json", "examples/ci-gate/regressed.json"
out = {"legacy_1.2.0": {"gate_exit": 2,
                        "gate_error": "invalid choice: 'gate'",
                        "baseline_evaluate": "FAIL (high CVE + copyleft denied)",
                        "weakened_evaluate": "PASS (same finding, silent)"},
       "fixed_1.3.0": {}}
cases = [("identical", ["gate", "--baseline", base, "--candidate", base]),
         ("regressed", ["gate", "--baseline", base, "--candidate", reg]),
         ("regressed_allowed", ["gate", "--baseline", base,
                                "--candidate", reg,
                                "--allow-protective-change"]),
         ("missing_file", ["gate", "--baseline", base,
                           "--candidate", "examples/ci-gate/nope.json"])]
payload = json.load(open(os.path.join(ROOT, base)))
with tempfile.TemporaryDirectory() as tmp:
    def policy(name, mutate):
        doc = copy.deepcopy(payload); mutate(doc)
        path = os.path.join(tmp, name + ".json")
        json.dump(doc, open(path, "w")); return path
    refusals = {
        "unknown_key": policy("unknown", lambda d: d.update(fail_on="high")),
        "bad_severity": policy("sev", lambda d: d.update(
            fail_on_severity="unknown")),
        "allowlist_no_expiry": policy("allow", lambda d: d.update(
            allowlist=[{"id": "CVE-1", "reason": "x"}])),
        "strengthened_only": policy("strong", lambda d: d.update(
            fail_on_severity="medium", max_risk_score=50)),
        "allowlist_added": policy("allowadded", lambda d: d.update(
            allowlist=[{"id": "CVE-2021-23337", "reason": "x",
                        "expires": "2028-01-01"}])),
    }
    for name, path in refusals.items():
        cases.append((name, ["gate", "--baseline", base,
                             "--candidate", path]))
    for name, args in cases:
        code, text = run(*args)
        out["fixed_1.3.0"][name] = {"exit": code, "output": text}
json.dump(out, open(os.path.join(ROOT, "docs/ci-gate.json"), "w"), indent=2)
print(json.dumps({k: v["exit"] for k, v in out["fixed_1.3.0"].items()},
                 indent=2))
