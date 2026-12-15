"""CVSS v3.x base-score computation from a vector string.

OSV records carry CVSS *vectors*, not numeric scores, so a scanner that only
reads ``database_specific.severity`` misses every record without a GHSA label.
This module implements the official CVSS 3.1 base-score equations
(FIRST.org specification) so severity is derived, not guessed.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}  # scope unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}  # scope changed


def _round_up(value: float) -> float:
    """CVSS 3.1 round-up to one decimal (Appendix A of the spec)."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    parts = {}
    for chunk in vector.strip().split("/"):
        if ":" in chunk:
            key, _, val = chunk.partition(":")
            parts[key.upper()] = val.upper()
    return parts


def cvss3_base_score(vector: str) -> float | None:
    """Return the CVSS v3.0/v3.1 base score, or None if unparsable."""
    m = parse_vector(vector)
    try:
        av, ac, ui = _AV[m["AV"]], _AC[m["AC"]], _UI[m["UI"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
        scope = m["S"]
        pr = (_PR_C if scope == "C" else _PR_U)[m["PR"]]
    except (KeyError, TypeError):
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "U":
        impact = 6.42 * iss
    elif scope == "C":
        # CVSS 3.1 spec, section 7.1
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss * 0.9731 - 0.02) ** 13
        impact = max(impact, 0.0)
    else:
        return None

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _round_up(min(impact + exploitability, 10.0))
    return _round_up(min(1.08 * (impact + exploitability), 10.0))


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"
