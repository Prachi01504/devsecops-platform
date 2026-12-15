"""Security Gate policy evaluator and security score calculator."""

from typing import Any, Dict, List

from backend.config import settings


def count_severities(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """Count findings grouped by severity level."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in findings:
        sev = str(item.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["INFO"] += 1
    return counts


def calculate_security_score(counts: Dict[str, int]) -> int:
    """Compute a 0-100 security score from severity counts."""
    penalty = (
        counts.get("CRITICAL", 0) * 25
        + counts.get("HIGH", 0) * 10
        + counts.get("MEDIUM", 0) * 4
        + counts.get("LOW", 0) * 1
    )
    return max(0, 100 - penalty)


def evaluate_security_gate(
    findings: List[Dict[str, Any]],
    max_high: int | None = None,
    max_medium: int | None = None,
) -> Dict[str, Any]:
    """Evaluate PASS / WARNING / BLOCK status and score for a scan's findings."""
    high_limit = settings.MAX_HIGH if max_high is None else max_high
    medium_limit = settings.MAX_MEDIUM if max_medium is None else max_medium
    counts = count_severities(findings)
    score = calculate_security_score(counts)

    critical = counts["CRITICAL"]
    high = counts["HIGH"]
    medium = counts["MEDIUM"]

    if critical >= 1 or high > high_limit:
        status = "BLOCK"
        reasons = []
        if critical >= 1:
            reasons.append(f"{critical} CRITICAL issue(s) found (limit: 0)")
        if high > high_limit:
            reasons.append(f"{high} HIGH issue(s) exceed threshold ({high_limit})")
        reason = "; ".join(reasons)
    elif high >= 1 or medium > medium_limit:
        status = "WARNING"
        reasons = []
        if high >= 1:
            reasons.append(f"{high} HIGH issue(s) require attention")
        if medium > medium_limit:
            reasons.append(f"{medium} MEDIUM issue(s) exceed threshold ({medium_limit})")
        reason = "; ".join(reasons)
    else:
        status = "PASS"
        reason = "No blocking security issues detected within policy thresholds."

    return {
        "status": status,
        "reason": reason,
        "counts": counts,
        "score": score,
    }
