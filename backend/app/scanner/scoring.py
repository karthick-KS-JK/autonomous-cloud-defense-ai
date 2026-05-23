from __future__ import annotations

SEVERITY_SCORES = {
    "critical": 95,
    "high": 78,
    "medium": 52,
    "low": 24,
    "info": 5,
}


def severity_for_score(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def aggregate_risk(findings: list[dict], secrets: list[dict]) -> int:
    if not findings and not secrets:
        return 0
    scores = [finding["score"] for finding in findings]
    scores.extend(SEVERITY_SCORES.get(secret["severity"], 0) for secret in secrets)
    weighted = max(scores) * 0.5 + (sum(scores) / len(scores)) * 0.35 + min(len(scores) * 2, 15)
    return min(100, round(weighted))


def compliance_score(findings: list[dict]) -> int:
    compliance_findings = [finding for finding in findings if finding.get("compliance")]
    if not compliance_findings:
        return 95
    penalty = min(80, sum(max(5, finding["score"] // 8) for finding in compliance_findings))
    return max(0, 100 - penalty)

