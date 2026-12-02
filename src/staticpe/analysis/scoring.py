"""Stage 7: additive weighted scoring with an explicit reason trail."""

from __future__ import annotations

from staticpe.model import (
    BAND_CLEAN,
    BAND_MALICIOUS,
    BAND_SUSPICIOUS,
    Finding,
    band_for_score,
    sort_findings,
)


THRESHOLDS = {
    "clean_max": 29,
    "suspicious_max": 69,
    "malicious_min": 70,
}

BAND_LABELS = {
    BAND_CLEAN: "CLEAN",
    BAND_SUSPICIOUS: "SUSPICIOUS",
    BAND_MALICIOUS: "LIKELY MALICIOUS",
}


def _reason(finding: Finding) -> dict:
    reason = {
        "finding_id": finding.id,
        "title": finding.title,
        "stage": finding.stage,
        "severity": finding.severity,
        "weight": finding.weight,
        "detail": finding.detail,
        "evidence": list(finding.evidence),
    }
    if finding.techniques:
        reason["techniques"] = [tech.to_dict() for tech in finding.techniques]
    if finding.kill_chain is not None:
        reason["kill_chain"] = finding.kill_chain
    if finding.confidence is not None:
        reason["confidence"] = finding.confidence
    return reason


def score(findings: list[Finding]) -> dict:
    scored = [finding for finding in findings if finding.weight != 0]
    raw_score = sum(finding.weight for finding in scored)
    score = max(0, min(100, raw_score))
    band = band_for_score(score)

    reasons = [_reason(finding) for finding in sort_findings(scored)]

    return {
        "score": score,
        "raw_score": raw_score,
        "band": band,
        "band_label": BAND_LABELS[band],
        "verdict_line": f"{BAND_LABELS[band]} ({score}/100)",
        "thresholds": dict(THRESHOLDS),
        "reasons": reasons,
        "reason_count": len(reasons),
        "capped": raw_score != score,
        "mitigations_applied": [
            reason for reason in reasons if reason["weight"] < 0
        ],
        "note": (
            "Score is the sum of weighted reasons, floored at 0 and capped at 100. "
            "A score is never a verdict on its own; read the band and the reasons."
        ),
    }
