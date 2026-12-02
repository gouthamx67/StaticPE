"""Structured result objects shared by every analysis stage."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable


SEVERITIES = ("info", "low", "medium", "high", "critical")

BAND_CLEAN = "clean"
BAND_SUSPICIOUS = "suspicious"
BAND_MALICIOUS = "likely-malicious"

# Inclusive upper bounds. Scores are integers in [0, 100].
SCORE_BANDS = (
    (29, BAND_CLEAN),
    (69, BAND_SUSPICIOUS),
    (100, BAND_MALICIOUS),
)


@dataclass(frozen=True)
class Technique:
    """A MITRE ATT&CK technique plus the kill-chain stage it supports."""

    id: str
    name: str
    tactic: str
    kill_chain: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "kill_chain": self.kill_chain,
        }


@dataclass
class Finding:
    """One scored observation produced by an analysis stage."""

    id: str
    stage: str
    severity: str
    weight: int
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    techniques: list[Technique] = field(default_factory=list)
    kill_chain: str | None = None
    confidence: str | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity}")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.id,
            "stage": self.stage,
            "severity": self.severity,
            "weight": self.weight,
            "title": self.title,
            "detail": self.detail,
            "evidence": list(self.evidence),
        }
        if self.techniques:
            data["techniques"] = [tech.to_dict() for tech in self.techniques]
        if self.kill_chain is not None:
            data["kill_chain"] = self.kill_chain
        if self.confidence is not None:
            data["confidence"] = self.confidence
        return data


@dataclass
class StageResult:
    """Container returned by a stage module."""

    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class FormatResult:
    """Normalised output of one non-PE format analyzer."""

    headers: dict[str, Any]
    sections: dict[str, Any]
    imports: dict[str, Any]
    packer: dict[str, Any]
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


def band_for_score(score: int) -> str:
    for upper, band in SCORE_BANDS:
        if score <= upper:
            return band
    return BAND_MALICIOUS


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Deterministic ordering: biggest score movers first, then stable id."""

    return sorted(findings, key=lambda f: (-f.weight, f.id))
