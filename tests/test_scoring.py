from __future__ import annotations

from staticpe.analysis.scoring import score
from staticpe.attack import technique
from staticpe.model import Finding, band_for_score


def make_finding(identifier: str, weight: int) -> Finding:
    return Finding(
        id=identifier,
        stage="test",
        severity="low",
        weight=weight,
        title=identifier,
        detail="test",
        techniques=[technique("T1027")],
        kill_chain="defense_evasion",
    )


def test_score_is_sum_of_reason_weights() -> None:
    verdict = score([make_finding("A", 10), make_finding("B", 22), make_finding("ZERO", 0)])
    assert verdict["raw_score"] == 32
    assert verdict["score"] == 32
    assert verdict["band"] == "suspicious"
    assert [reason["finding_id"] for reason in verdict["reasons"]] == ["B", "A"]
    assert sum(reason["weight"] for reason in verdict["reasons"]) == verdict["raw_score"]


def test_score_is_capped_and_never_bare() -> None:
    verdict = score([make_finding("A", 60), make_finding("B", 60)])
    assert verdict["raw_score"] == 120
    assert verdict["score"] == 100
    assert verdict["band"] == "likely-malicious"
    assert verdict["capped"] is True
    assert "LIKELY MALICIOUS" in verdict["verdict_line"]
    assert "(100/100)" in verdict["verdict_line"]
    assert verdict["reasons"]


def test_negative_mitigation_and_floor() -> None:
    verdict = score([make_finding("A", 5), make_finding("MITIGATION", -5)])
    assert verdict["raw_score"] == 0
    assert verdict["score"] == 0
    assert verdict["band"] == "clean"
    assert verdict["mitigations_applied"][0]["finding_id"] == "MITIGATION"

    floor = score([make_finding("MITIGATION", -5)])
    assert floor["score"] == 0
    assert floor["raw_score"] == -5


def test_band_boundaries() -> None:
    assert band_for_score(0) == "clean"
    assert band_for_score(29) == "clean"
    assert band_for_score(30) == "suspicious"
    assert band_for_score(69) == "suspicious"
    assert band_for_score(70) == "likely-malicious"
    assert band_for_score(100) == "likely-malicious"


def test_reason_ordering_is_deterministic() -> None:
    findings = [make_finding("B", 10), make_finding("A", 10), make_finding("C", 20)]
    first = score(findings)
    second = score(list(reversed(findings)))
    assert first == second
    assert [reason["finding_id"] for reason in first["reasons"]] == ["C", "A", "B"]
