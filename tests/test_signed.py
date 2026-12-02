from __future__ import annotations

from conftest import fixture_path
from staticpe.analysis.orchestrator import analyze_file


def test_signed_binary_is_not_flagged() -> None:
    result = analyze_file(fixture_path("signed_clean.exe"))
    scoring = result["scoring"]

    assert result["headers"]["signature_present"] is True
    assert result["headers"]["signature_size"] > 0
    assert scoring["band"] == "clean"
    assert scoring["score"] <= scoring["thresholds"]["clean_max"]

    mitigation = next(
        reason
        for reason in scoring["reasons"]
        if reason["finding_id"] == "HDR-SIGNATURE-PRESENT"
    )
    assert mitigation["weight"] < 0
    assert "not validated" in mitigation["detail"].lower()


def test_signature_is_reported_as_unverified(analysis) -> None:
    result = analysis("signed_clean.exe")
    assert result["headers"]["signature_present"] is True
    assert any(
        "not validate" in warning.lower()
        for warning in result["diagnostics"]["warnings"]
    ) is False  # the limitation is documented, not emitted as a per-run warning
    mitigation = next(
        finding
        for finding in result["findings"]
        if finding["id"] == "HDR-SIGNATURE-PRESENT"
    )
    assert "not validated" in mitigation["detail"].lower()
