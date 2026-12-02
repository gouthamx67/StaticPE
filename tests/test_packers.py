from __future__ import annotations

from conftest import fixture_path
from staticpe.analysis.orchestrator import analyze_file


def test_upx_match_reports_confidence_not_boolean(analysis) -> None:
    result = analysis("upx_sample.exe")
    match = result["packer"]["matches"][0]

    assert match["name"] == "UPX"
    assert isinstance(match["confidence"], int)
    assert 0 < match["confidence"] <= 100
    assert match["label"] in {"low", "medium", "high"}
    assert any("section names" in evidence for evidence in match["evidence"])


def test_compiler_fingerprint_has_confidence(analysis) -> None:
    result = analysis("notepad.exe")
    matches = result["packer"]["compiler"]["matches"]
    assert matches
    for match in matches:
        assert isinstance(match["confidence"], int)
        assert match["label"] in {"low", "medium", "high"}


def test_unpacked_fixture_has_no_high_confidence_packer(analysis) -> None:
    result = analysis("calc.exe")
    assert result["packer"]["matches"] == []


def test_malicious_fixture_fingerprints_vmprotect(analysis) -> None:
    result = analysis("likely_malicious.exe")
    names = {match["name"] for match in result["packer"]["matches"]}
    assert "VMProtect" in names
