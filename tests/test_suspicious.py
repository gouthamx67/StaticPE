from __future__ import annotations

from staticpe.analysis.orchestrator import analyze_file
from conftest import fixture_path


def test_upx_packed_sample_is_suspicious(analysis) -> None:
    result = analysis("upx_sample.exe")
    scoring = result["scoring"]

    assert scoring["band"] == "suspicious"
    assert scoring["thresholds"]["clean_max"] < scoring["score"] <= scoring["thresholds"]["suspicious_max"]

    packers = result["packer"]["matches"]
    assert packers
    assert packers[0]["name"] == "UPX"
    assert packers[0]["label"] == "high"
    assert 0 < packers[0]["confidence"] <= 100

    ids = {finding["id"] for finding in result["findings"]}
    assert {"PACKER", "SEC-RWX", "SEC-HIGH-ENTROPY"}.issubset(ids)


def test_rwx_and_injected_imports_sample_is_suspicious(analysis) -> None:
    result = analysis("rwx_inject.exe")
    scoring = result["scoring"]

    assert scoring["band"] == "suspicious"
    assert scoring["thresholds"]["clean_max"] < scoring["score"] <= scoring["thresholds"]["suspicious_max"]

    ids = {finding["id"] for finding in result["findings"]}
    assert "SEC-RWX" in ids
    assert "IMP-PROCESS_INJECTION" in ids
    assert "SEC-EP-NON-TEXT" in ids

    injection = next(
        finding for finding in result["findings"] if finding["id"] == "IMP-PROCESS_INJECTION"
    )
    assert injection["weight"] > 0
    assert injection["techniques"][0]["id"] == "T1055"

    rwx = next(finding for finding in result["findings"] if finding["id"] == "SEC-RWX")
    assert any(".rwx" in evidence for evidence in rwx["evidence"])


def test_likely_malicious_sample_reaches_top_band(analysis) -> None:
    result = analysis("likely_malicious.exe")
    assert result["scoring"]["band"] == "likely-malicious"
    assert result["scoring"]["score"] >= result["scoring"]["thresholds"]["malicious_min"]
    assert result["scoring"]["raw_score"] >= result["scoring"]["score"]
