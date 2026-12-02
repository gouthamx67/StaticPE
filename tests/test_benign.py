from __future__ import annotations

import pytest

from conftest import fixture_path
from staticpe.analysis.orchestrator import analyze_file


@pytest.mark.parametrize("name", ["notepad.exe", "calc.exe", "cmd.exe"])
def test_benign_windows_binaries_are_clean(name: str) -> None:
    result = analyze_file(fixture_path(name))
    scoring = result["scoring"]

    assert scoring["band"] == "clean"
    assert scoring["score"] <= scoring["thresholds"]["clean_max"]
    assert scoring["verdict_line"].startswith("CLEAN")
    assert any(
        reason["finding_id"] == "IMP-PROCESS_INJECTION"
        for reason in scoring["reasons"]
    ) is False
    # Every reason must carry the weight that moved the score.
    assert all(reason["weight"] != 0 for reason in scoring["reasons"])


def test_notepad_has_no_packer_or_rwx_findings(analysis) -> None:
    result = analysis("notepad.exe")
    ids = {finding["id"] for finding in result["findings"]}
    assert "PACKER" not in ids
    assert "SEC-RWX" not in ids
    assert result["packer"]["matches"] == []


def test_cmd_is_a_valid_console_pe(analysis) -> None:
    result = analysis("cmd.exe")
    assert result["headers"]["machine"] in {"x86", "x86-64"}
    assert result["headers"]["subsystem"] == "windows-console"
    assert result["headers"]["number_of_sections"] > 0
