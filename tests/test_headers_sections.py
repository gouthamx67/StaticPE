from __future__ import annotations

import math

from staticpe.analysis.sections import shannon_entropy
from staticpe.analysis import headers as header_stage


def test_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 100) == 0.0
    assert math.isclose(shannon_entropy(bytes(range(256))), 8.0, rel_tol=1e-9)


def test_header_fields_and_section_table(analysis) -> None:
    result = analysis("rwx_inject.exe")
    headers = result["headers"]
    sections = result["sections"]

    assert headers["machine"] == "x86"
    assert headers["subsystem"] == "windows-console"
    assert headers["entrypoint_rva"] == 0x4000
    assert headers["number_of_sections"] == 4
    assert headers["compile_timestamp_iso"] == "2024-05-01T00:00:00Z"
    assert headers["timestamp_anomalies"] == []

    assert sections["count"] == 4
    assert sections["entrypoint_section"] == ".rwx"
    for section in sections["sections"]:
        assert {
            "name",
            "virtual_size",
            "raw_size",
            "raw_pointer",
            "entropy",
            "flags",
            "writable",
            "executable",
        }.issubset(section)


def test_future_timestamp_is_flagged(analysis) -> None:
    result = analysis("likely_malicious.exe")
    assert result["headers"]["compile_timestamp"] == 0
    assert result["headers"]["timestamp_anomalies"]
    finding = next(
        finding for finding in result["findings"] if finding["id"] == "HDR-TIMESTAMP"
    )
    assert finding["weight"] > 0


def test_timestamp_plausibility_window_is_deterministic() -> None:
    assert header_stage.MIN_PLAUSIBLE_TS == 631152000
    assert header_stage.MAX_PLAUSIBLE_TS == 2051222400
