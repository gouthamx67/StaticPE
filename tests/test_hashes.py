from __future__ import annotations

import re

from conftest import fixture_path
from staticpe.analysis.orchestrator import analyze_file


def test_known_calc_fixture_hashes() -> None:
    result = analyze_file(fixture_path("calc.exe"))
    hashes = result["hashes"]

    assert hashes["md5"] == "f316ab2376fd879eca509dc7a57a9563"
    assert hashes["sha1"] == "e5d6d8e5686185640d6cbc2b5052e166766322e4"
    assert hashes["sha256"] == "b2f047f85df1a2eb6cc96308010acbbaf73ffc780fbe3787bddaededcb0b6227"
    assert hashes["imphash"] == "8c9e0d5b4adfff5d638f451f569b5519"


def test_all_four_hashes_are_present_and_well_formed(analysis) -> None:
    result = analysis("rwx_inject.exe")
    hashes = result["hashes"]

    assert re.fullmatch(r"[0-9a-f]{32}", hashes["md5"])
    assert re.fullmatch(r"[0-9a-f]{40}", hashes["sha1"])
    assert re.fullmatch(r"[0-9a-f]{64}", hashes["sha256"])
    assert re.fullmatch(r"[0-9a-f]{32}", hashes["imphash"])
