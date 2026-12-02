from __future__ import annotations

from staticpe.attack import KILL_CHAIN_STAGES
from staticpe.model import Finding


def test_attack_and_kill_chain_tables_are_built(analysis) -> None:
    result = analysis("likely_malicious.exe")

    attack_ids = {entry["id"] for entry in result["attack"]}
    assert {"T1055", "T1059.001", "T1543.003", "T1071.001"}.issubset(attack_ids)

    stage_names = [entry["stage"] for entry in result["kill_chain"]]
    assert stage_names == [stage for stage, _ in KILL_CHAIN_STAGES]
    stages = {entry["stage"]: entry for entry in result["kill_chain"]}
    assert stages["execution"]["finding_ids"]
    assert stages["persistence"]["finding_ids"]
    assert stages["defense_evasion"]["finding_ids"]
    assert stages["command_and_control"]["finding_ids"]
    assert stages["delivery"]["finding_ids"]


def test_every_stage_finding_belongs_to_that_stage(analysis) -> None:
    result = analysis("rwx_inject.exe")
    for entry in result["kill_chain"]:
        for finding_id in entry["finding_ids"]:
            finding = next(
                item for item in result["findings"] if item["id"] == finding_id
            )
            assert finding["kill_chain"] == entry["stage"]
            assert finding["weight"] != 0
