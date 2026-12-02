from __future__ import annotations

from staticpe.analysis.imports import canonical_api


def test_aw_suffix_normalisation() -> None:
    assert canonical_api("RegSetValueExW") == "RegSetValueEx"
    assert canonical_api("CreateProcessA") == "CreateProcess"
    assert canonical_api("ShellExecuteExW") == "ShellExecuteEx"
    assert canonical_api("VirtualAllocEx") == "VirtualAllocEx"
    assert canonical_api("NotARealApi") is None


def test_capabilities_are_grouped_and_mapped(analysis) -> None:
    result = analysis("rwx_inject.exe")
    capabilities = {item["key"]: item for item in result["imports"]["capabilities"]}

    assert set(capabilities) == {
        "process_injection",
        "persistence",
        "credential_access",
        "anti_analysis",
        "execution",
        "networking",
    }
    injection = capabilities["process_injection"]
    assert injection["matched"] is True
    assert set(injection["matched_apis"]) == {
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
    }
    assert injection["weight"] > 0
    assert injection["techniques"][0]["id"] == "T1055"
    assert injection["kill_chain"] == "defense_evasion"


def test_every_import_hit_maps_to_attack(analysis) -> None:
    result = analysis("likely_malicious.exe")
    for capability in result["imports"]["capabilities"]:
        if not capability["matched"]:
            continue
        assert capability["techniques"], capability["key"]
        for technique in capability["techniques"]:
            assert technique["id"].startswith("T")
            assert technique["kill_chain"]


def test_benign_imports_do_not_trigger_injection(analysis) -> None:
    result = analysis("notepad.exe")
    capabilities = {item["key"]: item for item in result["imports"]["capabilities"]}
    assert capabilities["process_injection"]["matched"] is False
    assert capabilities["credential_access"]["matched"] is False
