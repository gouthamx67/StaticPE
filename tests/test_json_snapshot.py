from __future__ import annotations

import json
from pathlib import Path

from conftest import FIXTURES, fixture_path
from staticpe.analysis.orchestrator import analyze_file

SNAPSHOTS = Path(__file__).resolve().parent / "snapshots"


def _merge(shapes: list):
    if not shapes:
        return []
    if all(isinstance(item, dict) for item in shapes):
        merged = {}
        keys = sorted({key for item in shapes for key in item})
        for key in keys:
            merged[key] = _merge([item[key] for item in shapes if key in item])
        return merged
    if all(isinstance(item, list) for item in shapes):
        nested = [value for item in shapes for value in item]
        return [_merge(nested)] if nested else []
    unique = sorted(set(shapes))
    return unique[0] if len(unique) == 1 else unique


def shape(value):
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_merge([shape(item) for item in value])] if value else []
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return "null"
    return "str"


def test_json_shape_snapshot_calc() -> None:
    result = analyze_file(fixture_path("calc.exe"))
    expected = json.loads((SNAPSHOTS / "calc_shape.json").read_text(encoding="utf-8"))
    assert shape(result) == expected


def test_json_shape_snapshot_rwx() -> None:
    result = analyze_file(fixture_path("rwx_inject.exe"))
    expected = json.loads((SNAPSHOTS / "rwx_shape.json").read_text(encoding="utf-8"))
    assert shape(result) == expected


def test_json_is_deterministic() -> None:
    first = analyze_file(fixture_path("rwx_inject.exe"))
    second = analyze_file(fixture_path("rwx_inject.exe"))
    first_json = json.dumps(first, sort_keys=True)
    second_json = json.dumps(second, sort_keys=True)
    assert first_json == second_json

    # Paths are the only input-dependent values, so the same file via the same
    # path must produce byte-identical output.
    assert json.dumps(first, indent=2) == json.dumps(second, indent=2)


def test_fixture_files_exist() -> None:
    expected = {
        "benign.sh",
        "calc.exe",
        "cmd.exe",
        "jq_macos_amd64",
        "jq_macos_arm64",
        "jq_macos_fat",
        "likely_malicious.exe",
        "sample.elf",
        "sample.c",
        "sample_upx.elf",
        "notepad.exe",
        "rwx_inject.exe",
        "signed_clean.exe",
        "stager.sh",
        "upx_sample.exe",
    }
    assert expected == {path.name for path in FIXTURES.iterdir() if path.is_file()}
