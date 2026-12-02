from __future__ import annotations

import json

import pytest

from conftest import fixture_path
from staticpe.analysis.macho import MachOError, analyze as analyze_macho
from staticpe.analysis.orchestrator import AnalysisError, analyze_file
from staticpe.formats import BUNDLE, ELF, MACHO, PE, SCRIPT, detect_format


def test_detect_format_fixtures() -> None:
    assert detect_format(fixture_path("calc.exe").read_bytes(), "calc.exe") == PE
    assert detect_format(fixture_path("sample.elf").read_bytes(), "sample.elf") == ELF
    assert (
        detect_format(fixture_path("jq_macos_amd64").read_bytes(), "jq_macos_amd64")
        == MACHO
    )
    assert detect_format(fixture_path("benign.sh").read_bytes(), "benign.sh") == SCRIPT


def test_elf_clean_binary(analysis) -> None:
    result = analysis("sample.elf")
    assert result["file"]["format"] == ELF
    assert result["file"]["format_label"] == "Linux/Unix ELF"
    assert result["headers"]["format"] == "elf"
    assert result["headers"]["bits"] == 64
    assert result["headers"]["machine"] == "x86-64"
    assert result["headers"]["section_count"] > 0
    assert result["headers"]["pie"] is True
    assert result["headers"]["nx"] is True
    assert result["sections"]["count"] > 0
    assert result["imports"]["total_functions"] > 0
    assert result["scoring"]["band"] == "clean"
    assert not any(finding["id"] == "PACKER" for finding in result["findings"])
    assert result["format_specific"]["elf"]["needed_libraries"]


def test_elf_upx_is_suspicious(analysis) -> None:
    result = analysis("sample_upx.elf")
    ids = {finding["id"] for finding in result["findings"]}
    assert result["file"]["format"] == ELF
    assert result["scoring"]["band"] == "suspicious"
    assert result["scoring"]["score"] >= 30
    assert {"PACKER", "SEC-HIGH-ENTROPY", "ELF-NO-SECTIONS"} <= ids
    assert result["packer"]["matches"][0]["name"] == "UPX"
    assert result["headers"]["section_count"] == 0


def test_macho_thin_amd64(analysis) -> None:
    result = analysis("jq_macos_amd64")
    assert result["file"]["format"] == MACHO
    assert result["headers"]["format"] == "macho"
    assert result["headers"]["type"] == "execute"
    assert result["headers"]["machine"] == "x86-64"
    assert result["headers"]["bits"] == 64
    assert result["headers"]["platform"] == "macOS"
    assert result["headers"]["fat"] is False
    assert result["headers"]["pie"] is True
    assert result["sections"]["count"] > 0
    assert "/usr/lib/libSystem.B.dylib" in result["headers"]["needed_libraries"]
    assert result["imports"]["total_functions"] > 0
    assert result["scoring"]["band"] == "clean"


def test_macho_thin_arm64(analysis) -> None:
    result = analysis("jq_macos_arm64")
    assert result["file"]["format"] == MACHO
    assert result["headers"]["machine"] == "ARM64"
    assert result["headers"]["signature_present"] is True
    assert result["headers"]["min_os"]
    assert result["scoring"]["band"] == "clean"


def test_macho_fat_binary(analysis) -> None:
    result = analysis("jq_macos_fat")
    assert result["file"]["format"] == MACHO
    assert result["headers"]["fat"] is True
    assert result["headers"]["machine"].startswith("universal")
    architectures = result["format_specific"]["macho"]["fat_architectures"]
    assert {arch["machine"] for arch in architectures} == {"x86-64", "ARM64"}
    assert len(result["format_specific"]["macho"]["slices"]) == 2
    assert result["scoring"]["band"] == "clean"


def test_script_benign_is_clean(analysis) -> None:
    result = analysis("benign.sh")
    assert result["file"]["format"] == SCRIPT
    assert result["headers"]["format"] == "script"
    assert result["headers"]["line_count"] > 0
    assert result["format_specific"]["script"]["language"] == "Shell"
    assert result["scoring"]["score"] == 0
    assert result["scoring"]["band"] == "clean"


def test_script_stager_is_malicious(analysis) -> None:
    result = analysis("stager.sh")
    ids = {finding["id"] for finding in result["findings"]}
    assert result["file"]["format"] == SCRIPT
    assert result["scoring"]["band"] == "likely-malicious"
    assert {
        "SCRIPT-DOWNLOAD-EXEC",
        "SCRIPT-PERSISTENCE",
        "SCRIPT-ENCODED",
        "SCRIPT-ANTI-ANALYSIS",
        "SCRIPT-PERMISSIONS",
    } <= ids
    indicators = result["format_specific"]["script"]["indicators"]
    assert "download-and-execute" in indicators
    assert "persistence" in indicators


def test_malformed_macho_is_rejected() -> None:
    with pytest.raises(MachOError):
        analyze_macho(b"\xcf\xfa\xed\xfe" + b"\x00" * 20)


def test_macos_app_bundle(tmp_path) -> None:
    import plistlib
    import shutil

    app = tmp_path / "Demo.app"
    macos = app / "Contents" / "MacOS"
    frameworks = app / "Contents" / "Frameworks"
    resources = app / "Contents" / "Resources"
    macos.mkdir(parents=True)
    frameworks.mkdir()
    resources.mkdir()
    (app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "Demo",
                "CFBundleIdentifier": "com.example.demo",
                "CFBundleShortVersionString": "1.2.3",
                "LSMinimumSystemVersion": "13.0",
            }
        )
    )
    shutil.copyfile(fixture_path("jq_macos_amd64"), macos / "Demo")
    (resources / "readme.txt").write_text("example", encoding="utf-8")

    result = analyze_file(app)
    assert result["file"]["format"] == BUNDLE
    assert result["file"]["format_label"] == "macOS application bundle"
    assert result["file"]["main_executable"] == "Contents/MacOS/Demo"
    bundle = result["format_specific"]["bundle"]
    assert bundle["identifier"] == "com.example.demo"
    assert bundle["version"] == "1.2.3"
    assert bundle["resources"] == ["readme.txt"]
    assert result["format_specific"]["macho"]["filetype"] == "execute"
    assert result["scoring"]["band"] == "clean"
    assert any(warning.startswith("bundle:") for warning in result["diagnostics"]["warnings"])


def test_directory_without_bundle_is_rejected(tmp_path) -> None:
    with pytest.raises(AnalysisError, match="app bundle"):
        analyze_file(tmp_path)


def test_unknown_binary_is_rejected(tmp_path) -> None:
    path = tmp_path / "unknown.bin"
    path.write_bytes(b"\x00\x01\x02\x03")
    with pytest.raises(AnalysisError, match="unsupported file format"):
        analyze_file(path)


def test_cli_json_for_elf() -> None:
    from conftest import ROOT, SRC

    import os
    import subprocess
    import sys

    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, "-m", "staticpe", "triage", str(fixture_path("sample.elf")), "--json"],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    data = json.loads(completed.stdout)
    assert data["file"]["format"] == ELF
    assert data["schema_version"] == "2.0"
