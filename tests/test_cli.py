from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import ROOT, SRC, fixture_path


def _make_bundle(tmp_path: Path) -> Path:
    import plistlib
    import shutil

    app = tmp_path / "Demo.app"
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "Demo",
                "CFBundleIdentifier": "com.example.demo",
                "CFBundleShortVersionString": "1.0",
            }
        )
    )
    shutil.copyfile(fixture_path("jq_macos_amd64"), macos / "Demo")
    return app


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "staticpe", *args],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_json_mode_outputs_parseable_json() -> None:
    completed = run_cli("triage", str(fixture_path("rwx_inject.exe")), "--json")
    assert completed.returncode == 0, completed.stderr
    data = json.loads(completed.stdout)
    assert data["tool"]["name"] == "staticpe"
    assert data["scoring"]["band"] == "suspicious"
    assert data["schema_version"] == "2.0"


def test_console_mode_is_table_based() -> None:
    completed = run_cli("triage", str(fixture_path("calc.exe")))
    assert completed.returncode == 0
    assert "Verdict  : CLEAN" in completed.stdout
    assert "HASHES" in completed.stdout
    assert "SCORED REASONS" in completed.stdout
    assert "+---" in completed.stdout


def test_markdown_report_contains_attack_and_kill_chain(tmp_path: Path) -> None:
    output = tmp_path / "report.md"
    completed = run_cli(
        "triage",
        str(fixture_path("likely_malicious.exe")),
        "--report",
        str(output),
        "--json",
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["scoring"]["band"] == "likely-malicious"
    report = output.read_text(encoding="utf-8")
    assert "# StaticPE triage report" in report
    assert "## MITRE ATT&CK techniques" in report
    assert "## Kill-chain mapping" in report
    assert "T1055" in report
    assert "defense_evasion" in report
    assert "## Limitations" in report


def test_bundle_json_mode(tmp_path: Path) -> None:
    completed = run_cli("triage", str(_make_bundle(tmp_path)), "--json")
    assert completed.returncode == 0, completed.stderr
    data = json.loads(completed.stdout)
    assert data["file"]["format"] == "bundle"
    assert data["file"]["main_executable"] == "Contents/MacOS/Demo"
    assert data["format_specific"]["bundle"]["identifier"] == "com.example.demo"
    assert data["format_specific"]["macho"]["filetype"] == "execute"


def test_bundle_console_and_markdown(tmp_path: Path) -> None:
    output = tmp_path / "bundle.md"
    completed = run_cli(
        "triage",
        str(_make_bundle(tmp_path)),
        "--report",
        str(output),
    )
    assert completed.returncode == 0, completed.stderr
    assert "macOS application bundle" in completed.stdout
    assert "Bundle identifier" in completed.stdout
    report = output.read_text(encoding="utf-8")
    assert "Bundle identifier" in report
    assert "Mach-O type" in report


def test_missing_file_is_a_clean_error() -> None:
    completed = run_cli("triage", "does-not-exist.exe")
    assert completed.returncode == 2
    assert "file not found" in completed.stderr
    assert completed.stdout == ""


def test_unsupported_file_is_a_clean_error(tmp_path: Path) -> None:
    path = tmp_path / "unknown.bin"
    path.write_bytes(b"\x00\x01\x02\x03")
    completed = run_cli("triage", str(path))
    assert completed.returncode == 2
    assert "unsupported file format" in completed.stderr


def test_version() -> None:
    completed = run_cli("--version")
    assert completed.returncode == 0
    assert "staticpe 2.0.0" in completed.stdout
