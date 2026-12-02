"""Detect file format, run every stage, and assemble one result document."""

from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Callable

import pefile

from staticpe import __version__
from staticpe.analysis import (
    elf,
    hashes,
    headers,
    imports,
    macho,
    packers,
    scoring,
    script,
    sections,
    strings,
)
from staticpe.formats import (
    BUNDLE,
    ELF,
    MACHO,
    PE,
    SCRIPT,
    UNKNOWN,
    detect_format,
    format_label,
)
from staticpe.mapping import build_attack_table, build_kill_chain_table
from staticpe.model import Finding, FormatResult, StageResult, sort_findings

SCHEMA_VERSION = "2.0"

STAGE_ORDER = [
    "hashes",
    "headers",
    "sections",
    "imports",
    "strings",
    "packers",
    "scoring",
]


class AnalysisError(Exception):
    """Raised when a file cannot be parsed as a supported format."""


def _run_stage(
    name: str,
    func: Callable[..., StageResult],
    *args,
) -> StageResult:
    try:
        return func(*args)
    except Exception as exc:  # a bad stage must not hide the rest of the report
        return StageResult(
            data={},
            findings=[],
            warnings=[f"{name} stage failed: {type(exc).__name__}: {exc}"],
        )


def _base_document(path: Path, data: bytes, fmt: str) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {
            "name": "staticpe",
            "version": __version__,
            "mode": "static-only",
            "network": "disabled",
            "execution": "disabled",
        },
        "file": {
            "path": str(path),
            "name": path.name,
            "suffix": path.suffix.lower(),
            "size": len(data),
            "format": fmt,
            "format_label": format_label(fmt),
        },
    }


def _finish_document(
    document: dict,
    stage_results: dict[str, StageResult],
    *,
    format_result: FormatResult | None = None,
    extra_warnings: list[str] | None = None,
) -> dict:
    all_findings = []
    warnings: list[str] = list(extra_warnings or [])
    for stage_name, result in stage_results.items():
        all_findings.extend(result.findings)
        for warning in result.warnings:
            warnings.append(f"{stage_name}: {warning}")
    if format_result is not None:
        all_findings.extend(format_result.findings)
        for warning in format_result.warnings:
            warnings.append(f"format: {warning}")

    findings = sort_findings(all_findings)
    verdict = scoring.score(findings)

    try:
        attack_table = build_attack_table(findings)
        kill_chain = build_kill_chain_table(findings)
    except Exception as exc:  # pragma: no cover - defensive
        attack_table = []
        kill_chain = []
        warnings.append(f"mapping stage failed: {type(exc).__name__}: {exc}")

    document.update(
        {
            "hashes": stage_results["hashes"].data,
            "headers": stage_results["headers"].data,
            "sections": stage_results["sections"].data,
            "imports": stage_results["imports"].data,
            "strings": stage_results["strings"].data,
            "packer": stage_results["packers"].data,
            "scoring": verdict,
            "attack": attack_table,
            "kill_chain": kill_chain,
            "findings": [finding.to_dict() for finding in findings],
            "diagnostics": {
                "warnings": warnings,
                "errors": [],
                "stage_order": STAGE_ORDER,
            },
        }
    )
    if format_result is not None:
        document["format_specific"] = format_result.extra
    else:
        document["format_specific"] = {}
    return document


def _analyze_pe(path: Path, data: bytes, document: dict) -> dict:
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        raise AnalysisError(f"not a valid PE file: {exc}") from exc
    except Exception as exc:
        raise AnalysisError(f"could not parse PE file: {type(exc).__name__}: {exc}") from exc

    try:
        stage_results: dict[str, StageResult] = {}
        stage_results["hashes"] = _run_stage("hashes", hashes.analyze, data, pe)
        stage_results["headers"] = _run_stage("headers", headers.analyze, data, pe)
        stage_results["sections"] = _run_stage("sections", sections.analyze, pe)
        stage_results["imports"] = _run_stage("imports", imports.analyze, pe)
        stage_results["packers"] = _run_stage("packers", packers.analyze, pe, data)
        # strings comes fifth in the public stage order but is independent of pefile.
        stage_results["strings"] = _run_stage("strings", strings.analyze, data)
        return _finish_document(document, stage_results)
    finally:
        pe.close()


def _analyze_format(
    path: Path, data: bytes, fmt: str, file_mode: int | None, document: dict
) -> dict:
    if fmt not in (ELF, MACHO, SCRIPT):
        raise AnalysisError(f"unsupported file format: {fmt}")

    try:
        if fmt == ELF:
            format_result = elf.analyze(data, file_mode=file_mode)
        elif fmt == MACHO:
            format_result = macho.analyze(data, file_mode=file_mode)
        else:
            format_result = script.analyze(data, path=path, file_mode=file_mode)
    except AnalysisError:
        raise
    except Exception as exc:
        raise AnalysisError(
            f"could not parse {format_label(fmt)} file: {type(exc).__name__}: {exc}"
        ) from exc

    stage_results = {
        "hashes": _run_stage("hashes", hashes.analyze, data),
        "headers": StageResult(data=format_result.headers),
        "sections": StageResult(data=format_result.sections),
        "imports": StageResult(data=format_result.imports),
        "strings": _run_stage("strings", strings.analyze, data),
        "packers": StageResult(data=format_result.packer),
    }
    return _finish_document(document, stage_results, format_result=format_result)


def _bundle_size(path: Path) -> int:
    total = 0
    for entry in path.rglob("*"):
        try:
            if entry.is_file() and not entry.is_symlink():
                total += entry.stat().st_size
        except OSError:
            continue
    return total


def _analyze_bundle(path: Path) -> dict:
    info_path = path / "Contents" / "Info.plist"
    if not info_path.is_file():
        raise AnalysisError(
            "path is a directory; expected a macOS .app bundle with Contents/Info.plist"
        )
    try:
        info = plistlib.loads(info_path.read_bytes())
    except Exception as exc:
        raise AnalysisError(f"could not parse Info.plist: {type(exc).__name__}: {exc}") from exc
    if not isinstance(info, dict):
        raise AnalysisError("Info.plist root is not a dictionary")

    executable_name = info.get("CFBundleExecutable")
    macos_dir = path / "Contents" / "MacOS"
    if executable_name:
        if "/" in executable_name or "\\" in executable_name or executable_name in {".", ".."}:
            raise AnalysisError(f"unsafe CFBundleExecutable value: {executable_name!r}")
        executable = macos_dir / executable_name
    else:
        candidates = sorted(item for item in macos_dir.glob("*") if item.is_file())
        if not candidates:
            raise AnalysisError("bundle has no Contents/MacOS executable")
        executable = candidates[0]
    if not executable.is_file():
        raise AnalysisError(f"bundle executable not found: {executable}")

    try:
        result = analyze_file(executable)
    except AnalysisError as exc:
        raise AnalysisError(f"bundle main executable could not be analyzed: {exc}") from exc

    total_size = _bundle_size(path)
    result["file"].update(
        {
            "path": str(path),
            "name": path.name,
            "suffix": path.suffix.lower(),
            "size": total_size,
            "format": BUNDLE,
            "format_label": format_label(BUNDLE),
            "main_executable": str(executable.relative_to(path)),
            "main_executable_size": executable.stat().st_size,
        }
    )
    bundles = sorted(
        item.name for item in (path / "Contents" / "Frameworks").glob("*")
    ) if (path / "Contents" / "Frameworks").is_dir() else []
    resources = sorted(
        item.name for item in (path / "Contents" / "Resources").glob("*")
    ) if (path / "Contents" / "Resources").is_dir() else []
    result.setdefault("format_specific", {})["bundle"] = {
        "identifier": info.get("CFBundleIdentifier"),
        "version": info.get("CFBundleShortVersionString")
        or info.get("CFBundleVersion"),
        "executable": info.get("CFBundleExecutable"),
        "main_executable": str(executable.relative_to(path)),
        "minimum_os": info.get("LSMinimumSystemVersion"),
        "frameworks": bundles,
        "resources": resources,
        "info_plist_keys": sorted(str(key) for key in info),
    }
    result["diagnostics"]["warnings"].append(
        f"bundle: analyzed Contents/MacOS/{executable.name}; frameworks and resources are listed but not recursively analyzed"
    )
    return result


def analyze_file(path: str | Path) -> dict:
    path = Path(path)
    if path.is_dir():
        return _analyze_bundle(path)
    data = path.read_bytes()
    fmt = detect_format(data, path)
    document = _base_document(path, data, fmt)
    if fmt == PE:
        return _analyze_pe(path, data, document)
    if fmt in (ELF, MACHO, SCRIPT):
        try:
            file_mode = path.stat().st_mode
        except OSError:
            file_mode = None
        return _analyze_format(path, data, fmt, file_mode, document)
    if fmt == UNKNOWN:
        raise AnalysisError(
            "unsupported file format (expected Windows PE, Linux ELF, "
            "macOS Mach-O, or a text script)"
        )
    raise AnalysisError(f"unsupported file format: {fmt}")
