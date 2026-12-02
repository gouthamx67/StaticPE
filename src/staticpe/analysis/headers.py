"""Stage 2: COFF/optional header parsing and header-level anomalies."""

from __future__ import annotations

import datetime as _dt

from staticpe.attack import technique
from staticpe.model import Finding, StageResult

try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


MACHINES = {
    0x014C: "x86",
    0x0166: "MIPS",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0x0200: "IA64",
    0x8664: "x86-64",
    0xAA64: "ARM64",
}

SUBSYSTEMS = {
    0: "unknown",
    1: "native",
    2: "windows-gui",
    3: "windows-console",
    5: "os2-console",
    7: "posix-console",
    8: "native-windows",
    9: "windows-ce",
    10: "efi-application",
    11: "efi-boot-service-driver",
    12: "efi-runtime-driver",
    13: "efi-rom",
    14: "xbox",
    16: "windows-boot-application",
}

# Deterministic plausibility window. Using a fixed horizon keeps output
# reproducible instead of changing with the wall clock.
MIN_PLAUSIBLE_TS = 631152000  # 1990-01-01T00:00:00Z
MAX_PLAUSIBLE_TS = 2051222400  # 2035-01-01T00:00:00Z

IMAGE_DIRECTORY_ENTRY_SECURITY = 4


def _timestamp_iso(timestamp: int) -> str:
    try:
        return _dt.datetime.fromtimestamp(timestamp, _dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return "invalid"


def _security_directory(pe: "pefile.PE") -> tuple[bool, int, int]:
    try:
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[IMAGE_DIRECTORY_ENTRY_SECURITY]
        return bool(directory.VirtualAddress and directory.Size), int(
            directory.VirtualAddress
        ), int(directory.Size)
    except (AttributeError, IndexError):
        return False, 0, 0


def _rich_header_present(data: bytes) -> bool:
    # The Rich structure lives in the DOS stub, before the PE signature.
    head = data[:0x400]
    return b"Rich" in head


def analyze(data: bytes, pe: "pefile.PE") -> StageResult:
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER

    machine = int(fh.Machine)
    timestamp = int(fh.TimeDateStamp)
    subsystem = int(oh.Subsystem)
    entrypoint_rva = int(oh.AddressOfEntryPoint)
    number_of_sections = int(fh.NumberOfSections)
    signature_present, signature_offset, signature_size = _security_directory(pe)

    anomalies: list[str] = []
    if timestamp == 0:
        anomalies.append("zero compile timestamp")
    elif timestamp < MIN_PLAUSIBLE_TS:
        anomalies.append("compile timestamp predates 1990")
    elif timestamp > MAX_PLAUSIBLE_TS:
        anomalies.append("compile timestamp is beyond the 2035 plausibility horizon")
    if not (0 <= entrypoint_rva < 0xFFFFFFFF):
        anomalies.append("entry point RVA is outside the 32-bit address range")

    data_out = {
        "machine": MACHINES.get(machine, f"unknown(0x{machine:04x})"),
        "machine_hex": f"0x{machine:04x}",
        "compile_timestamp": timestamp,
        "compile_timestamp_iso": _timestamp_iso(timestamp),
        "timestamp_anomalies": anomalies,
        "subsystem": SUBSYSTEMS.get(subsystem, f"unknown({subsystem})"),
        "subsystem_value": subsystem,
        "entrypoint_rva": entrypoint_rva,
        "entrypoint_va": int(oh.ImageBase) + entrypoint_rva,
        "image_base": int(oh.ImageBase),
        "number_of_sections": number_of_sections,
        "file_alignment": int(oh.FileAlignment),
        "section_alignment": int(oh.SectionAlignment),
        "size_of_image": int(oh.SizeOfImage),
        "size_of_headers": int(oh.SizeOfHeaders),
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "dll_characteristics": f"0x{int(oh.DllCharacteristics):04x}",
        "is_dll": bool(fh.Characteristics & 0x2000),
        "is_driver": subsystem in (1, 12),
        "signature_present": signature_present,
        "signature_offset": signature_offset,
        "signature_size": signature_size,
        "rich_header_present": _rich_header_present(data),
    }

    findings: list[Finding] = []

    if anomalies:
        findings.append(
            Finding(
                id="HDR-TIMESTAMP",
                stage="headers",
                severity="low",
                weight=5,
                title="Implausible compile timestamp",
                detail="; ".join(anomalies)
                + ". Timestomping and reproducible/repacked builds both produce this.",
                evidence=[f"TimeDateStamp={timestamp} ({_timestamp_iso(timestamp)})"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if number_of_sections == 0:
        findings.append(
            Finding(
                id="HDR-NO-SECTIONS",
                stage="headers",
                severity="high",
                weight=20,
                title="PE has no sections",
                detail="A normal Windows image contains at least one section.",
                evidence=[f"NumberOfSections={number_of_sections}"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if entrypoint_rva == 0 and not data_out["is_dll"]:
        findings.append(
            Finding(
                id="HDR-EP-ZERO",
                stage="headers",
                severity="low",
                weight=4,
                title="Executable has a zero entry point",
                detail=(
                    "Entry point RVA 0 is normal for some DLLs but unusual for an EXE; "
                    "it can indicate a corrupted or deliberately malformed image."
                ),
                evidence=["AddressOfEntryPoint=0"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if subsystem not in SUBSYSTEMS:
        findings.append(
            Finding(
                id="HDR-UNKNOWN-SUBSYSTEM",
                stage="headers",
                severity="low",
                weight=3,
                title="Unknown subsystem value",
                detail="The optional header declares a subsystem value not defined by PE/COFF.",
                evidence=[f"Subsystem={subsystem}"],
                techniques=[technique("T1036")],
                kill_chain="defense_evasion",
            )
        )

    if signature_present:
        findings.append(
            Finding(
                id="HDR-SIGNATURE-PRESENT",
                stage="signature",
                severity="info",
                weight=-5,
                title="Embedded Authenticode signature table present",
                detail=(
                    "A security directory is present, but the signature is not validated: "
                    "StaticPE does not verify the certificate chain. Treat this only "
                    "as a mild mitigating signal."
                ),
                evidence=[
                    f"security directory size={signature_size} at file offset 0x{signature_offset:x}"
                ],
                kill_chain=None,
            )
        )

    return StageResult(data=data_out, findings=findings)
