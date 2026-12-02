"""Stage 6: packer and compiler fingerprinting with explicit confidence."""

from __future__ import annotations

from staticpe.attack import technique
from staticpe.model import Finding, StageResult

try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


IMPORT_HASH_PLACEHOLDER = ""


def _label(confidence: int) -> str:
    if confidence >= 70:
        return "high"
    if confidence >= 40:
        return "medium"
    if confidence > 0:
        return "low"
    return "none"


def _entrypoint_bytes(pe: "pefile.PE", size: int = 32) -> bytes:
    try:
        return pe.get_data(int(pe.OPTIONAL_HEADER.AddressOfEntryPoint), size) or b""
    except Exception:
        return b""


def _stub_upx(ep: bytes) -> bool:
    if not ep:
        return False
    if ep.startswith(b"\x60\xbe") or ep.startswith(b"\x60\xe8"):
        return True
    # x64 UPX: push rbx/rsi/rdi/rbp; lea rsi, ...
    if ep.startswith(b"\x53\x56\x57\x55") and b"\x48\x8d" in ep[:20]:
        return True
    return False


def _stub_mpress(ep: bytes) -> bool:
    return ep.startswith(b"\x60\xe8\x00\x00\x00\x00")


def _stub_aspack(ep: bytes) -> bool:
    return ep.startswith(b"\x60\xe8\x03\x00\x00\x00")


def _stub_pushad(ep: bytes) -> bool:
    return bool(ep) and ep[0] == 0x60


FAMILIES = (
    {
        "name": "UPX",
        "sections": ("upx0", "upx1", "upx2", ".upx", ".upx0", ".upx1"),
        "stub": _stub_upx,
    },
    {
        "name": "MPRESS",
        "sections": ("mpress1", "mpress2", ".mpress1", ".mpress2"),
        "stub": _stub_mpress,
    },
    {
        "name": "ASPack",
        "sections": (".aspack", ".adata"),
        "stub": _stub_aspack,
    },
    {
        "name": "Themida",
        "sections": (".themida", ".winlice"),
        "stub": None,
    },
    {
        "name": "VMProtect",
        "sections": (".vmp0", ".vmp1"),
        "stub": None,
    },
    {
        "name": "Petite",
        "sections": (".petite",),
        "stub": None,
    },
    {
        "name": "NsPack",
        "sections": (".nsp0", ".nsp1"),
        "stub": None,
    },
    {
        "name": "RLPack",
        "sections": (".rlpack",),
        "stub": None,
    },
    {
        "name": "Enigma",
        "sections": (".enigma1", ".enigma2"),
        "stub": None,
    },
)


def _detect_packers(pe: "pefile.PE", ep: bytes) -> list[dict]:
    section_names = set()
    for section in pe.sections:
        try:
            section_names.add(section.Name.rstrip(b"\x00").decode("utf-8", errors="replace").lower())
        except Exception:
            continue

    matches: list[dict] = []
    for family in FAMILIES:
        hits = sorted(name for name in family["sections"] if name in section_names)
        stub = bool(family["stub"] and family["stub"](ep))
        confidence = 0
        evidence: list[str] = []
        if hits:
            evidence.append("section names: " + ", ".join(hits))
        if stub:
            evidence.append("entry-point stub matches")

        if len(hits) >= 2:
            confidence = 70 + min(15, 8 * (len(hits) - 2))
            if stub:
                confidence = min(100, confidence + 15)
        elif len(hits) == 1:
            confidence = 45 + (20 if stub else 0)
        elif stub:
            confidence = 40
        if confidence:
            matches.append(
                {
                    "name": family["name"],
                    "confidence": confidence,
                    "label": _label(confidence),
                    "evidence": evidence,
                }
            )

    if not matches and _stub_pushad(ep):
        matches.append(
            {
                "name": "Generic pushad entry stub",
                "confidence": 25,
                "label": "low",
                "evidence": ["entry point begins with 0x60 (pushad)"],
            }
        )

    matches.sort(key=lambda item: (-item["confidence"], item["name"]))
    return matches


def _detect_compilers(pe: "pefile.PE", data: bytes, ep: bytes) -> dict:
    imports: set[str] = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        try:
            imports.add(entry.dll.decode("utf-8", errors="replace").lower())
        except Exception:
            continue

    section_names = set()
    for section in pe.sections:
        try:
            section_names.add(section.Name.rstrip(b"\x00").decode("utf-8", errors="replace").lower())
        except Exception:
            continue

    rich = b"Rich" in data[:0x400]
    matches: list[dict] = []

    def add(name: str, confidence: int, evidence: list[str]) -> None:
        matches.append(
            {
                "name": name,
                "confidence": confidence,
                "label": _label(confidence),
                "evidence": evidence,
            }
        )

    try:
        com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        com_present = bool(com_dir.VirtualAddress and com_dir.Size)
    except (AttributeError, IndexError):
        com_present = False

    if com_present or "mscoree.dll" in imports:
        add(".NET / CLR", 90, ["COM descriptor directory or mscoree.dll import"])

    if ".gopclntab" in section_names or b"Go build ID" in data or b"go1." in data:
        add("Go", 85, ["Go build metadata or .gopclntab section"])

    if b"rustc" in data or b"core::panicking" in data or b"rust_begin_unwind" in data:
        add("Rust", 75, ["Rust panic/runtime strings"])

    if "msvbvm60.dll" in imports:
        add("Visual Basic 6", 90, ["MSVBVM60.DLL import"])

    if b"AU3!" in data:
        add("AutoIt", 90, ["AU3! script marker"])

    if b"Nullsoft" in data or b"NSIS" in data:
        add("NSIS installer", 80, ["NSIS marker string"])

    if b"PyInstaller" in data or b"MEIPASS" in data:
        add("PyInstaller", 80, ["PyInstaller runtime marker"])

    if rich:
        add(
            "Microsoft Visual C/C++ (Rich header)",
            85,
            [
                "Rich header present",
                f"linker {pe.OPTIONAL_HEADER.MajorLinkerVersion}."
                f"{pe.OPTIONAL_HEADER.MinorLinkerVersion}",
            ],
        )
    elif {"code", "data", "bss"} & section_names and (
        b"Borland" in data or "borlndmm.dll" in imports
    ):
        add("Delphi / Borland", 70, ["Borland sections or runtime import"])

    if "libgcc" in " ".join(sorted(imports)) or b"__mingw" in data or b"libgcc" in data:
        add("MinGW / GCC", 65, ["MinGW runtime markers"])

    if not matches and ep:
        add("Unknown / not fingerprinted", 10, ["no known compiler signature matched"])

    matches.sort(key=lambda item: (-item["confidence"], item["name"]))
    return {"rich_header_present": rich, "matches": matches}


def analyze(pe: "pefile.PE", data: bytes) -> StageResult:
    ep = _entrypoint_bytes(pe)
    matches = _detect_packers(pe, ep)
    compiler = _detect_compilers(pe, data, ep)

    findings: list[Finding] = []
    if matches:
        top = matches[0]
        confidence = int(top["confidence"])
        if confidence >= 70:
            weight = 22
            severity = "high"
        elif confidence >= 40:
            weight = 12
            severity = "medium"
        else:
            weight = 5
            severity = "low"
        extra = [m for m in matches[1:] if int(m["confidence"]) >= 40]
        weight += min(6, 3 * len(extra))
        evidence = [
            f"{m['name']} confidence={m['confidence']}% ({m['label']}): "
            + "; ".join(m["evidence"])
            for m in matches
        ]
        findings.append(
            Finding(
                id="PACKER",
                stage="packers",
                severity=severity,
                weight=weight,
                title=f"Packer fingerprint: {top['name']}",
                detail=(
                    "Packer detection is a confidence score, not a binary verdict. "
                    "Legitimate installers also use packers, so the score is additive "
                    "with the rest of the evidence."
                ),
                evidence=evidence,
                techniques=[technique("T1027.002")],
                kill_chain="defense_evasion",
                confidence=top["label"],
            )
        )

    data_out = {
        "matches": matches,
        "entrypoint_bytes": ep[:16].hex(" "),
        "compiler": compiler,
    }
    return StageResult(data=data_out, findings=findings)
