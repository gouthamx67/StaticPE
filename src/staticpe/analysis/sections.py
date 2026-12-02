"""Stage 3: section table plus entropy and permission heuristics."""

from __future__ import annotations

from staticpe.analysis.common import shannon_entropy
from staticpe.attack import technique
from staticpe.model import Finding, StageResult

try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000
SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080

HIGH_ENTROPY = 7.2
MEDIUM_ENTROPY = 6.9

CODE_SECTION_NAMES = {".text", "text", "code", ".code", ".textbss"}

# Section names that are normal on Windows and on common toolchains.
STANDARD_SECTION_NAMES = {
    ".text",
    "text",
    "code",
    ".code",
    ".data",
    "data",
    ".rdata",
    "rdata",
    ".idata",
    "idata",
    ".edata",
    "edata",
    ".pdata",
    "pdata",
    ".xdata",
    "xdata",
    ".bss",
    "bss",
    ".rsrc",
    "rsrc",
    ".reloc",
    "reloc",
    ".tls",
    "tls",
    ".crt",
    "crt",
    ".debug",
    "debug",
    ".didat",
    "didat",
    ".didata",
    ".sdata",
    "sdata",
    ".srdata",
    ".gfids",
    ".giats",
    ".00cfg",
    ".voltbl",
    ".ndata",
    ".orpc",
    ".rdata$zzz",
}

PACKER_SECTION_NAMES = {
    "upx0",
    "upx1",
    "upx2",
    ".upx",
    ".upx0",
    ".upx1",
    "mpress1",
    "mpress2",
    ".mpress1",
    ".mpress2",
    ".aspack",
    ".adata",
    ".packed",
    ".petite",
    ".themida",
    ".winlice",
    ".vmp0",
    ".vmp1",
    ".nsp0",
    ".nsp1",
    ".rlpack",
    ".enigma1",
    ".enigma2",
    ".perplex",
    ".ccg",
    ".bbt",
    ".taz",
    ".y0da",
    ".sing",
    ".seau",
}


def _section_name(section: "pefile.SectionStructure") -> str:
    try:
        return section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
    except Exception:
        return ""


def _is_standard_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in STANDARD_SECTION_NAMES:
        return True
    # Windows compilers can encode long section names as /<decimal string-table index>.
    if lowered.startswith("/") and lowered[1:].isdigit():
        return True
    return False


def _flags(characteristics: int) -> list[str]:
    flags: list[str] = []
    if characteristics & SCN_MEM_READ:
        flags.append("R")
    if characteristics & SCN_MEM_WRITE:
        flags.append("W")
    if characteristics & SCN_MEM_EXECUTE:
        flags.append("X")
    return flags


def _locate_entrypoint(sections: list[dict], entrypoint_rva: int) -> dict | None:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= entrypoint_rva < start + span:
            return section
    return None


def analyze(pe: "pefile.PE") -> StageResult:
    raw_sections = list(pe.sections)
    sections: list[dict] = []

    for section in raw_sections:
        name = _section_name(section)
        virtual_size = int(section.Misc_VirtualSize)
        raw_size = int(section.SizeOfRawData)
        try:
            payload = section.get_data()
        except Exception:
            payload = b""
        entropy = shannon_entropy(payload)
        characteristics = int(section.Characteristics)
        flags = _flags(characteristics)
        ratio = (virtual_size / raw_size) if raw_size else None
        sections.append(
            {
                "name": name,
                "virtual_address": int(section.VirtualAddress),
                "virtual_size": virtual_size,
                "raw_size": raw_size,
                "raw_pointer": int(section.PointerToRawData),
                "characteristics": f"0x{characteristics:08x}",
                "flags": "".join(flags),
                "readable": bool(characteristics & SCN_MEM_READ),
                "writable": bool(characteristics & SCN_MEM_WRITE),
                "executable": bool(characteristics & SCN_MEM_EXECUTE),
                "code": bool(characteristics & SCN_CNT_CODE),
                "uninitialized": bool(characteristics & SCN_CNT_UNINITIALIZED_DATA),
                "entropy": round(entropy, 4),
                "raw_virtual_ratio": round(ratio, 3) if ratio is not None else None,
            }
        )

    entrypoint_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    ep_section = _locate_entrypoint(sections, entrypoint_rva)

    findings: list[Finding] = []

    # Executable + writable sections. This is the classic unpacking/injection
    # trampoline indicator, though JIT engines can legitimately create them.
    rwx = [s for s in sections if s["writable"] and s["executable"]]
    if rwx:
        weight = 10 + min(4, 2 * (len(rwx) - 1))
        findings.append(
            Finding(
                id="SEC-RWX",
                stage="sections",
                severity="high",
                weight=weight,
                title="Writable and executable section",
                detail=(
                    "A section marked RWX lets the image modify code at runtime. "
                    "Packers and process-injection stubs commonly need this."
                ),
                evidence=[
                    f"{s['name'] or '<unnamed>'} flags={s['flags'] or '-'} "
                    f"raw={s['raw_size']} virtual={s['virtual_size']}"
                    for s in rwx
                ],
                techniques=[technique("T1055"), technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    high_entropy = [s for s in sections if s["entropy"] >= HIGH_ENTROPY]
    if high_entropy:
        weight = 8 + min(8, 4 * (len(high_entropy) - 1))
        findings.append(
            Finding(
                id="SEC-HIGH-ENTROPY",
                stage="sections",
                severity="medium",
                weight=weight,
                title="High-entropy section",
                detail=(
                    "Entropy at or above 7.2 bits/byte is consistent with compressed "
                    "or encrypted content. Compressed resources can also reach it."
                ),
                evidence=[
                    f"{s['name'] or '<unnamed>'} entropy={s['entropy']:.2f}"
                    for s in high_entropy
                ],
                techniques=[technique("T1027.002")],
                kill_chain="defense_evasion",
            )
        )

    mismatch: list[str] = []
    for s in sections:
        lowered = s["name"].lower()
        if (
            s["raw_size"] == 0
            and s["virtual_size"] > 0
            and s["executable"]
            and lowered not in {".bss", "bss"}
        ):
            mismatch.append(
                f"{s['name'] or '<unnamed>'} raw=0 virtual={s['virtual_size']} (unbacked executable)"
            )
        elif (
            s["raw_size"] >= 0x200
            and s["virtual_size"] > s["raw_size"] * 2
            and s["virtual_size"] - s["raw_size"] > 0x1000
        ):
            mismatch.append(
                f"{s['name'] or '<unnamed>'} raw={s['raw_size']} virtual={s['virtual_size']}"
            )
    if mismatch:
        findings.append(
            Finding(
                id="SEC-SIZE-MISMATCH",
                stage="sections",
                severity="medium",
                weight=4 + min(2, len(mismatch) - 1),
                title="Raw/virtual size mismatch",
                detail=(
                    "Large unbacked virtual ranges are typical of packers that "
                    "decompress into memory at runtime."
                ),
                evidence=mismatch,
                techniques=[technique("T1027.002")],
                kill_chain="defense_evasion",
            )
        )

    packer_named = [
        s for s in sections if s["name"].lower() in PACKER_SECTION_NAMES
    ]
    nonstandard = [
        s
        for s in sections
        if s["name"]
        and s["name"].lower() not in PACKER_SECTION_NAMES
        and not _is_standard_name(s["name"])
    ]
    if packer_named or nonstandard:
        evidence = [
            f"{s['name']} (known packer section)" for s in packer_named
        ] + [f"{s['name']} (non-standard name)" for s in nonstandard[:6]]
        findings.append(
            Finding(
                id="SEC-NAMES",
                stage="sections",
                severity="low",
                weight=4 if packer_named else min(4, 2 * len(nonstandard)),
                title="Suspicious or non-standard section names",
                detail=(
                    "Known packer section names are strong hints. Non-standard names "
                    "are weak on their own and are common in custom toolchains."
                ),
                evidence=evidence,
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if ep_section is None:
        findings.append(
            Finding(
                id="SEC-EP-UNMAPPED",
                stage="sections",
                severity="high",
                weight=8,
                title="Entry point does not map to a section",
                detail="The entry point RVA falls outside every declared section.",
                evidence=[f"AddressOfEntryPoint=0x{entrypoint_rva:x}"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )
    else:
        name = ep_section["name"]
        standard_code = (
            name.lower() in CODE_SECTION_NAMES and ep_section["executable"]
        )
        if not standard_code:
            findings.append(
                Finding(
                    id="SEC-EP-NON-TEXT",
                    stage="sections",
                    severity="medium",
                    weight=6,
                    title="Entry point is outside a standard code section",
                    detail=(
                        "The entry point does not land in .text (or an equivalent, "
                        "executable code section), which is common in packed samples."
                    ),
                    evidence=[
                        f"entrypoint=0x{entrypoint_rva:x} section={name or '<unnamed>'} "
                        f"flags={ep_section['flags'] or '-'}"
                    ],
                    techniques=[technique("T1027.002")],
                    kill_chain="defense_evasion",
                )
            )

    if len(sections) > 96:
        findings.append(
            Finding(
                id="SEC-COUNT",
                stage="sections",
                severity="low",
                weight=8,
                title="Unusually high section count",
                detail="A very large section table can indicate a malformed or padded image.",
                evidence=[f"NumberOfSections={len(sections)}"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    data = {
        "count": len(sections),
        "entrypoint_rva": entrypoint_rva,
        "entrypoint_section": ep_section["name"] if ep_section else None,
        "sections": sections,
    }
    return StageResult(data=data, findings=findings)
