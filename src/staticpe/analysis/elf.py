"""ELF (Linux/Unix) parser and static heuristics."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from staticpe.analysis.common import (
    build_packer_data,
    build_symbol_imports,
    decode_name,
    packer_finding,
    shannon_entropy,
)
from staticpe.attack import technique
from staticpe.model import Finding, FormatResult

ELF_MAGIC = b"\x7fELF"

ETYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
EMACHINES = {
    0: "none",
    2: "SPARC",
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    42: "SuperH",
    50: "IA64",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
    258: "LoongArch",
}
OSABI = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    6: "Solaris",
    9: "FreeBSD",
    12: "OpenBSD",
    97: "ARM",
}
PTYPES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    5: "SHLIB",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}
STYPES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    10: "SHLIB",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
}
DT = {
    1: "NEEDED",
    12: "INIT",
    13: "FINI",
    14: "SONAME",
    15: "RPATH",
    22: "TEXTREL",
    23: "JMPREL",
    24: "BIND_NOW",
    25: "INIT_ARRAY",
    26: "FINI_ARRAY",
    29: "RUNPATH",
    30: "FLAGS",
    0x6FFFFFFB: "FLAGS_1",
    0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERNEEDNUM",
}
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_COMPRESSED = 0x800
SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2
HIGH_ENTROPY = 7.2


class ElfError(Exception):
    """Raised when the input cannot be parsed as ELF."""


@dataclass
class ElfHeader:
    bits: int
    endian: str
    osabi: int
    abi_version: int
    etype: int
    machine: int
    version: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int


@dataclass
class ElfSection:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int
    name_offset: int = 0
    payload: bytes = field(repr=False, default=b"")


@dataclass
class ElfSegment:
    index: int
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int


def _unpack(fmt: str, data: bytes, offset: int):
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as exc:
        raise ElfError(f"truncated ELF structure at 0x{offset:x}") from exc


def _parse_header(data: bytes) -> ElfHeader:
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise ElfError("missing ELF magic")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2):
        raise ElfError(f"unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ElfError(f"unsupported ELF endianness: {ei_data}")
    bits = 32 if ei_class == 1 else 64
    endian = "<" if ei_data == 1 else ">"
    osabi = data[7]
    abi_version = data[8]

    if bits == 32:
        values = _unpack(endian + "HHIIIIIHHHHHH", data, 16)
    else:
        values = _unpack(endian + "HHIQQQIHHHHHH", data, 16)

    return ElfHeader(
        bits=bits,
        endian=endian,
        osabi=osabi,
        abi_version=abi_version,
        etype=values[0],
        machine=values[1],
        version=values[2],
        entry=values[3],
        phoff=values[4],
        shoff=values[5],
        flags=values[6],
        ehsize=values[7],
        phentsize=values[8],
        phnum=values[9],
        shentsize=values[10],
        shnum=values[11],
        shstrndx=values[12],
    )


def _parse_sections(data: bytes, header: ElfHeader) -> list[ElfSection]:
    if header.shoff == 0 or header.shentsize == 0:
        return []
    expected = 40 if header.bits == 32 else 64
    if header.shentsize < expected:
        raise ElfError(f"section header entry too small: {header.shentsize}")

    count = header.shnum
    if count == 0:
        # e_shnum == 0 means the real count lives in section zero's sh_size.
        offset = header.shoff
        if header.bits == 32:
            first = _unpack(header.endian + "IIIIIIIIII", data, offset)
        else:
            first = _unpack(header.endian + "IIQQQQIIQQ", data, offset)
        count = first[5]
        header.shnum = count
    if count > 65535:
        raise ElfError(f"unreasonable section count: {count}")

    sections: list[ElfSection] = []
    for index in range(count):
        offset = header.shoff + index * header.shentsize
        if header.bits == 32:
            values = _unpack(header.endian + "IIIIIIIIII", data, offset)
        else:
            values = _unpack(header.endian + "IIQQQQIIQQ", data, offset)
        sections.append(
            ElfSection(
                index=index,
                name="",
                type=values[1],
                flags=values[2],
                addr=values[3],
                offset=values[4],
                size=values[5],
                link=values[6],
                info=values[7],
                addralign=values[8],
                entsize=values[9],
                name_offset=values[0],
            )
        )

    if header.shstrndx == 0xFFFF and sections:
        header.shstrndx = sections[0].link

    if 0 <= header.shstrndx < len(sections):
        names = sections[header.shstrndx]
        names_payload = _slice(data, names.offset, names.size)
        for section in sections:
            if section.type != 8:  # SHT_NOBITS has no file payload.
                section.payload = _slice(data, section.offset, section.size)
            if section.name_offset < len(names_payload):
                section.name = decode_name(names_payload[section.name_offset :])
    else:
        for section in sections:
            if section.type != 8:
                section.payload = _slice(data, section.offset, section.size)

    return sections


def _slice(data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0 or offset >= len(data):
        return b""
    return data[offset : min(len(data), offset + size)]


def _parse_segments(data: bytes, header: ElfHeader) -> list[ElfSegment]:
    if header.phoff == 0 or header.phnum == 0:
        return []
    expected = 32 if header.bits == 32 else 56
    if header.phentsize < expected:
        raise ElfError(f"program header entry too small: {header.phentsize}")
    segments = []
    for index in range(header.phnum):
        offset = header.phoff + index * header.phentsize
        if header.bits == 32:
            values = _unpack(header.endian + "IIIIIIII", data, offset)
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = values
        else:
            values = _unpack(header.endian + "IIQQQQQQ", data, offset)
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = values
        segments.append(
            ElfSegment(
                index=index,
                type=p_type,
                flags=p_flags,
                offset=p_offset,
                vaddr=p_vaddr,
                paddr=p_paddr,
                filesz=p_filesz,
                memsz=p_memsz,
                align=p_align,
            )
        )
    return segments


def _read_cstring(payload: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(payload):
        return ""
    return decode_name(payload[offset:])


def _section_by_type(sections: list[ElfSection], stype: int) -> ElfSection | None:
    for section in sections:
        if section.type == stype:
            return section
    return None


def _parse_dynamic(
    data: bytes, header: ElfHeader, sections: list[ElfSection]
) -> tuple[list[tuple[int, int]], list[str], list[str], list[str], str | None]:
    dynamic = _section_by_type(sections, 6)
    if dynamic is None:
        return [], [], [], [], None
    entries: list[tuple[int, int]] = []
    entry_size = 8 if header.bits == 32 else 16
    count = dynamic.size // entry_size if entry_size else 0
    for index in range(count):
        offset = dynamic.offset + index * entry_size
        if header.bits == 32:
            tag, value = _unpack(header.endian + "iI", data, offset)
        else:
            tag, value = _unpack(header.endian + "qQ", data, offset)
        entries.append((tag, value))
        if tag == 0:
            break

    strings = _section_by_type(sections, 3)
    if dynamic.link < len(sections):
        strings = sections[dynamic.link]
    payload = strings.payload if strings is not None else b""

    needed: list[str] = []
    rpath: list[str] = []
    runpath: list[str] = []
    soname: str | None = None
    for tag, value in entries:
        if tag == 1:
            needed.append(_read_cstring(payload, value))
        elif tag == 15:
            rpath.append(_read_cstring(payload, value))
        elif tag == 29:
            runpath.append(_read_cstring(payload, value))
        elif tag == 14:
            soname = _read_cstring(payload, value)
    return entries, needed, rpath, runpath, soname


def _parse_symbols(
    header: ElfHeader, sections: list[ElfSection]
) -> tuple[list[str], list[str], int]:
    dynsym = _section_by_type(sections, 11)
    if dynsym is None or dynsym.entsize == 0 or not dynsym.payload:
        return [], [], 0
    strings = sections[dynsym.link] if dynsym.link < len(sections) else None
    payload = strings.payload if strings is not None else b""
    entry_size = 16 if header.bits == 32 else 24
    count = dynsym.size // (dynsym.entsize or entry_size)
    imports: list[str] = []
    exports: list[str] = []
    for index in range(count):
        rel = index * (dynsym.entsize or entry_size)
        try:
            if header.bits == 32:
                st_name, _st_value, _st_size, st_info, _st_other, st_shndx = (
                    struct.unpack_from(header.endian + "IIIBBH", dynsym.payload, rel)
                )
            else:
                st_name, st_info, _st_other, st_shndx, _st_value, _st_size = (
                    struct.unpack_from(header.endian + "IBBHQQ", dynsym.payload, rel)
                )
        except struct.error:
            continue
        if st_name == 0:
            continue
        name = _read_cstring(payload, st_name)
        if not name:
            continue
        bind = st_info >> 4
        if bind not in (STB_GLOBAL, STB_WEAK):
            continue
        if st_shndx == SHN_UNDEF:
            imports.append(name)
        else:
            exports.append(name)
    return imports, exports, count


def _flags_from_section(flags: int) -> list[str]:
    out = []
    if flags & SHF_ALLOC:
        out.append("R")
    if flags & SHF_WRITE:
        out.append("W")
    if flags & SHF_EXECINSTR:
        out.append("X")
    return out


def _flags_from_segment(flags: int) -> list[str]:
    out = []
    if flags & 4:
        out.append("R")
    if flags & 2:
        out.append("W")
    if flags & 1:
        out.append("X")
    return out


def _parse_notes(data: bytes, segments: list[ElfSegment]) -> str | None:
    for segment in segments:
        if segment.type != 4 or segment.filesz <= 0:
            continue
        payload = _slice(data, segment.offset, segment.filesz)
        position = 0
        while position + 12 <= len(payload):
            namesz, descsz, ntype = struct.unpack_from("<III", payload, position)
            position += 12
            name = payload[position : position + namesz].rstrip(b"\x00")
            position += (namesz + 3) & ~3
            desc = payload[position : position + descsz]
            position += (descsz + 3) & ~3
            if name == b"GNU" and ntype == 3 and len(desc) >= 20:
                return desc[:20].hex()
        return None
    return None


def _is_pie(header: ElfHeader, segments: list[ElfSegment]) -> bool:
    return header.etype == 3 and any(segment.type == 3 for segment in segments)


def _has_symbol(sections: list[ElfSection], name: str) -> bool:
    for section in sections:
        if section.type not in (2, 11) or not section.payload:
            continue
        if name.encode() in section.payload:
            return True
    return False


def _detect_packers(
    data: bytes, sections: list[ElfSection], entry: bytes
) -> tuple[list[dict], dict]:
    section_names = {section.name.lower() for section in sections}
    matches: list[dict] = []
    if section_names & {"upx0", "upx1", "upx2", ".upx", ".upx0", "upx"} or b"UPX!" in data:
        evidence = sorted(name for name in section_names if "upx" in name)
        if b"UPX!" in data:
            evidence.append("UPX! signature")
        matches.append(
            {
                "name": "UPX",
                "confidence": 90 if evidence else 80,
                "label": "high",
                "evidence": evidence or ["UPX signature"],
            }
        )
    if section_names & {".packed", "mpress1", "mpress2", ".aspack", ".petite"}:
        matches.append(
            {
                "name": "generic packer",
                "confidence": 55,
                "label": "medium",
                "evidence": ["packer-style section names"],
            }
        )
    if entry.startswith(b"\x60\xe8") or entry.startswith(b"\x60\xe9"):
        matches.append(
            {
                "name": "generic packer",
                "confidence": 35,
                "label": "low",
                "evidence": ["pushad-style entry stub"],
            }
        )

    compiler_matches: list[dict] = []
    if b"Go build ID:" in data or b"go1." in data:
        compiler_matches.append(
            {
                "name": "Go",
                "confidence": 90,
                "label": "high",
                "evidence": ["Go build ID"],
            }
        )
    if b"rustc" in data or b".rustc" in data:
        compiler_matches.append(
            {
                "name": "Rust",
                "confidence": 75,
                "label": "high",
                "evidence": ["rustc marker"],
            }
        )
    if b"GCC: (" in data or b"clang version" in data:
        evidence = []
        if b"GCC: (" in data:
            evidence.append("GCC version string")
        if b"clang version" in data:
            evidence.append("clang version string")
        compiler_matches.append(
            {
                "name": "GCC/Clang",
                "confidence": 85,
                "label": "high",
                "evidence": evidence,
            }
        )
    if b"PyInstaller" in data or b"MEIPASS" in data:
        compiler_matches.append(
            {
                "name": "PyInstaller",
                "confidence": 90,
                "label": "high",
                "evidence": ["PyInstaller marker"],
            }
        )
    return matches, {"matches": compiler_matches}


def analyze(data: bytes, *, file_mode: int | None = None) -> FormatResult:
    header = _parse_header(data)
    sections = _parse_sections(data, header)
    segments = _parse_segments(data, header)
    dynamic, needed, rpath, runpath, soname = _parse_dynamic(data, header, sections)
    imports, exports, symbol_count = _parse_symbols(header, sections)
    build_id = _parse_notes(data, segments)

    interpreter = None
    for segment in segments:
        if segment.type == 3:
            interpreter = decode_name(_slice(data, segment.offset, segment.filesz))
            break

    section_dicts: list[dict] = []
    for section in sections:
        flags = _flags_from_section(section.flags)
        entropy = shannon_entropy(section.payload) if section.payload else 0.0
        raw_size = 0 if section.type == 8 else section.size
        ratio = (section.size / raw_size) if raw_size else None
        section_dicts.append(
            {
                "name": section.name,
                "type": STYPES.get(section.type, f"0x{section.type:x}"),
                "virtual_address": section.addr,
                "virtual_size": section.size,
                "raw_size": raw_size,
                "raw_pointer": section.offset,
                "characteristics": f"0x{section.flags:016x}",
                "flags": "".join(flags),
                "readable": bool(section.flags & SHF_ALLOC),
                "writable": bool(section.flags & SHF_WRITE),
                "executable": bool(section.flags & SHF_EXECINSTR),
                "code": bool(section.flags & SHF_EXECINSTR),
                "uninitialized": section.type == 8,
                "entropy": round(entropy, 4),
                "raw_virtual_ratio": round(ratio, 3) if ratio is not None else None,
            }
        )

    entry_section = None
    for section in sections:
        span = max(section.size, 0)
        if section.addr <= header.entry < section.addr + span:
            entry_section = section.name
            break

    executable_stack = any(segment.type == 0x6474E551 and segment.flags & 1 for segment in segments)
    nx = not executable_stack
    relro = "partial" if any(segment.type == 0x6474E552 for segment in segments) else None
    bind_now = any(tag in (24, 30, 0x6FFFFFFB) for tag, _ in dynamic)
    if relro == "partial" and bind_now:
        relro = "full"
    pie = _is_pie(header, segments)
    textrel = any(tag == 22 for tag, _ in dynamic)
    setuid = bool(file_mode is not None and (file_mode & 0o6000))
    canary = _has_symbol(sections, "__stack_chk_fail")
    fortify = _has_symbol(sections, "_chk")

    headers = {
        "format": "elf",
        "type": ETYPES.get(header.etype, f"0x{header.etype:x}"),
        "machine": EMACHINES.get(header.machine, f"EM_{header.machine}"),
        "bits": header.bits,
        "endianness": "little" if header.endian == "<" else "big",
        "os_abi": OSABI.get(header.osabi, f"ABI_{header.osabi}"),
        "abi_version": header.abi_version,
        "entrypoint_rva": header.entry,
        "entrypoint": header.entry,
        "entrypoint_section": entry_section,
        "section_count": len(sections),
        "program_header_count": len(segments),
        "interpreter": interpreter,
        "needed_libraries": needed,
        "soname": soname,
        "rpath": rpath,
        "runpath": runpath,
        "build_id": build_id,
        "pie": pie,
        "nx": nx,
        "relro": relro,
        "canary": canary,
        "fortify": fortify,
        "setuid": setuid,
        "stripped": not any(section.type == 2 for section in sections),
        "signature_present": False,
        "compile_timestamp_iso": None,
    }

    findings: list[Finding] = []
    wx_evidence: list[str] = []
    for segment in segments:
        if segment.flags & 1 and segment.flags & 2:
            wx_evidence.append(
                f"segment {PTYPES.get(segment.type, hex(segment.type))} "
                f"flags={''.join(_flags_from_segment(segment.flags))} "
                f"vaddr=0x{segment.vaddr:x} memsz={segment.memsz}"
            )
    for section in sections:
        if section.flags & SHF_WRITE and section.flags & SHF_EXECINSTR:
            wx_evidence.append(
                f"section {section.name or '<unnamed>'} flags="
                f"{''.join(_flags_from_section(section.flags))}"
            )
    if wx_evidence:
        weight = 10 + min(4, 2 * (len(wx_evidence) - 1))
        findings.append(
            Finding(
                id="SEC-RWX",
                stage="sections",
                severity="high",
                weight=weight,
                title="Writable and executable memory",
                detail=(
                    "An ELF segment or section is both writable and executable. "
                    "Packers and injected stubs commonly need this."
                ),
                evidence=wx_evidence[:8],
                techniques=[technique("T1055"), technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    high_entropy = [
        item
        for item in section_dicts
        if item["entropy"] >= HIGH_ENTROPY
        and not item["name"].lower().startswith((".debug", ".zdebug", ".gnu_debug"))
    ]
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
                    "ELF section entropy at or above 7.2 bits/byte is consistent "
                    "with compressed or encrypted content."
                ),
                evidence=[
                    f"{item['name'] or '<unnamed>'} entropy={item['entropy']:.2f}"
                    for item in high_entropy
                ],
                techniques=[technique("T1027.002")],
                kill_chain="defense_evasion",
            )
        )

    if not sections:
        findings.append(
            Finding(
                id="ELF-NO-SECTIONS",
                stage="sections",
                severity="medium",
                weight=6,
                title="No ELF section headers",
                detail=(
                    "The file has program headers but no section table. Stripping "
                    "sections is common for release binaries and also for packed "
                    "or deliberately opaque samples."
                ),
                evidence=["e_shoff=0 or e_shnum=0"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )
        segment_entropy = []
        for segment in segments:
            if segment.type != 1 or segment.filesz <= 0:
                continue
            payload = _slice(data, segment.offset, segment.filesz)
            if payload and shannon_entropy(payload) >= HIGH_ENTROPY:
                segment_entropy.append(
                    f"segment vaddr=0x{segment.vaddr:x} "
                    f"entropy={shannon_entropy(payload):.2f}"
                )
        if segment_entropy:
            findings.append(
                Finding(
                    id="SEC-HIGH-ENTROPY",
                    stage="sections",
                    severity="medium",
                    weight=8,
                    title="High-entropy load segment",
                    detail=(
                        "A loadable ELF segment is at or above 7.2 bits/byte. With "
                        "no section table, this is consistent with compressed or "
                        "encrypted content."
                    ),
                    evidence=segment_entropy,
                    techniques=[technique("T1027.002")],
                    kill_chain="defense_evasion",
                )
            )

    suspicious_rpaths = [
        value
        for value in rpath + runpath
        if not value
        or value.startswith(".")
        or "$ORIGIN" in value
        or value.startswith("/tmp")
        or value.startswith("/var/tmp")
        or value.startswith("/dev/shm")
    ]
    if suspicious_rpaths:
        findings.append(
            Finding(
                id="ELF-RPATH",
                stage="headers",
                severity="medium",
                weight=5,
                title="Suspicious runtime library path",
                detail=(
                    "A relative or world-writable RPATH/RUNPATH can let another "
                    "user replace a library loaded by this program."
                ),
                evidence=sorted(set(suspicious_rpaths)),
                techniques=[technique("T1574")],
                kill_chain="defense_evasion",
            )
        )

    if textrel:
        findings.append(
            Finding(
                id="ELF-TEXTREL",
                stage="headers",
                severity="medium",
                weight=6,
                title="Text relocations present",
                detail=(
                    "The ELF dynamic table requests text relocations, which means "
                    "code pages may need to be writable at runtime."
                ),
                evidence=["DT_TEXTREL"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if interpreter and not any(
        marker in interpreter
        for marker in ("ld-linux", "ld-musl", "ld.so", "ld64.so", "ld-uclibc")
    ):
        findings.append(
            Finding(
                id="ELF-INTERP",
                stage="headers",
                severity="low",
                weight=4,
                title="Unusual ELF interpreter",
                detail="The program request interpreter is not a standard Linux loader.",
                evidence=[interpreter],
                techniques=[technique("T1036")],
                kill_chain="defense_evasion",
            )
        )

    if setuid:
        findings.append(
            Finding(
                id="FILE-SETUID",
                stage="headers",
                severity="medium",
                weight=8,
                title="Setuid or setgid executable",
                detail=(
                    "The file mode grants setuid or setgid privileges. That is "
                    "normal for a few system utilities and high-risk elsewhere."
                ),
                evidence=[f"mode={oct(file_mode or 0)}"],
                techniques=[technique("T1548")],
                kill_chain="defense_evasion",
            )
        )

    entry_offset = None
    for segment in segments:
        if segment.type == 1 and segment.vaddr <= header.entry < segment.vaddr + segment.filesz:
            entry_offset = segment.offset + (header.entry - segment.vaddr)
            break
    entry_bytes = _slice(data, entry_offset or 0, 16)
    packer_matches, compiler = _detect_packers(data, sections, entry_bytes)
    packer = build_packer_data(packer_matches, compiler, entry_bytes)
    pf = packer_finding(packer_matches)
    if pf is not None:
        findings.append(pf)

    libraries: list[dict] = [
        {"name": library, "functions": []} for library in needed if library
    ]
    if imports:
        libraries.append(
            {
                "name": "dynamic symbols",
                "functions": [
                    {"name": name, "ordinal": None} for name in sorted(set(imports))
                ],
            }
        )
    imports_data, import_findings = build_symbol_imports(
        sorted(set(imports)), libraries, platform="elf"
    )
    findings.extend(import_findings)

    segments_out = [
        {
            "type": PTYPES.get(segment.type, f"0x{segment.type:x}"),
            "flags": "".join(_flags_from_segment(segment.flags)),
            "offset": segment.offset,
            "virtual_address": segment.vaddr,
            "file_size": segment.filesz,
            "memory_size": segment.memsz,
            "alignment": segment.align,
        }
        for segment in segments
    ]

    sections_data = {
        "count": len(section_dicts),
        "entrypoint_rva": header.entry,
        "entrypoint_section": entry_section,
        "segments": segments_out,
        "sections": section_dicts,
    }
    extra = {
        "elf": {
            "type": headers["type"],
            "os_abi": headers["os_abi"],
            "interpreter": interpreter,
            "needed_libraries": needed,
            "rpath": rpath,
            "runpath": runpath,
            "soname": soname,
            "build_id": build_id,
            "exports": len(exports),
            "dynamic_symbols": symbol_count,
            "dynamic_tags": [
                {"tag": DT.get(tag, f"0x{tag:x}"), "value": value}
                for tag, value in dynamic
                if tag in DT
            ],
        }
    }

    warnings: list[str] = []
    if not sections:
        warnings.append("no section headers (stripped or malformed ELF)")
    if not imports:
        warnings.append("no dynamic imports parsed (static, stripped, or malformed ELF)")

    return FormatResult(
        headers=headers,
        sections=sections_data,
        imports=imports_data,
        packer=packer,
        findings=findings,
        warnings=warnings,
        extra=extra,
    )
