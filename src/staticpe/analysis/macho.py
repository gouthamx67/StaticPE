"""Mach-O (macOS/iOS) parser, including universal/fat binaries."""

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

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

MH_PIE = 0x00200000
MH_ALLOW_STACK_EXECUTION = 0x00020000
MH_NO_HEAP_EXECUTION = 0x01000000
MH_TWOLEVEL = 0x00000080

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_THREAD = 0x4
LC_UNIXTHREAD = 0x5
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_LAZY_LOAD_DYLIB = 0x20
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_MAIN = 0x80000028
LC_DYLD_ENVIRONMENT = 0x27
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_ENCRYPTION_INFO_64 = 0x2C
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32

FAT_MAGICS = {FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64}
THIN_MAGICS = {MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64}

CPU_TYPES = {
    7: "x86",
    0x01000007: "x86-64",
    12: "ARM",
    0x0100000C: "ARM64",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}
FILETYPES = {
    1: "object",
    2: "execute",
    3: "fvmlib",
    4: "core",
    5: "preload",
    6: "dylib",
    7: "dylinker",
    8: "bundle",
    9: "dylib-stub",
    10: "dsym",
    11: "kext-bundle",
    12: "fileset",
}
PLATFORMS = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "macCatalyst",
    7: "iOSSimulator",
    8: "tvOSSimulator",
    9: "watchOSSimulator",
    10: "watchOSSimulator",
    11: "driverKit",
}
VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4
N_STAB = 0xE0
N_PEXT = 0x10
N_TYPE = 0x0E
N_EXT = 0x01
N_UNDF = 0x0
N_ABS = 0x2
N_SECT = 0xE
N_INDR = 0xA
N_PBUD = 0xC
HIGH_ENTROPY = 7.2
ENTROPY_SKIP = ("__linkedit", "__dwarf", "__llvm", "__debug")


class MachOError(Exception):
    """Raised when the input cannot be parsed as Mach-O."""


@dataclass
class LoadCommand:
    cmd: int
    cmdsize: int
    offset: int
    data: bytes


@dataclass
class MachSection:
    name: str
    segment: str
    addr: int
    size: int
    offset: int
    flags: int
    payload: bytes = field(repr=False, default=b"")


@dataclass
class MachSegment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    nsects: int
    flags: int
    sections: list[MachSection] = field(default_factory=list)


@dataclass
class ThinResult:
    headers: dict
    sections: dict
    imports: dict
    packer: dict
    findings: list[Finding]
    warnings: list[str]
    extra: dict


def _unpack(fmt: str, data: bytes, offset: int):
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as exc:
        raise MachOError(f"truncated Mach-O structure at 0x{offset:x}") from exc


def _cstring(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _slice(data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0 or offset >= len(data):
        return b""
    return data[offset : min(len(data), offset + size)]


def _detect_endian(magic: int) -> tuple[str, int, bool]:
    if magic in (MH_MAGIC, MH_MAGIC_64):
        return ">", 64 if magic == MH_MAGIC_64 else 32, False
    if magic in (MH_CIGAM, MH_CIGAM_64):
        return "<", 64 if magic == MH_CIGAM_64 else 32, False
    if magic == FAT_MAGIC:
        return ">", 32, True
    if magic == FAT_CIGAM:
        return "<", 32, True
    if magic == FAT_MAGIC_64:
        return ">", 64, True
    if magic == FAT_CIGAM_64:
        return "<", 64, True
    raise MachOError(f"unsupported Mach-O magic 0x{magic:08x}")


def _version_string(value: int) -> str:
    major = (value >> 16) & 0xFFFF
    minor = (value >> 8) & 0xFF
    patch = value & 0xFF
    return f"{major}.{minor}.{patch}"


def _prot_flags(prot: int) -> str:
    out = []
    if prot & VM_PROT_READ:
        out.append("R")
    if prot & VM_PROT_WRITE:
        out.append("W")
    if prot & VM_PROT_EXECUTE:
        out.append("X")
    return "".join(out)


def _section_flags(section_flags: int, prot: int) -> str:
    out = []
    if prot & VM_PROT_READ:
        out.append("R")
    if prot & VM_PROT_WRITE:
        out.append("W")
    if prot & VM_PROT_EXECUTE or section_flags & 0x80000000:
        out.append("X")
    return "".join(out)


def _is_zerofill(section_flags: int) -> bool:
    return bool(section_flags & 0x1 or section_flags & 0x2 or section_flags & 0x10)


def _parse_load_commands(data: bytes, endian: str, bits: int) -> tuple[list[LoadCommand], dict]:
    header_size = 32 if bits == 64 else 28
    if len(data) < header_size:
        raise MachOError("truncated Mach-O header")
    values = _unpack(endian + "IiiIIII", data, 0)
    if bits == 64:
        values = _unpack(endian + "IiiIIIII", data, 0)
    ncmds, sizeofcmds = values[4], values[5]
    if ncmds > 10_000:
        raise MachOError(f"unreasonable load-command count: {ncmds}")
    if sizeofcmds > len(data):
        raise MachOError("load-command table exceeds file size")
    commands: list[LoadCommand] = []
    offset = header_size
    limit = min(len(data), header_size + sizeofcmds)
    for _ in range(ncmds):
        if offset + 8 > limit:
            raise MachOError("truncated load command")
        cmd, cmdsize = _unpack(endian + "II", data, offset)
        if cmdsize < 8 or offset + cmdsize > limit:
            raise MachOError(f"invalid load command size {cmdsize}")
        commands.append(LoadCommand(cmd, cmdsize, offset, data[offset : offset + cmdsize]))
        offset += cmdsize
    return commands, {"flags": values[6], "filetype": values[3], "cputype": values[1], "cpusubtype": values[2]}


def _parse_segments(
    commands: list[LoadCommand], endian: str, bits: int, data: bytes
) -> list[MachSegment]:
    segments: list[MachSegment] = []
    for command in commands:
        if command.cmd not in (LC_SEGMENT, LC_SEGMENT_64):
            continue
        payload = command.data
        if command.cmd == LC_SEGMENT:
            if len(payload) < 56:
                continue
            segname = _cstring(payload[8:24])
            vmaddr, vmsize, fileoff, filesize = _unpack(endian + "IIII", payload, 24)
            maxprot, initprot, nsects, flags = _unpack(endian + "iiII", payload, 40)
            section_offset = 56
            section_size = 68
        else:
            if len(payload) < 72:
                continue
            segname = _cstring(payload[8:24])
            vmaddr, vmsize, fileoff, filesize = _unpack(endian + "QQQQ", payload, 24)
            maxprot, initprot, nsects, flags = _unpack(endian + "iiII", payload, 56)
            section_offset = 72
            section_size = 80
        segment = MachSegment(
            name=segname,
            vmaddr=vmaddr,
            vmsize=vmsize,
            fileoff=fileoff,
            filesize=filesize,
            maxprot=maxprot,
            initprot=initprot,
            nsects=nsects,
            flags=flags,
        )
        for index in range(nsects):
            rel = section_offset + index * section_size
            if rel + section_size > len(payload):
                break
            sectname = _cstring(payload[rel : rel + 16])
            segname2 = _cstring(payload[rel + 16 : rel + 32])
            if command.cmd == LC_SEGMENT:
                addr, size, offset, align, reloff, nreloc, sflags, _r1, _r2 = _unpack(
                    endian + "IIIIIIIII", payload, rel + 32
                )
            else:
                addr, size, offset, align, reloff, nreloc, sflags, _r1, _r2, _r3 = _unpack(
                    endian + "QQIIIIIIII", payload, rel + 32
                )
            section = MachSection(
                name=sectname,
                segment=segname2 or segname,
                addr=addr,
                size=size,
                offset=offset,
                flags=sflags,
                payload=b"" if _is_zerofill(sflags) else _slice(data, offset, size),
            )
            segment.sections.append(section)
        segments.append(segment)
    return segments


def _parse_symtab(
    commands: list[LoadCommand], endian: str, bits: int, data: bytes
) -> tuple[list[str], list[str], int]:
    command = next((item for item in commands if item.cmd == LC_SYMTAB), None)
    if command is None or len(command.data) < 24:
        return [], [], 0
    symoff, nsyms, stroff, strsize = _unpack(endian + "IIII", command.data, 8)
    if nsyms > 500_000:
        return [], [], 0
    strings = _slice(data, stroff, strsize)
    entry_size = 16 if bits == 64 else 12
    imports: list[str] = []
    exports: list[str] = []
    for index in range(nsyms):
        offset = symoff + index * entry_size
        if offset + entry_size > len(data):
            break
        if bits == 64:
            n_strx, n_type, _n_sect, _n_desc, _n_value = _unpack(
                endian + "IBBHQ", data, offset
            )
        else:
            n_strx, n_type, _n_sect, _n_desc, _n_value = _unpack(
                endian + "IBBHI", data, offset
            )
        if n_type & N_STAB:
            continue
        name = _cstring(strings[n_strx:]) if n_strx < len(strings) else ""
        if not name:
            continue
        kind = n_type & N_TYPE
        if kind == N_UNDF and n_type & N_EXT:
            imports.append(name)
        elif n_type & N_EXT and kind in (N_SECT, N_ABS, N_INDR):
            exports.append(name)
    return imports, exports, nsyms


def _suspicious_path(path: str) -> bool:
    if not path:
        return True
    lowered = path.lower()
    if lowered.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        return True
    if lowered.startswith("@rpath/../"):
        return True
    if not path.startswith(("/", "@")) and not path.startswith("$"):
        return True
    return False


def _detect_packers(data: bytes, segments: list[MachSegment], entry: bytes) -> tuple[list[dict], dict]:
    segment_names = {segment.name.lower() for segment in segments}
    matches: list[dict] = []
    if b"UPX!" in data or segment_names & {"__upx", "__xhdr"}:
        matches.append(
            {
                "name": "UPX",
                "confidence": 90 if b"UPX!" in data else 70,
                "label": "high",
                "evidence": ["UPX marker"] if b"UPX!" in data else ["UPX segment"],
            }
        )
    if entry[:2] in (b"\x60\xe8", b"\x60\xe9"):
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
            {"name": "Go", "confidence": 90, "label": "high", "evidence": ["Go build ID"]}
        )
    if b"rustc" in data:
        compiler_matches.append(
            {"name": "Rust", "confidence": 75, "label": "high", "evidence": ["rustc marker"]}
        )
    if b"clang version" in data or b"Apple LLVM" in data:
        compiler_matches.append(
            {
                "name": "Clang/Apple LLVM",
                "confidence": 85,
                "label": "high",
                "evidence": ["clang version string"],
            }
        )
    if b"Swift" in data and b"swift" in data:
        compiler_matches.append(
            {"name": "Swift", "confidence": 65, "label": "medium", "evidence": ["Swift runtime marker"]}
        )
    return matches, {"matches": compiler_matches}


def _thin_analyze(data: bytes, *, file_mode: int | None = None) -> ThinResult:
    if len(data) < 4:
        raise MachOError("truncated Mach-O header")
    magic = struct.unpack_from(">I", data, 0)[0]
    endian, bits, fat = _detect_endian(magic)
    if fat:
        raise MachOError("fat header passed to thin parser")

    commands, meta = _parse_load_commands(data, endian, bits)
    segments = _parse_segments(commands, endian, bits, data)
    imports, exports, nsyms = _parse_symtab(commands, endian, bits, data)

    dylibs: list[str] = []
    rpaths: list[str] = []
    dylinker = None
    uuid = None
    signature_present = False
    signature_size = 0
    encrypted = False
    platform = None
    min_os = None
    sdk = None
    allow_stack_exec = bool(meta["flags"] & MH_ALLOW_STACK_EXECUTION)
    pie = bool(meta["flags"] & MH_PIE)
    entryoff = None
    entrypoint = None

    for command in commands:
        payload = command.data
        if command.cmd in (
            LC_LOAD_DYLIB,
            LC_ID_DYLIB,
            LC_LOAD_WEAK_DYLIB,
            LC_REEXPORT_DYLIB,
            LC_LOAD_UPWARD_DYLIB,
            LC_LAZY_LOAD_DYLIB,
        ):
            if len(payload) >= 12:
                name_offset = _unpack(endian + "I", payload, 8)[0]
                if 0 < name_offset < len(payload):
                    dylibs.append(_cstring(payload[name_offset:]))
        elif command.cmd == LC_RPATH:
            if len(payload) >= 12:
                path_offset = _unpack(endian + "I", payload, 8)[0]
                if 0 < path_offset < len(payload):
                    rpaths.append(_cstring(payload[path_offset:]))
        elif command.cmd == LC_LOAD_DYLINKER and len(payload) >= 12:
            name_offset = _unpack(endian + "I", payload, 8)[0]
            if 0 < name_offset < len(payload):
                dylinker = _cstring(payload[name_offset:])
        elif command.cmd == LC_MAIN and len(payload) >= 24:
            entryoff = _unpack(endian + "Q", payload, 8)[0]
        elif command.cmd == LC_UUID and len(payload) >= 24:
            uuid = payload[8:24].hex()
        elif command.cmd == LC_CODE_SIGNATURE and len(payload) >= 16:
            _dataoff, datasize = _unpack(endian + "II", payload, 8)
            signature_present = datasize > 0
            signature_size = datasize
        elif command.cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and len(payload) >= 20:
            _cryptoff, _cryptsize, cryptid = _unpack(endian + "III", payload, 8)
            encrypted = cryptid != 0
        elif command.cmd == LC_BUILD_VERSION and len(payload) >= 24:
            platform_id, min_version, sdk_version, _ntools = _unpack(
                endian + "IIII", payload, 8
            )
            platform = PLATFORMS.get(platform_id, f"platform-{platform_id}")
            min_os = _version_string(min_version)
            sdk = _version_string(sdk_version)
        elif command.cmd in (
            LC_VERSION_MIN_MACOSX,
            LC_VERSION_MIN_IPHONEOS,
            LC_VERSION_MIN_TVOS,
            LC_VERSION_MIN_WATCHOS,
        ):
            if len(payload) >= 16:
                version, sdk_version = _unpack(endian + "II", payload, 8)
                min_os = _version_string(version)
                sdk = _version_string(sdk_version)
                if platform is None:
                    platform = {
                        LC_VERSION_MIN_MACOSX: "macOS",
                        LC_VERSION_MIN_IPHONEOS: "iOS",
                        LC_VERSION_MIN_TVOS: "tvOS",
                        LC_VERSION_MIN_WATCHOS: "watchOS",
                    }.get(command.cmd)

    if entryoff is not None:
        for segment in segments:
            if segment.fileoff <= entryoff < segment.fileoff + segment.filesize:
                entrypoint = segment.vmaddr + (entryoff - segment.fileoff)
                break

    section_dicts: list[dict] = []
    for segment in segments:
        for section in segment.sections:
            entropy = shannon_entropy(section.payload) if section.payload else 0.0
            raw_size = 0 if _is_zerofill(section.flags) else section.size
            ratio = (section.size / raw_size) if raw_size else None
            flags = _section_flags(section.flags, segment.initprot)
            section_dicts.append(
                {
                    "name": section.name,
                    "segment": section.segment,
                    "type": "zerofill" if raw_size == 0 else "section",
                    "virtual_address": section.addr,
                    "virtual_size": section.size,
                    "raw_size": raw_size,
                    "raw_pointer": section.offset,
                    "characteristics": f"0x{section.flags:08x}",
                    "flags": flags,
                    "readable": bool(segment.initprot & VM_PROT_READ),
                    "writable": bool(segment.initprot & VM_PROT_WRITE),
                    "executable": bool(segment.initprot & VM_PROT_EXECUTE)
                    or bool(section.flags & 0x80000000),
                    "code": bool(section.flags & 0x80000000),
                    "uninitialized": raw_size == 0,
                    "entropy": round(entropy, 4),
                    "raw_virtual_ratio": round(ratio, 3) if ratio is not None else None,
                }
            )

    headers = {
        "format": "macho",
        "type": FILETYPES.get(meta["filetype"], f"type-{meta['filetype']}"),
        "machine": CPU_TYPES.get(meta["cputype"], f"cpu-{meta['cputype']}"),
        "bits": bits,
        "endianness": "little" if endian == "<" else "big",
        "os_abi": platform or "macOS",
        "abi_version": 0,
        "entrypoint_rva": entrypoint or 0,
        "entrypoint": entrypoint,
        "entrypoint_file_offset": entryoff,
        "entrypoint_section": None,
        "section_count": len(section_dicts),
        "program_header_count": len(commands),
        "interpreter": dylinker,
        "needed_libraries": dylibs,
        "soname": None,
        "rpath": rpaths,
        "runpath": [],
        "build_id": uuid,
        "pie": pie,
        "nx": not allow_stack_exec,
        "relro": None,
        "canary": any("stack_chk" in name for name in imports + exports),
        "fortify": any("_chk" in name for name in imports + exports),
        "setuid": bool(file_mode is not None and (file_mode & 0o6000)),
        "stripped": nsyms == 0,
        "signature_present": signature_present,
        "signature_size": signature_size,
        "compile_timestamp_iso": None,
        "platform": platform,
        "min_os": min_os,
        "sdk": sdk,
        "encrypted": encrypted,
        "fat": False,
        "architectures": [
            {
                "machine": CPU_TYPES.get(meta["cputype"], f"cpu-{meta['cputype']}"),
                "bits": bits,
                "endianness": "little" if endian == "<" else "big",
                "filetype": FILETYPES.get(meta["filetype"], f"type-{meta['filetype']}"),
            }
        ],
    }

    findings: list[Finding] = []
    wx_evidence: list[str] = []
    for segment in segments:
        if segment.initprot & VM_PROT_WRITE and segment.initprot & VM_PROT_EXECUTE:
            wx_evidence.append(
                f"segment {segment.name or '<unnamed>'} "
                f"prot={_prot_flags(segment.initprot)} vmsize={segment.vmsize}"
            )
        for section in segment.sections:
            if segment.initprot & VM_PROT_WRITE and (
                segment.initprot & VM_PROT_EXECUTE or section.flags & 0x80000000
            ):
                wx_evidence.append(
                    f"section {segment.name},{section.name} "
                    f"flags={_section_flags(section.flags, segment.initprot)}"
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
                    "A Mach-O segment or section is both writable and executable. "
                    "Injection stubs and packed samples commonly need this."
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
        and not any(skip in (item["segment"].lower(), item["name"].lower()) for skip in ENTROPY_SKIP)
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
                    "Mach-O section entropy at or above 7.2 bits/byte is consistent "
                    "with compressed or encrypted content."
                ),
                evidence=[
                    f"{item['segment']},{item['name']} entropy={item['entropy']:.2f}"
                    for item in high_entropy
                ],
                techniques=[technique("T1027.002")],
                kill_chain="defense_evasion",
            )
        )

    suspicious_rpaths = [path for path in rpaths if _suspicious_path(path)]
    if suspicious_rpaths:
        findings.append(
            Finding(
                id="MACHO-RPATH",
                stage="headers",
                severity="medium",
                weight=5,
                title="Suspicious runtime library path",
                detail=(
                    "A relative or world-writable RPATH can let another process "
                    "replace a library loaded by this binary."
                ),
                evidence=suspicious_rpaths,
                techniques=[technique("T1574")],
                kill_chain="defense_evasion",
            )
        )

    suspicious_dylibs = [path for path in dylibs if _suspicious_path(path)]
    if suspicious_dylibs:
        findings.append(
            Finding(
                id="MACHO-DYLIB",
                stage="imports",
                severity="medium",
                weight=5,
                title="Suspicious dynamic library path",
                detail="The binary links against a library in a relative or writable location.",
                evidence=suspicious_dylibs,
                techniques=[technique("T1574")],
                kill_chain="defense_evasion",
            )
        )

    if meta["filetype"] == 2 and not pie:
        findings.append(
            Finding(
                id="MACHO-NO-PIE",
                stage="headers",
                severity="low",
                weight=4,
                title="Executable is not position-independent",
                detail=(
                    "The Mach-O header does not set MH_PIE, so the main executable "
                    "may load at a fixed address."
                ),
                evidence=[f"flags=0x{meta['flags']:08x}"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if allow_stack_exec:
        findings.append(
            Finding(
                id="MACHO-EXECSTACK",
                stage="headers",
                severity="medium",
                weight=6,
                title="Executable stack allowed",
                detail="The Mach-O header sets MH_ALLOW_STACK_EXECUTION.",
                evidence=[f"flags=0x{meta['flags']:08x}"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if encrypted:
        findings.append(
            Finding(
                id="MACHO-ENCRYPTED",
                stage="headers",
                severity="medium",
                weight=12,
                title="Encrypted Mach-O segment",
                detail=(
                    "The Mach-O encryption info marks a segment as encrypted. This "
                    "is normal for App Store binaries and notable elsewhere."
                ),
                evidence=["LC_ENCRYPTION_INFO cryptid != 0"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if not signature_present:
        findings.append(
            Finding(
                id="MACHO-UNSIGNED",
                stage="headers",
                severity="low",
                weight=3,
                title="No code signature",
                detail=(
                    "No LC_CODE_SIGNATURE load command is present. The binary may be "
                    "unsigned, ad-hoc signed, or stripped of its signature."
                ),
                evidence=["LC_CODE_SIGNATURE absent"],
                techniques=[technique("T1027")],
                kill_chain="defense_evasion",
            )
        )

    if file_mode is not None and file_mode & 0o6000:
        findings.append(
            Finding(
                id="FILE-SETUID",
                stage="headers",
                severity="medium",
                weight=8,
                title="Setuid or setgid executable",
                detail=(
                    "The file mode grants setuid or setgid privileges. This is high "
                    "risk outside a small set of system utilities."
                ),
                evidence=[f"mode={oct(file_mode)}"],
                techniques=[technique("T1548")],
                kill_chain="defense_evasion",
            )
        )

    entry_bytes = b""
    if entryoff is not None:
        entry_bytes = _slice(data, entryoff, 16)
    packer_matches, compiler = _detect_packers(data, segments, entry_bytes)
    packer = build_packer_data(packer_matches, compiler, entry_bytes)
    pf = packer_finding(packer_matches)
    if pf is not None:
        findings.append(pf)

    libraries = [{"name": dylib, "functions": []} for dylib in dylibs if dylib]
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
        sorted(set(imports)), libraries, platform="macho"
    )
    findings.extend(import_findings)

    segments_out = [
        {
            "name": segment.name,
            "vmaddr": segment.vmaddr,
            "vmsize": segment.vmsize,
            "fileoff": segment.fileoff,
            "filesize": segment.filesize,
            "maxprot": _prot_flags(segment.maxprot),
            "initprot": _prot_flags(segment.initprot),
            "nsects": segment.nsects,
            "flags": f"0x{segment.flags:08x}",
        }
        for segment in segments
    ]
    sections_data = {
        "count": len(section_dicts),
        "entrypoint_rva": entrypoint or 0,
        "entrypoint_section": None,
        "segments": segments_out,
        "sections": section_dicts,
    }
    extra = {
        "macho": {
            "filetype": headers["type"],
            "platform": platform,
            "min_os": min_os,
            "sdk": sdk,
            "uuid": uuid,
            "dylibs": dylibs,
            "rpaths": rpaths,
            "dylinker": dylinker,
            "encrypted": encrypted,
            "exports": len(exports),
            "symbols": nsyms,
            "load_commands": [
                {"cmd": f"0x{command.cmd:08x}", "size": command.cmdsize}
                for command in commands
            ],
            "fat_architectures": [],
        }
    }
    warnings: list[str] = []
    if not imports:
        warnings.append("no imported symbols parsed (stripped, static, or malformed symbol table)")
    if entrypoint is None and meta["filetype"] == 2:
        warnings.append("LC_MAIN entry point not found (old thread-state executable)")
    return ThinResult(
        headers=headers,
        sections=sections_data,
        imports=imports_data,
        packer=packer,
        findings=findings,
        warnings=warnings,
        extra=extra,
    )


def _fat_slices(data: bytes, endian: str, bits: int) -> list[tuple[int, int, int, int]]:
    if len(data) < 8:
        raise MachOError("truncated fat header")
    count = struct.unpack_from(endian + "I", data, 4)[0]
    if count > 32:
        raise MachOError(f"unreasonable fat architecture count: {count}")
    entry_size = 32 if bits == 64 else 20
    slices = []
    offset = 8
    for _ in range(count):
        if offset + entry_size > len(data):
            raise MachOError("truncated fat architecture table")
        if bits == 64:
            cputype, cpusubtype, slice_offset, slice_size, _align, _reserved = (
                struct.unpack_from(endian + "IIQQII", data, offset)
            )
        else:
            cputype, cpusubtype, slice_offset, slice_size, _align = struct.unpack_from(
                endian + "IIIII", data, offset
            )
        if slice_offset + slice_size > len(data):
            raise MachOError("fat slice exceeds file size")
        slices.append((cputype, cpusubtype, slice_offset, slice_size))
        offset += entry_size
    return slices


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for finding in findings:
        key = (finding.id, finding.title, tuple(finding.evidence))
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out


def analyze(data: bytes, *, file_mode: int | None = None) -> FormatResult:
    if len(data) < 4:
        raise MachOError("truncated Mach-O header")
    magic = struct.unpack_from(">I", data, 0)[0]
    endian, bits, fat = _detect_endian(magic)
    if not fat:
        thin = _thin_analyze(data, file_mode=file_mode)
        return FormatResult(
            headers=thin.headers,
            sections=thin.sections,
            imports=thin.imports,
            packer=thin.packer,
            findings=thin.findings,
            warnings=thin.warnings,
            extra=thin.extra,
        )

    slices = _fat_slices(data, endian, bits)
    thin_results: list[ThinResult] = []
    warnings: list[str] = []
    architectures: list[dict] = []
    for cputype, cpusubtype, slice_offset, slice_size in slices:
        try:
            thin = _thin_analyze(
                data[slice_offset : slice_offset + slice_size], file_mode=file_mode
            )
        except MachOError as exc:
            warnings.append(
                f"fat slice {CPU_TYPES.get(cputype, hex(cputype))}: {exc}"
            )
            continue
        thin_results.append(thin)
        architecture = dict(thin.headers["architectures"][0])
        architecture.update(
            {
                "offset": slice_offset,
                "size": slice_size,
                "cpusubtype": cpusubtype,
                "platform": thin.headers.get("platform"),
            }
        )
        architectures.append(architecture)
    if not thin_results:
        raise MachOError("no valid Mach-O slices found in fat binary")

    primary = thin_results[0]
    headers = dict(primary.headers)
    headers["fat"] = True
    headers["architectures"] = architectures
    headers["machine"] = f"universal ({len(architectures)} slices)"
    headers["bits"] = 0
    headers["signature_present"] = all(
        result.headers.get("signature_present", False) for result in thin_results
    )
    headers["pie"] = all(result.headers.get("pie", False) for result in thin_results)
    headers["nx"] = all(result.headers.get("nx", True) for result in thin_results)
    headers["encrypted"] = any(
        result.headers.get("encrypted", False) for result in thin_results
    )
    headers["needed_libraries"] = sorted(
        {lib for result in thin_results for lib in result.headers.get("needed_libraries", [])}
    )
    headers["rpath"] = sorted(
        {path for result in thin_results for path in result.headers.get("rpath", [])}
    )

    findings = _dedupe_findings(
        [finding for result in thin_results for finding in result.findings]
    )
    for result in thin_results:
        warnings.extend(result.warnings)
    primary.extra["macho"]["fat_architectures"] = architectures
    primary.extra["macho"]["slices"] = [
        {
            "machine": result.headers["machine"],
            "type": result.headers["type"],
            "section_count": result.headers["section_count"],
            "signature_present": result.headers["signature_present"],
            "encrypted": result.headers["encrypted"],
        }
        for result in thin_results
    ]
    primary.extra["macho"]["fat"] = True
    return FormatResult(
        headers=headers,
        sections=primary.sections,
        imports=primary.imports,
        packer=primary.packer,
        findings=findings,
        warnings=sorted(set(warnings)),
        extra=primary.extra,
    )
