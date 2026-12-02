#!/usr/bin/env python3
"""Build deterministic, synthetic PE fixtures used by the test suite.

The real benign notepad.exe/cmd.exe fixtures and the real UPX-packed sample are
vendored separately. Everything generated here is a valid PE32 image that
pefile can parse, with no execution required.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_32BIT_MACHINE = 0x0100

SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_BASE = 0x400000

CODE = b"\x55\x8b\xec\x33\xc0\x5d\xc3"  # push ebp; mov ebp, esp; xor eax, eax; pop ebp; ret


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def pseudo_random(size: int, seed: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "little")).digest())
        counter += 1
    return bytes(out[:size])


def build_import_blob(dlls: list[tuple[str, list[str]]], base_rva: int) -> bytes:
    buf = bytearray()
    count = len(dlls)
    idt_offset = 0
    buf.extend(b"\x00" * (20 * (count + 1)))

    for index, (dll, functions) in enumerate(dlls):
        ilt_offset = len(buf)
        buf.extend(b"\x00" * (4 * (len(functions) + 1)))
        iat_offset = len(buf)
        buf.extend(b"\x00" * (4 * (len(functions) + 1)))

        name_offset = len(buf)
        encoded_name = dll.encode("ascii") + b"\x00"
        buf.extend(encoded_name)

        hint_offsets: list[int] = []
        for function in functions:
            if len(buf) % 2:
                buf.append(0)
            hint_offset = len(buf)
            encoded_function = function.encode("ascii") + b"\x00"
            buf.extend(b"\x00\x00")
            buf.extend(encoded_function)
            hint_offsets.append(hint_offset)

        struct.pack_into(
            "<IIIII",
            buf,
            idt_offset + 20 * index,
            base_rva + ilt_offset,
            0,
            0,
            base_rva + name_offset,
            base_rva + iat_offset,
        )
        for function_index, hint_offset in enumerate(hint_offsets):
            struct.pack_into("<I", buf, ilt_offset + 4 * function_index, base_rva + hint_offset)
            struct.pack_into("<I", buf, iat_offset + 4 * function_index, base_rva + hint_offset)

    return bytes(buf)


def section(name: str, data: bytes, characteristics: int, virtual_size: int | None = None) -> dict:
    return {
        "name": name,
        "data": data,
        "virtual_size": len(data) if virtual_size is None else virtual_size,
        "characteristics": characteristics,
    }


def build_pe(
    sections: list[dict],
    entrypoint_rva: int,
    subsystem: int,
    timestamp: int,
    dll_characteristics: int = 0x8140,
    signed: bool = False,
) -> bytes:
    section_count = len(sections)
    headers_size = align(0x80 + 4 + 20 + 0xE0 + 40 * section_count, FILE_ALIGNMENT)

    # Lay out sections in memory first.
    virtual_address = SECTION_ALIGNMENT
    for item in sections:
        item["virtual_address"] = virtual_address
        virtual_address = align(
            virtual_address + max(item["virtual_size"], 1), SECTION_ALIGNMENT
        )
    size_of_image = virtual_address

    # Build import data once at a placeholder RVA to learn its size, then rebuild
    # it at the final RVA. The size is stable, so layout does not move.
    for item in sections:
        builder = item.get("import_builder")
        if builder:
            item["data"] = builder(0)
            item["virtual_size"] = len(item["data"])
    # Recompute layout after import size is known.
    virtual_address = SECTION_ALIGNMENT
    for item in sections:
        item["virtual_address"] = virtual_address
        virtual_address = align(
            virtual_address + max(item["virtual_size"], 1), SECTION_ALIGNMENT
        )
    size_of_image = virtual_address

    for item in sections:
        builder = item.get("import_builder")
        if builder:
            item["data"] = builder(item["virtual_address"])
            assert len(item["data"]) == item["virtual_size"]

    # File layout.
    file_offset = headers_size
    for item in sections:
        if item["data"]:
            item["raw_size"] = align(len(item["data"]), FILE_ALIGNMENT)
            item["raw_pointer"] = file_offset
            file_offset += item["raw_size"]
        else:
            item["raw_size"] = 0
            item["raw_pointer"] = 0

    security_offset = 0
    security_size = 0
    if signed:
        security_offset = align(file_offset, 8)
        certificate = b"StaticPE test fixture signature table - not a real certificate"
        length = 8 + len(certificate)
        blob = struct.pack("<IHH", length, 0x0200, 0x0002) + certificate
        blob += b"\x00" * (align(length, 8) - length)
        security_size = len(blob)

    import_directory = (0, 0)
    for item in sections:
        builder = item.get("import_builder")
        if builder:
            import_directory = (item["virtual_address"], len(item["data"]))

    text_sections = [s for s in sections if s["characteristics"] & SCN_CNT_CODE]
    data_sections = [
        s for s in sections if s["characteristics"] & SCN_CNT_INITIALIZED_DATA
    ]
    bss_sections = [
        s for s in sections if s["characteristics"] & SCN_CNT_UNINITIALIZED_DATA
    ]
    size_of_code = sum(s["raw_size"] for s in text_sections)
    size_of_initialized_data = sum(s["raw_size"] for s in data_sections)
    size_of_uninitialized_data = sum(s["virtual_size"] for s in bss_sections)
    base_of_code = text_sections[0]["virtual_address"] if text_sections else 0
    base_of_data = data_sections[0]["virtual_address"] if data_sections else 0

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    dos[0x40 : 0x40 + len(stub)] = stub

    coff = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_I386,
        section_count,
        timestamp,
        0,
        0,
        0xE0,
        IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE,
    )

    optional = bytearray()
    optional.extend(
        struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B,  # PE32
            14,
            0,
            size_of_code,
            size_of_initialized_data,
            size_of_uninitialized_data,
            entrypoint_rva,
            base_of_code,
            base_of_data,
            IMAGE_BASE,
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            headers_size,
            0,
            subsystem,
            dll_characteristics,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
    )
    directories = [(0, 0) for _ in range(16)]
    directories[1] = import_directory
    if signed:
        directories[4] = (security_offset, security_size)
    for rva, size in directories:
        optional.extend(struct.pack("<II", rva, size))

    assert len(optional) == 0xE0

    section_table = bytearray()
    for item in sections:
        name = item["name"].encode("ascii")
        assert len(name) <= 8
        section_table.extend(struct.pack("<8sIIIIIIHHI", name, item["virtual_size"], item["virtual_address"], item["raw_size"], item["raw_pointer"], 0, 0, 0, 0, item["characteristics"]))

    output = bytearray()
    output.extend(dos)
    output.extend(b"PE\x00\x00")
    output.extend(coff)
    output.extend(optional)
    output.extend(section_table)
    output.extend(b"\x00" * (headers_size - len(output)))

    for item in sections:
        if item["data"]:
            output.extend(item["data"])
            output.extend(b"\x00" * (item["raw_size"] - len(item["data"])))

    if signed:
        output.extend(b"\x00" * (security_offset - len(output)))
        certificate = b"StaticPE test fixture signature table - not a real certificate"
        length = 8 + len(certificate)
        blob = struct.pack("<IHH", length, 0x0200, 0x0002) + certificate
        blob += b"\x00" * (align(length, 8) - length)
        output.extend(blob)

    return bytes(output)


def build_benign(name: str, timestamp: int = 1714521600, signed: bool = False) -> bytes:
    dlls = [
        ("USER32.dll", ["MessageBoxA"]),
        ("KERNEL32.dll", ["ExitProcess", "GetModuleHandleA"]),
    ]
    if signed:
        dlls[1][1].append("CreateProcessA")
    imports = section(".rdata", b"", SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
    imports["import_builder"] = lambda base: build_import_blob(dlls, base)
    strings = b"Calculator\x00Copyright (c) StaticPE fixtures\x00"
    text = section(".text", CODE, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ)
    data = section(".data", strings, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE)
    # The entry point is filled in after layout, so build once with a dummy.
    sections = [text, imports, data]
    dummy = build_pe(sections, 0, 2, timestamp, signed=signed)
    del dummy
    entrypoint = sections[0]["virtual_address"]
    return build_pe(sections, entrypoint, 2, timestamp, signed=signed)


def build_rwx_inject() -> bytes:
    dlls = [
        (
            "KERNEL32.dll",
            [
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "IsDebuggerPresent",
                "WinExec",
                "CreateProcessA",
            ],
        ),
    ]
    imports = section(".rdata", b"", SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
    imports["import_builder"] = lambda base: build_import_blob(dlls, base)
    strings = (
        b"http://updates.example.com/stage2.bin\x00"
        b"C:\\Users\\Public\\stage2.dat\x00"
        b"StaticPE RWX injection fixture\x00"
    )
    text = section(".text", CODE, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ)
    data = section(".data", strings, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE)
    rwx = section(
        ".rwx",
        CODE + b"\x90" * 16,
        SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ | SCN_MEM_WRITE,
    )
    sections = [text, imports, data, rwx]
    build_pe(sections, 0, 3, 1714521600)
    entrypoint = rwx["virtual_address"]
    return build_pe(sections, entrypoint, 3, 1714521600)


def build_malicious() -> bytes:
    dlls = [
        (
            "KERNEL32.dll",
            [
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "WinExec",
                "CreateProcessA",
                "CreateServiceA",
                "RegSetValueExW",
            ],
        ),
        ("ADVAPI32.dll", ["CryptUnprotectData"]),
        ("WININET.dll", ["InternetOpenA", "URLDownloadToFileA"]),
    ]
    imports = section(".rdata", b"", SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ)
    imports["import_builder"] = lambda base: build_import_blob(dlls, base)
    strings = (
        b"http://malicious.example.net/gate.php\x00"
        b"185.220.101.42\x00"
        b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\x00"
        b"powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcA\x00"
        b"%APPDATA%\\Updater\\cache.dat\x00"
    )
    text = section(".text", CODE, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ)
    data = section(".data", strings, SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE)
    vmp0 = section(
        ".vmp0",
        pseudo_random(8192, b"StaticPE-vmp0"),
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE,
    )
    vmp1 = section(
        ".vmp1",
        pseudo_random(16384, b"StaticPE-vmp1"),
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE,
    )
    sections = [text, imports, data, vmp0, vmp1]
    build_pe(sections, 0, 3, 0)
    entrypoint = vmp0["virtual_address"]
    return build_pe(sections, entrypoint, 3, 0)


def main() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "calc.exe").write_bytes(build_benign("calc.exe"))
    (FIXTURES / "signed_clean.exe").write_bytes(
        build_benign("signed_clean.exe", signed=True)
    )
    (FIXTURES / "rwx_inject.exe").write_bytes(build_rwx_inject())
    (FIXTURES / "likely_malicious.exe").write_bytes(build_malicious())
    for path in sorted(FIXTURES.iterdir()):
        if path.is_file():
            print(f"{path.name}: {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
