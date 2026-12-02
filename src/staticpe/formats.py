"""File-format detection for PE, ELF, Mach-O, and scripts."""

from __future__ import annotations

import struct
from pathlib import Path

PE = "pe"
ELF = "elf"
MACHO = "macho"
SCRIPT = "script"
BUNDLE = "bundle"
UNKNOWN = "unknown"

FORMAT_LABELS = {
    PE: "Windows PE",
    ELF: "Linux/Unix ELF",
    MACHO: "macOS Mach-O",
    SCRIPT: "Script",
    BUNDLE: "macOS application bundle",
    UNKNOWN: "Unknown",
}

SCRIPT_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".ksh",
    ".py",
    ".pyw",
    ".pl",
    ".pm",
    ".rb",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".php",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".wsf",
    ".lua",
    ".applescript",
    ".scpt",
    ".tcl",
    ".awk",
}

MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe",  # MH_MAGIC, little-endian
    b"\xfe\xed\xfa\xce",  # MH_MAGIC, big-endian
    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64, little-endian
    b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64, big-endian
}

FAT_MAGICS = {
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC, big-endian
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM, little-endian
    b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64, big-endian
    b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64, little-endian
}


def _is_fat_macho(data: bytes) -> bool:
    if len(data) < 8 or data[:4] not in FAT_MAGICS:
        return False
    endian = ">" if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "<"
    count = struct.unpack_from(endian + "I", data, 4)[0]
    return 1 <= count <= 32


def looks_like_script(data: bytes, suffix: str = "") -> bool:
    if not data:
        return False
    if data.startswith(b"#!"):
        return True
    if suffix.lower() in SCRIPT_EXTENSIONS:
        return True
    if len(data) > 4_000_000:
        return False
    sample = data[:65_536]
    if b"\x00" in sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = sample.decode("latin-1")
        except UnicodeDecodeError:
            return False
    if not text:
        return False
    printable = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
    return printable / len(text) >= 0.92 and len(text) >= 8


def detect_format(data: bytes, path: str | Path | None = None) -> str:
    suffix = Path(path).suffix if path is not None else ""
    if data.startswith(b"MZ"):
        return PE
    if data.startswith(b"\x7fELF"):
        return ELF
    if data[:4] in MACHO_MAGICS or _is_fat_macho(data):
        return MACHO
    if looks_like_script(data, suffix):
        return SCRIPT
    return UNKNOWN


def format_label(fmt: str) -> str:
    return FORMAT_LABELS.get(fmt, "Unknown")
