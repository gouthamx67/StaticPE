"""Stage 1: file hashes and the import hash (imphash)."""

from __future__ import annotations

import hashlib

from staticpe.model import StageResult

try:  # pefile is a hard dependency, but keep stages import-safe.
    import pefile
except Exception:  # pragma: no cover - only used for type checkers
    pefile = None  # type: ignore[assignment]


def hash_bytes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def compute_imphash(pe: "pefile.PE") -> str:
    """Return pefile's standard imphash, or an empty string if unavailable."""

    try:
        return (pe.get_imphash() or "").lower()
    except Exception:
        return ""


def analyze(data: bytes, pe: "pefile.PE | None" = None) -> StageResult:
    result = hash_bytes(data)
    imphash = compute_imphash(pe) if pe is not None else ""
    result["imphash"] = imphash

    warnings: list[str] = []
    if pe is not None and not imphash:
        warnings.append("imphash unavailable (no named imports or unparsable import table)")

    return StageResult(
        data=result,
        findings=[],
        warnings=warnings,
    )
