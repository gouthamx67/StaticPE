from __future__ import annotations

from staticpe.analysis.strings import analyze


def test_extracts_ascii_and_utf16le() -> None:
    ascii_text = b"http://evil.example.com/dropper.bin"
    utf16 = "C:\\Windows\\Temp\\stage2.exe".encode("utf-16le")
    payload = b"\x00" * 16 + ascii_text + b"\x00" * 16 + utf16 + b"\x00" * 16
    result = analyze(payload)

    assert result.data["ascii_count"] >= 1
    assert result.data["utf16_count"] >= 1
    assert "http://evil.example.com/dropper.bin" in result.data["indicators"]["urls"]
    assert any("stage2.exe" in path for path in result.data["indicators"]["windows_paths"])


def test_ignores_short_strings() -> None:
    result = analyze(b"abcd\x00abcde\x00")
    assert result.data["preview"] == ["abcde"]


def test_collects_registry_and_powershell() -> None:
    payload = (
        b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater\x00"
        b"HKEY_LOCAL_MACHINE\\Software\\Evil\\Config\x00"
        b"powershell -nop -w hidden -enc SQBFAFgA\x00"
    )
    result = analyze(payload)
    indicators = result.data["indicators"]
    assert any("CurrentVersion" in key for key in indicators["registry_keys"])
    assert indicators["powershell_commands"]
    ids = {finding.id for finding in result.findings}
    assert "STR-POWERSHELL" in ids


def test_benign_xml_namespace_is_not_scored() -> None:
    payload = b"http://schemas.microsoft.com/SMI/2005/WindowsSettings\x00"
    result = analyze(payload)
    assert result.data["indicators"]["urls"] == []
    assert result.data["indicators"]["domains"] == []
    assert all(finding.id not in {"STR-URL", "STR-DOMAIN"} for finding in result.findings)


def test_version_like_ip_is_not_scored() -> None:
    result = analyze(b"6.0.0.0\x00" + b"185.220.101.42\x00")
    assert result.data["indicators"]["ips"] == ["185.220.101.42"]


def test_domain_inside_url_is_not_double_scored() -> None:
    result = analyze(b"http://c2.example.net/gate.php\x00")
    ids = {finding.id for finding in result.findings}
    assert "STR-URL" in ids
    assert "STR-DOMAIN" not in ids
