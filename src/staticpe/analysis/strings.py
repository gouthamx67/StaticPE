"""Stage 5: ASCII / UTF-16LE string extraction and indicator collection."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from staticpe.attack import technique
from staticpe.model import Finding, StageResult


MIN_LENGTH = 5
MAX_UNIQUE_STRINGS = 50_000
MAX_INDICATORS = 100
PREVIEW_SIZE = 20

ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LENGTH)
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LENGTH)

URL_RE = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s"'<>)\]]{3,}""")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"""(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"""
    r"""(?:com|net|org|io|ru|cn|xyz|top|info|biz|online|site|club|live|tk|ml|ga|cf|gq|"""
    r"""onion|co|uk|de|fr|br|in|jp|kr|us|gov|edu|cc|pw|ws|su|shop|app|dev)\b"""
)
WINDOWS_PATH_RE = re.compile(
    r"""(?i)(?:[a-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*)"""
    r"""|(?:%(?:appdata|localappdata|temp|tmp|systemroot|windir|programdata|userprofile)%"""
    r"""[\\/][^\s"'<>]*)"""
)
REGISTRY_RE = re.compile(
    r"""(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)"""
    r"""|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s"'<>]{2,}"""
)
REGISTRY_PATH_RE = re.compile(
    r"""(?i)\b(?:Software|System)\\[A-Za-z0-9_ .\\-]{3,}"""
)
UNIX_PATH_RE = re.compile(
    r"""(?<![\w.])/(?:etc|tmp|var/tmp|dev/shm|home|Users|Library|Applications|"""
    r"""private|opt|usr/local|usr/bin|bin|sbin)/[A-Za-z0-9_./-]{2,}"""
)
SHELL_COMMAND_RE = re.compile(
    r"""(?i)(?:\b(?:curl|wget)\s+[^\s]|(?:ba|z|k|c)?sh\s+-c\b|"""
    r"""chmod\s+\+x|nc\s+-e|/dev/tcp/|osascript\s|launchctl\s)"""
)

POWERSHELL_MARKERS = (
    "powershell",
    "pwsh",
    "invoke-expression",
    "frombase64string",
    "downloadstring",
    "net.webclient",
)
POWERSHELL_FLAGS = (
    "-enc",
    "-encodedcommand",
    "-nop",
    "-noprofile",
    "-w hidden",
    "-windowstyle hidden",
    "-executionpolicy",
    "-ep bypass",
    "-command",
    "-c ",
    "iex",
    "invoke-expression",
    "frombase64string",
    "downloadstring",
    "net.webclient",
)


def _clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}\"'")


BENIGN_URL_HOSTS = {
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "schemas.openxmlformats.org",
    "schemas.xmlsoap.org",
    "purl.org",
    "ns.adobe.com",
    "xmlns.com",
    "www.w3.org",
}


def _is_benign_host(host: str) -> bool:
    host = host.lower().strip(".")
    if host in BENIGN_URL_HOSTS:
        return True
    return any(host.endswith("." + benign) for benign in BENIGN_URL_HOSTS)


def _is_benign_url(value: str) -> bool:
    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        return False
    return _is_benign_host(host)


def _valid_ip(value: str) -> bool:
    try:
        parts = [int(part) for part in value.split(".")]
    except ValueError:
        return False
    if len(parts) != 4 or not all(0 <= part <= 255 for part in parts):
        return False
    if value in {"0.0.0.0", "255.255.255.255"}:
        return False
    # Version strings such as 6.0.0.0 are the classic false positive.
    if parts[1] == 0 and parts[2] == 0 and parts[3] == 0:
        return False
    if parts[0] in (0, 127) or parts[0] >= 224:
        return False
    return True


def _looks_like_powershell(text: str) -> bool:
    lowered = text.lower()
    if not any(marker in lowered for marker in POWERSHELL_MARKERS):
        return False
    return any(flag in lowered for flag in POWERSHELL_FLAGS)


def _collect_indicators(
    text: str,
    urls: set[str],
    ips: set[str],
    domains: set[str],
    paths: set[str],
    registry: set[str],
    powershell: set[str],
    unix_paths: set[str],
    commands: set[str],
) -> None:
    for match in URL_RE.finditer(text):
        cleaned = _clean_url(match.group(0))
        if not _is_benign_url(cleaned):
            urls.add(cleaned)
    for match in IP_RE.finditer(text):
        value = match.group(0)
        if _valid_ip(value):
            ips.add(value)
    for match in DOMAIN_RE.finditer(text):
        domain = match.group(0).lower().rstrip(".")
        if not _is_benign_host(domain):
            domains.add(domain)
    for match in WINDOWS_PATH_RE.finditer(text):
        value = match.group(0).rstrip(".,;:)]}\"'")
        if len(value) >= 4:
            paths.add(value)
    for regex in (REGISTRY_RE, REGISTRY_PATH_RE):
        for match in regex.finditer(text):
            registry.add(match.group(0).rstrip(".,;:)]}\"'"))
    for match in UNIX_PATH_RE.finditer(text):
        value = match.group(0).rstrip(".,;:)]}\"'")
        if len(value) >= 5:
            unix_paths.add(value)
    for match in SHELL_COMMAND_RE.finditer(text):
        commands.add(text.strip()[:500])
    if _looks_like_powershell(text):
        powershell.add(text.strip()[:500])


def _cap(values: set[str]) -> tuple[list[str], bool]:
    ordered = sorted(values)
    return ordered[:MAX_INDICATORS], len(ordered) > MAX_INDICATORS


def _severity_for(weight: int) -> str:
    if weight >= 16:
        return "high"
    if weight >= 8:
        return "medium"
    return "low"


def analyze(data: bytes) -> StageResult:
    seen: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    paths: set[str] = set()
    registry: set[str] = set()
    powershell: set[str] = set()
    unix_paths: set[str] = set()
    commands: set[str] = set()

    ascii_count = 0
    utf16_count = 0
    truncated = False

    for match in ASCII_RE.finditer(data):
        ascii_count += 1
        text = match.group(0).decode("ascii", errors="replace")
        if len(seen) < MAX_UNIQUE_STRINGS:
            seen.add(text)
        else:
            truncated = True
        _collect_indicators(
            text, urls, ips, domains, paths, registry, powershell, unix_paths, commands
        )

    for match in UTF16_RE.finditer(data):
        utf16_count += 1
        text = match.group(0).decode("utf-16le", errors="replace")
        if len(seen) < MAX_UNIQUE_STRINGS:
            seen.add(text)
        else:
            truncated = True
        _collect_indicators(
            text, urls, ips, domains, paths, registry, powershell, unix_paths, commands
        )

    url_list, urls_capped = _cap(urls)
    ip_list, ips_capped = _cap(ips)
    domain_list, domains_capped = _cap(domains)
    path_list, paths_capped = _cap(paths)
    registry_list, registry_capped = _cap(registry)
    powershell_list, powershell_capped = _cap(powershell)
    unix_path_list, unix_paths_capped = _cap(unix_paths)
    command_list, commands_capped = _cap(commands)

    preview = sorted(seen, key=lambda value: (-len(value), value))[:PREVIEW_SIZE]
    indicators = {
        "urls": url_list,
        "ips": ip_list,
        "domains": domain_list,
        "windows_paths": path_list,
        "registry_keys": registry_list,
        "powershell_commands": powershell_list,
        "unix_paths": unix_path_list,
        "shell_commands": command_list,
    }
    indicator_counts = {
        "urls": len(urls),
        "ips": len(ips),
        "domains": len(domains),
        "windows_paths": len(paths),
        "registry_keys": len(registry),
        "powershell_commands": len(powershell),
        "unix_paths": len(unix_paths),
        "shell_commands": len(commands),
    }

    data_out = {
        "ascii_count": ascii_count,
        "utf16_count": utf16_count,
        "unique_count": len(seen),
        "truncated": truncated
        or any(
            (
                urls_capped,
                ips_capped,
                domains_capped,
                paths_capped,
                registry_capped,
                powershell_capped,
                unix_paths_capped,
                commands_capped,
            )
        ),
        "preview": preview,
        "counts": indicator_counts,
        "indicators": indicators,
    }

    findings: list[Finding] = []

    if urls:
        weight = 5 + min(5, len(urls) - 1)
        findings.append(
            Finding(
                id="STR-URL",
                stage="strings",
                severity=_severity_for(weight),
                weight=weight,
                title="Embedded URL",
                detail=(
                    "URLs in a binary can be legitimate update endpoints, but they are "
                    "also a delivery or C2 channel. Their presence alone is not malicious."
                ),
                evidence=url_list[:5],
                techniques=[technique("T1071.001"), technique("T1608")],
                kill_chain="delivery",
            )
        )

    if ips:
        weight = 6 + min(4, len(ips) - 1)
        findings.append(
            Finding(
                id="STR-IP",
                stage="strings",
                severity=_severity_for(weight),
                weight=weight,
                title="Embedded IP address",
                detail=(
                    "Hard-coded IP addresses are common in C2 configuration and in "
                    "legitimate enterprise software; context matters."
                ),
                evidence=ip_list[:5],
                techniques=[technique("T1095")],
                kill_chain="command_and_control",
            )
        )

    # A domain that only appears inside an already-scored URL is not counted twice.
    standalone_domains = sorted(
        domain
        for domain in domains
        if not any(domain in url.lower() for url in urls)
    )
    if standalone_domains:
        weight = 3 + min(2, len(standalone_domains) - 1)
        findings.append(
            Finding(
                id="STR-DOMAIN",
                stage="strings",
                severity="low",
                weight=weight,
                title="Embedded domain name",
                detail="Domains can identify C2, update, telemetry, or help endpoints.",
                evidence=standalone_domains[:5],
                techniques=[technique("T1071.001")],
                kill_chain="command_and_control",
            )
        )

    if paths:
        weight = 2 + min(2, len(paths) - 1)
        findings.append(
            Finding(
                id="STR-PATH",
                stage="strings",
                severity="low",
                weight=weight,
                title="Embedded Windows path",
                detail=(
                    "Absolute paths and environment-variable paths are very common. "
                    "They are scored only as a weak contextual signal."
                ),
                evidence=path_list[:5],
                techniques=[technique("T1036")],
                kill_chain="defense_evasion",
            )
        )

    if registry:
        weight = 4 + min(2, len(registry) - 1)
        findings.append(
            Finding(
                id="STR-REGISTRY",
                stage="strings",
                severity=_severity_for(weight),
                weight=weight,
                title="Embedded registry key",
                detail=(
                    "Registry keys can indicate configuration, persistence, or "
                    "credential-store targeting."
                ),
                evidence=registry_list[:5],
                techniques=[technique("T1112")],
                kill_chain="persistence",
            )
        )

    if commands:
        weight = 6 + min(4, len(commands) - 1)
        findings.append(
            Finding(
                id="STR-SHELL",
                stage="strings",
                severity=_severity_for(weight),
                weight=weight,
                title="Embedded shell command",
                detail=(
                    "The file embeds text that invokes a shell, downloads content, "
                    "or changes executable permissions."
                ),
                evidence=command_list[:5],
                techniques=[technique("T1059.004")],
                kill_chain="execution",
            )
        )

    if powershell:
        weight = 16 + min(6, 2 * (len(powershell) - 1))
        findings.append(
            Finding(
                id="STR-POWERSHELL",
                stage="strings",
                severity="high",
                weight=weight,
                title="Embedded PowerShell command line",
                detail=(
                    "The file contains text that looks like a PowerShell invocation, "
                    "including encoded, hidden, download, or expression-evaluation flags."
                ),
                evidence=powershell_list[:5],
                techniques=[technique("T1059.001")],
                kill_chain="execution",
            )
        )

    warnings: list[str] = []
    if truncated:
        warnings.append("string extraction reached its safety cap; indicators may be incomplete")

    return StageResult(data=data_out, findings=findings, warnings=warnings)
