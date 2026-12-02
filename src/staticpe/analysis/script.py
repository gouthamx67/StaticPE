"""Static analysis for scripts. The file is decoded and pattern-matched, never run."""

from __future__ import annotations

import re
from pathlib import Path

from staticpe.analysis.common import severity_for
from staticpe.attack import Technique, technique
from staticpe.model import Finding, FormatResult

MAX_EVIDENCE = 8
MAX_LINE = 200
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>]+")
SUSPICIOUS_URL_RE = re.compile(
    r"(?i)(?:\b\d{1,3}(?:\.\d{1,3}){3}\b|\.onion\b|pastebin\.com|"
    r"transfer\.sh|ngrok\.io|discord(?:app)?\.com/api/webhooks|t\.me/|"
    r"anonfiles\.com|gofile\.io)"
)
ENCODED_RE = re.compile(
    r"(?i)(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|"
    r"FromBase64String|base64\s+(?:-d|--decode)|b64decode\s*\(|atob\s*\()"
)
EVAL_RE = re.compile(
    r"(?i)(?:\beval\s*\(|\bexec\s*\(|Invoke-Expression|\biex\b|"
    r"os\.system|subprocess\.(?:run|Popen|call)|child_process|"
    r"Runtime\.getRuntime\(\)\.exec|Start-Process)"
)
DOWNLOAD_RE = re.compile(
    r"(?i)(?:\bcurl\s|\bwget\s|Invoke-WebRequest|\biwr\b|DownloadString|"
    r"DownloadFile|requests\.(?:get|post)|urllib\.request|fetch\s*\()"
)
PIPE_TO_SHELL_RE = re.compile(
    r"(?i)(?:\|\s*(?:sudo\s+)?(?:ba|z|k|c)?sh\b|\|\s*iex\b|"
    r"bash\s+-c\s+['\"]?\$\(|iwr[^\n|]*\|\s*iex|curl[^\n|]*\|\s*(?:ba)?sh)"
)
SHELL_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:bash|zsh|ksh|csh)\s+-c\b|/bin/(?:ba|z|k|c)?sh\b|"
    r"python[0-9.]*\s+-c\b|perl\s+-e\b|ruby\s+-e\b|node\s+-e\b|"
    r"powershell(?:\.exe)?\s|cmd(?:\.exe)?\s+/c\b|osascript\s)"
)
PERSISTENCE_RE = re.compile(
    r"(?i)(?:crontab\s|/etc/cron|systemctl\s+(?:enable|start)|"
    r"/etc/systemd/system|rc\.local|LaunchAgents|LaunchDaemons|"
    r"launchctl\s+(?:load|bootstrap)|\.bashrc|\.zshrc|\.profile|"
    r"\.bash_profile|authorized_keys|schtasks\s+/create|reg\s+add|"
    r"CurrentVersion\\\\Run|New-ItemProperty[^\n]*Run|Startup)"
)
CREDENTIAL_RE = re.compile(
    r"(?i)(?:/etc/shadow|/etc/passwd|\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)|"
    r"\.aws/credentials|\.aws/config|keychain|"
    r"security\s+find-(?:generic|internet)-password|SecKeychain|"
    r"gpg\s+--export-secret|mimikatz|lsass|NTDS\.dit|"
    r"SAM\\|wallet\.dat)"
)
ANTI_ANALYSIS_RE = re.compile(
    r"(?i)(?:history\s+-c\b|unset\s+HISTFILE|HISTFILE=/dev/null|"
    r"set\s+\+o\s+history|\bptrace\b|\bLD_PRELOAD\b|\bstrace\b|\bgdb\b|\blldb\b)"
)
ANTI_FORENSICS_RE = re.compile(
    r"(?i)(?:rm\s+-rf\s+/var/log|shred\s|wevtutil\s+cl|"
    r"vssadmin\s+delete\s+shadows|bcdedit\s+/set|cipher\s+/w|"
    r"journalctl\s+--vacuum|truncate\s+-s\s*0\s+/var/log)"
)
REVERSE_SHELL_RE = re.compile(
    r"(?i)(?:/dev/tcp/|\bnc\s+[^\n]*-e\b|\bncat\s+[^\n]*-e\b|"
    r"socat\s+[^\n]*exec|(?:ba|z|k|c)?sh\s+-i\s*>&|"
    r"mkfifo[^\n]*\bnc\b)"
)
PERMISSION_RE = re.compile(
    r"(?i)(?:chmod\s+(?:u\+s|g\+s|4[0-7]{3}|[0-7]*7[0-7]*7)|"
    r"chown\s+root|setcap\s|setuid)"
)
MACOS_RE = re.compile(
    r"(?i)(?:osascript|launchctl|security\s+|defaults\s+write|"
    r"xattr\s+-d\s+com\.apple\.quarantine|spctl\s+--master-disable|"
    r"tccutil|codesign\s+--deep|pkgutil\s+--forget)"
)
WINDOWS_RE = re.compile(
    r"(?i)(?:powershell|cmd(?:\.exe)?\s+/c|wscript|cscript|mshta|"
    r"regsvr32|rundll32|certutil\s+-urlcache|bitsadmin|schtasks)"
)


def _decode(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace"), "utf-8-sig"
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace"), "utf-16-le"
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace"), "utf-16-be"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("latin-1"), "latin-1"
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), "utf-8-replace"


def _evidence(text: str, pattern: re.Pattern[str]) -> list[str]:
    out: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or not pattern.search(stripped):
            continue
        if len(stripped) > MAX_LINE:
            stripped = stripped[: MAX_LINE - 3] + "..."
        out.append(f"line {number}: {stripped}")
        if len(out) >= MAX_EVIDENCE:
            break
    return out


def _finding(
    finding_id: str,
    weight: int,
    title: str,
    detail: str,
    evidence: list[str],
    techniques: list[Technique],
    kill_chain: str,
) -> Finding:
    return Finding(
        id=finding_id,
        stage="script",
        severity=severity_for(weight),
        weight=weight,
        title=title,
        detail=detail,
        evidence=evidence,
        techniques=techniques,
        kill_chain=kill_chain,
    )


def _language(shebang: str, path: str) -> str:
    suffix = Path(path).suffix.lower() if path else ""
    lowered = shebang.lower()
    if "python" in lowered or suffix in (".py", ".pyw"):
        return "Python"
    if any(name in lowered for name in ("bash", "/sh", "zsh", "ksh", "fish")):
        return "Shell"
    if "node" in lowered or suffix in (".js", ".mjs", ".cjs", ".ts"):
        return "JavaScript/TypeScript"
    if "pwsh" in lowered or "powershell" in lowered or suffix in (".ps1", ".psm1"):
        return "PowerShell"
    if "perl" in lowered or suffix in (".pl", ".pm"):
        return "Perl"
    if "ruby" in lowered or suffix == ".rb":
        return "Ruby"
    if "php" in lowered or suffix == ".php":
        return "PHP"
    if "osascript" in lowered or suffix in (".applescript", ".scpt"):
        return "AppleScript"
    if suffix in (".bat", ".cmd"):
        return "Batch"
    if suffix in (".vbs", ".vbe", ".wsf"):
        return "VBScript/WSH"
    if suffix == ".lua":
        return "Lua"
    return "Unknown"


def analyze(data: bytes, *, path: str | Path | None = None, file_mode: int | None = None) -> FormatResult:
    text, encoding = _decode(data)
    path_string = str(path) if path is not None else ""
    lines = text.splitlines()
    shebang = lines[0].strip() if lines and lines[0].startswith("#!") else ""
    language = _language(shebang, path_string)
    max_line = max((len(line) for line in lines), default=0)
    non_ascii = sum(1 for char in text if ord(char) > 127)
    non_ascii_ratio = (non_ascii / len(text)) if text else 0.0
    urls = sorted(set(URL_RE.findall(text)))
    blobs = BASE64_BLOB.findall(text)

    findings: list[Finding] = []
    indicators: list[str] = []

    encoded_evidence = _evidence(text, ENCODED_RE)
    eval_evidence = _evidence(text, EVAL_RE)
    download_evidence = _evidence(text, DOWNLOAD_RE)
    shell_evidence = _evidence(text, SHELL_EXEC_RE)
    persistence_evidence = _evidence(text, PERSISTENCE_RE)
    credential_evidence = _evidence(text, CREDENTIAL_RE)
    anti_analysis_evidence = _evidence(text, ANTI_ANALYSIS_RE)
    anti_forensics_evidence = _evidence(text, ANTI_FORENSICS_RE)
    reverse_shell_evidence = _evidence(text, REVERSE_SHELL_RE)
    permission_evidence = _evidence(text, PERMISSION_RE)
    macos_evidence = _evidence(text, MACOS_RE)
    windows_evidence = _evidence(text, WINDOWS_RE)
    pipe_evidence = _evidence(text, PIPE_TO_SHELL_RE)
    suspicious_urls = sorted({url for url in urls if SUSPICIOUS_URL_RE.search(url)})

    if encoded_evidence:
        indicators.append("encoded-command")
        weight = 10
        if eval_evidence or blobs:
            weight = 16
        findings.append(
            _finding(
                "SCRIPT-ENCODED",
                weight,
                "Encoded or obfuscated command",
                (
                    "The script decodes or evaluates encoded content. This is "
                    "legitimate in some installers but frequently used to hide "
                    "the real command line."
                ),
                encoded_evidence,
                [technique("T1027"), technique("T1027.010"), technique("T1140")],
                "defense_evasion",
            )
        )

    if eval_evidence and not encoded_evidence:
        indicators.append("dynamic-evaluation")
        findings.append(
            _finding(
                "SCRIPT-EVAL",
                6,
                "Dynamic code evaluation",
                (
                    "The script evaluates or executes generated code. Review the "
                    "source that reaches this sink."
                ),
                eval_evidence,
                [technique("T1059.004"), technique("T1059.006")],
                "execution",
            )
        )

    if blobs and encoded_evidence:
        indicators.append("embedded-base64")
        findings.append(
            _finding(
                "SCRIPT-BASE64",
                7,
                "Embedded base64 payload",
                (
                    "A long base64 block appears next to a decoder. The decoded "
                    "content is not inspected automatically."
                ),
                [
                    f"{len(blobs)} base64-like block(s), longest {max(map(len, blobs))} chars",
                    *encoded_evidence[:3],
                ],
                [technique("T1027"), technique("T1140"), technique("T1027.009")],
                "defense_evasion",
            )
        )

    if download_evidence:
        indicators.append("download")
        weight = 12 if urls else 8
        findings.append(
            _finding(
                "SCRIPT-DOWNLOAD",
                weight,
                "Network download capability",
                (
                    "The script can retrieve remote content. Combined with an "
                    "interpreter or executable sink this becomes a staging risk."
                ),
                download_evidence,
                [technique("T1105"), technique("T1071.001")],
                "command_and_control",
            )
        )

    if (download_evidence or urls) and (pipe_evidence or eval_evidence):
        indicators.append("download-and-execute")
        findings.append(
            _finding(
                "SCRIPT-DOWNLOAD-EXEC",
                22,
                "Download-and-execute pattern",
                (
                    "Remote content is fetched and then piped to an interpreter "
                    "or evaluated. This is a high-confidence staging pattern."
                ),
                [*download_evidence[:4], *(pipe_evidence or eval_evidence)[:4]],
                [
                    technique("T1105"),
                    technique("T1059.004"),
                    technique("T1059.001"),
                    technique("T1071.001"),
                ],
                "execution",
            )
        )

    if shell_evidence:
        indicators.append("command-execution")
        findings.append(
            _finding(
                "SCRIPT-EXEC",
                6,
                "Command or interpreter execution",
                (
                    "The script invokes a shell or interpreter. This is common in "
                    "automation and should be read in context."
                ),
                shell_evidence,
                [technique("T1059.004"), technique("T1059.006"), technique("T1059.007")],
                "execution",
            )
        )

    if persistence_evidence:
        indicators.append("persistence")
        findings.append(
            _finding(
                "SCRIPT-PERSISTENCE",
                14,
                "Persistence mechanism",
                (
                    "The script references a boot, login, scheduled-task, or shell "
                    "profile persistence location."
                ),
                persistence_evidence,
                [
                    technique("T1053.003"),
                    technique("T1543.001"),
                    technique("T1543.002"),
                    technique("T1546.004"),
                    technique("T1098.004"),
                ],
                "persistence",
            )
        )

    if credential_evidence:
        indicators.append("credential-access")
        findings.append(
            _finding(
                "SCRIPT-CREDENTIAL",
                18,
                "Credential or key material access",
                (
                    "The script references password stores, private keys, cloud "
                    "credentials, or keychain APIs."
                ),
                credential_evidence,
                [technique("T1552.001"), technique("T1552.004"), technique("T1555")],
                "credential_access",
            )
        )

    if anti_analysis_evidence:
        indicators.append("anti-analysis")
        findings.append(
            _finding(
                "SCRIPT-ANTI-ANALYSIS",
                8,
                "Anti-analysis or history tampering",
                (
                    "The script disables shell history, uses debugger tooling, or "
                    "otherwise tries to frustrate inspection."
                ),
                anti_analysis_evidence,
                [technique("T1070.003"), technique("T1622")],
                "defense_evasion",
            )
        )

    if anti_forensics_evidence:
        indicators.append("anti-forensics")
        findings.append(
            _finding(
                "SCRIPT-ANTI-FORENSICS",
                12,
                "Log or forensic artefact removal",
                (
                    "The script references deletion of logs, shadow copies, or "
                    "other forensic artefacts."
                ),
                anti_forensics_evidence,
                [technique("T1070.003"), technique("T1070.004")],
                "defense_evasion",
            )
        )

    if reverse_shell_evidence:
        indicators.append("reverse-shell")
        findings.append(
            _finding(
                "SCRIPT-REVERSE-SHELL",
                24,
                "Reverse shell pattern",
                (
                    "The script contains a shell connected to a socket. This is a "
                    "high-confidence interactive-access pattern."
                ),
                reverse_shell_evidence,
                [technique("T1059.004"), technique("T1095")],
                "command_and_control",
            )
        )

    if permission_evidence:
        indicators.append("privilege-change")
        findings.append(
            _finding(
                "SCRIPT-PERMISSIONS",
                8,
                "Privilege or permission modification",
                (
                    "The script changes file permissions, setuid bits, or Linux "
                    "capabilities."
                ),
                permission_evidence,
                [technique("T1222"), technique("T1548")],
                "defense_evasion",
            )
        )

    if macos_evidence:
        indicators.append("macos-actions")
        findings.append(
            _finding(
                "SCRIPT-MACOS",
                10,
                "macOS-specific system action",
                (
                    "The script uses launchd, Keychain, quarantine, Gatekeeper, or "
                    "AppleScript functionality."
                ),
                macos_evidence,
                [technique("T1543.001"), technique("T1555"), technique("T1059.004")],
                "persistence",
            )
        )

    if windows_evidence:
        indicators.append("windows-scripting")
        findings.append(
            _finding(
                "SCRIPT-WINDOWS",
                8,
                "Windows scripting or LOLBin usage",
                (
                    "The script uses PowerShell, WSH, mshta, certutil, or another "
                    "Windows scripting mechanism."
                ),
                windows_evidence,
                [technique("T1059.001"), technique("T1105")],
                "execution",
            )
        )

    if suspicious_urls:
        indicators.append("suspicious-url")
        findings.append(
            _finding(
                "SCRIPT-SUSPICIOUS-URL",
                6,
                "Suspicious URL indicator",
                (
                    "A URL points at a raw address, anonymous file host, webhook, "
                    "or anonymity service."
                ),
                suspicious_urls[:MAX_EVIDENCE],
                [technique("T1071.001"), technique("T1105")],
                "command_and_control",
            )
        )

    if non_ascii_ratio >= 0.30 and len(text) >= 64:
        indicators.append("high-non-ascii")
        findings.append(
            _finding(
                "SCRIPT-OBFUSCATED",
                5,
                "High non-ASCII content",
                (
                    "A large fraction of the script is non-ASCII. This can be a "
                    "legitimate localization file or an obfuscation layer."
                ),
                [f"non-ASCII ratio={non_ascii_ratio:.2f}", f"encoding={encoding}"],
                [technique("T1027")],
                "defense_evasion",
            )
        )

    if file_mode is not None and file_mode & 0o6000:
        findings.append(
            _finding(
                "FILE-SETUID",
                8,
                "Setuid or setgid script",
                (
                    "The file mode grants setuid or setgid privileges. Scripts with "
                    "these bits are especially fragile and unusual."
                ),
                [f"mode={oct(file_mode)}"],
                [technique("T1548")],
                "defense_evasion",
            )
        )

    headers = {
        "format": "script",
        "type": "script",
        "machine": "text",
        "bits": 0,
        "endianness": "n/a",
        "os_abi": language,
        "abi_version": 0,
        "entrypoint_rva": 0,
        "entrypoint": None,
        "entrypoint_section": None,
        "section_count": 0,
        "program_header_count": 0,
        "interpreter": shebang or None,
        "needed_libraries": [],
        "soname": None,
        "rpath": [],
        "runpath": [],
        "build_id": None,
        "pie": False,
        "nx": True,
        "relro": None,
        "canary": False,
        "fortify": False,
        "setuid": bool(file_mode is not None and file_mode & 0o6000),
        "stripped": False,
        "signature_present": False,
        "compile_timestamp_iso": None,
        "encrypted": False,
        "fat": False,
        "architectures": [],
        "line_count": len(lines),
        "encoding": encoding,
        "max_line_length": max_line,
        "non_ascii_ratio": round(non_ascii_ratio, 4),
    }
    sections = {
        "count": 0,
        "entrypoint_rva": 0,
        "entrypoint_section": None,
        "segments": [],
        "sections": [],
    }
    imports = {
        "total_libraries": 0,
        "total_functions": 0,
        "has_imports": False,
        "libraries": [],
        "capabilities": [],
    }
    packer = {
        "matches": [],
        "entrypoint_bytes": "",
        "compiler": {"matches": []},
    }
    extra = {
        "script": {
            "language": language,
            "shebang": shebang or None,
            "urls": urls,
            "suspicious_urls": suspicious_urls,
            "base64_blocks": len(blobs),
            "indicators": sorted(set(indicators)),
            "non_ascii_chars": non_ascii,
        }
    }
    warnings: list[str] = []
    if not text:
        warnings.append("script is empty")
    return FormatResult(
        headers=headers,
        sections=sections,
        imports=imports,
        packer=packer,
        findings=findings,
        warnings=warnings,
        extra=extra,
    )
