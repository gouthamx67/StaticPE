"""Stage 4: import-table analysis grouped by attacker capability."""

from __future__ import annotations

from dataclasses import dataclass

from staticpe.attack import technique
from staticpe.model import Finding, StageResult

try:
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ApiRule:
    apis: tuple[str, ...]
    base_weight: int
    bonus_per_extra: int = 1
    max_bonus: int = 4
    techniques: tuple[str, ...] = ()
    kill_chain: str | None = None


@dataclass(frozen=True)
class Capability:
    key: str
    label: str
    summary: str
    rules: tuple[ApiRule, ...]


CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        key="process_injection",
        label="Process injection",
        summary="APIs used to allocate or write memory in another process and start remote code.",
        rules=(
            ApiRule(
                apis=(
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                    "CreateRemoteThreadEx",
                    "NtWriteVirtualMemory",
                    "NtCreateThreadEx",
                    "NtUnmapViewOfSection",
                    "QueueUserAPC",
                    "SetThreadContext",
                    "VirtualProtectEx",
                    "RtlCreateUserThread",
                ),
                base_weight=20,
                bonus_per_extra=2,
                max_bonus=6,
                techniques=("T1055",),
                kill_chain="defense_evasion",
            ),
        ),
    ),
    Capability(
        key="persistence",
        label="Persistence",
        summary="Registry writes and Windows service APIs that can survive a reboot.",
        rules=(
            ApiRule(
                apis=(
                    "RegSetValueEx",
                    "RegSetKeyValue",
                    "RegCreateKeyEx",
                ),
                base_weight=3,
                bonus_per_extra=1,
                max_bonus=1,
                techniques=("T1112",),
                kill_chain="persistence",
            ),
            ApiRule(
                apis=(
                    "CreateService",
                    "ChangeServiceConfig",
                    "StartService",
                    "OpenSCManager",
                    "CreateServiceEx",
                ),
                base_weight=18,
                bonus_per_extra=2,
                max_bonus=4,
                techniques=("T1543.003",),
                kill_chain="persistence",
            ),
        ),
    ),
    Capability(
        key="credential_access",
        label="Credential access",
        summary="APIs that read, decrypt, or dump stored credentials and logon sessions.",
        rules=(
            ApiRule(
                apis=(
                    "CryptUnprotectData",
                    "LsaEnumerateLogonSessions",
                    "LsaOpenPolicy",
                    "CredEnumerate",
                    "CredRead",
                    "MiniDumpWriteDump",
                ),
                base_weight=20,
                bonus_per_extra=2,
                max_bonus=6,
                techniques=("T1555", "T1003"),
                kill_chain="credential_access",
            ),
        ),
    ),
    Capability(
        key="anti_analysis",
        label="Anti-analysis",
        summary="Debugger and process-information checks used to evade sandboxes and analysts.",
        rules=(
            ApiRule(
                apis=(
                    "IsDebuggerPresent",
                    "CheckRemoteDebuggerPresent",
                    "NtQueryInformationProcess",
                    "NtSetInformationThread",
                    "OutputDebugString",
                ),
                base_weight=10,
                bonus_per_extra=2,
                max_bonus=4,
                techniques=("T1622",),
                kill_chain="defense_evasion",
            ),
        ),
    ),
    Capability(
        key="execution",
        label="Execution",
        summary="APIs that launch processes or shell commands.",
        rules=(
            ApiRule(
                apis=(
                    "WinExec",
                    "ShellExecute",
                    "ShellExecuteEx",
                    "CreateProcess",
                    "CreateProcessAsUser",
                    "CreateProcessWithLogonW",
                    "system",
                    "_wsystem",
                ),
                base_weight=5,
                bonus_per_extra=1,
                max_bonus=3,
                techniques=("T1106",),
                kill_chain="execution",
            ),
        ),
    ),
    Capability(
        key="networking",
        label="Networking",
        summary="HTTP, WinINet, WinHTTP and Winsock APIs usable for command and control.",
        rules=(
            ApiRule(
                apis=(
                    "InternetOpen",
                    "InternetOpenUrl",
                    "InternetConnect",
                    "InternetReadFile",
                    "WinHttpOpen",
                    "WinHttpConnect",
                    "WSAStartup",
                    "URLDownloadToFile",
                    "HttpSendRequest",
                    "HttpOpenRequest",
                    "WinHttpSendRequest",
                ),
                base_weight=8,
                bonus_per_extra=1,
                max_bonus=4,
                techniques=("T1071.001", "T1095", "T1105"),
                kill_chain="command_and_control",
            ),
        ),
    ),
)


def _canonical_lookup() -> dict[str, str]:
    lookup: dict[str, str] = {}
    for capability in CAPABILITIES:
        for rule in capability.rules:
            for api in rule.apis:
                lookup[api.lower()] = api
    return lookup


_CANONICAL = _canonical_lookup()


def canonical_api(name: str) -> str | None:
    """Match A/W-suffixed imports to their canonical capability name."""

    lowered = name.lower()
    if lowered in _CANONICAL:
        return _CANONICAL[lowered]
    if len(lowered) > 2 and lowered[-1] in {"a", "w"}:
        base = lowered[:-1]
        if base in _CANONICAL:
            return _CANONICAL[base]
    return None


def _severity(weight: int) -> str:
    if weight >= 20:
        return "high"
    if weight >= 10:
        return "medium"
    if weight >= 1:
        return "low"
    return "info"


def _imported_functions(pe: "pefile.PE") -> tuple[list[dict], list[tuple[str, str, str]]]:
    libraries: list[dict] = []
    flat: list[tuple[str, str, str]] = []

    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        try:
            dll = entry.dll.decode("utf-8", errors="replace")
        except Exception:
            dll = str(entry.dll)
        functions: list[dict] = []
        for imp in entry.imports:
            if imp.name:
                name = imp.name.decode("utf-8", errors="replace")
                functions.append({"name": name, "ordinal": None})
                flat.append((dll, name, "name"))
            else:
                ordinal = int(imp.ordinal) if imp.ordinal is not None else -1
                display = f"#{ordinal}"
                functions.append({"name": display, "ordinal": ordinal})
                flat.append((dll, display, "ordinal"))
        libraries.append({"name": dll, "functions": functions})

    return libraries, flat


def analyze(pe: "pefile.PE") -> StageResult:
    libraries, flat = _imported_functions(pe)

    # canonical_api -> list of "dll!api"
    matches: dict[str, list[str]] = {}
    for dll, name, kind in flat:
        if kind != "name":
            continue
        canonical = canonical_api(name)
        if canonical is None:
            continue
        matches.setdefault(canonical, []).append(f"{dll}!{name}")

    findings: list[Finding] = []
    capabilities_out: list[dict] = []

    for capability in CAPABILITIES:
        matched_api_names: list[str] = []
        evidence: list[str] = []
        rule_weights: list[tuple[int, ApiRule]] = []
        techniques_used: list = []
        kill_chain: str | None = None

        for rule in capability.rules:
            rule_matches = [
                api for api in rule.apis if api in matches
            ]
            if not rule_matches:
                continue
            for api in rule_matches:
                matched_api_names.append(api)
                evidence.extend(matches[api])
            weight = rule.base_weight + min(
                rule.max_bonus, rule.bonus_per_extra * (len(rule_matches) - 1)
            )
            rule_weights.append((weight, rule))
            for tech_id in rule.techniques:
                tech = technique(tech_id)
                if tech not in techniques_used:
                    techniques_used.append(tech)
            if kill_chain is None:
                kill_chain = rule.kill_chain

        if not rule_weights:
            capabilities_out.append(
                {
                    "key": capability.key,
                    "label": capability.label,
                    "summary": capability.summary,
                    "matched": False,
                    "matched_apis": [],
                    "libraries": [],
                    "weight": 0,
                    "techniques": [],
                    "kill_chain": None,
                }
            )
            continue

        rule_weights.sort(key=lambda item: (-item[0], item[1].apis[0]))
        best_weight, best_rule = rule_weights[0]
        extra_rules = len(rule_weights) - 1
        total_weight = best_weight + min(4, 2 * extra_rules)
        if kill_chain is None:
            kill_chain = best_rule.kill_chain

        matched_api_names = sorted(set(matched_api_names))
        evidence = sorted(set(evidence))
        libraries_hit = sorted({item.split("!", 1)[0] for item in evidence})

        capabilities_out.append(
            {
                "key": capability.key,
                "label": capability.label,
                "summary": capability.summary,
                "matched": True,
                "matched_apis": matched_api_names,
                "libraries": libraries_hit,
                "weight": total_weight,
                "techniques": [tech.to_dict() for tech in techniques_used],
                "kill_chain": kill_chain,
            }
        )

        findings.append(
            Finding(
                id=f"IMP-{capability.key.upper()}",
                stage="imports",
                severity=_severity(total_weight),
                weight=total_weight,
                title=f"{capability.label} APIs imported",
                detail=(
                    f"{len(matched_api_names)} API(s) in this capability were imported. "
                    f"{capability.summary}"
                ),
                evidence=evidence,
                techniques=techniques_used,
                kill_chain=kill_chain,
            )
        )

    total_functions = sum(len(lib["functions"]) for lib in libraries)
    data = {
        "total_libraries": len(libraries),
        "total_functions": total_functions,
        "has_imports": bool(libraries),
        "libraries": libraries,
        "capabilities": capabilities_out,
    }

    warnings: list[str] = []
    if not libraries:
        warnings.append("no imports parsed (packed, stripped, or malformed import table)")

    return StageResult(data=data, findings=findings, warnings=warnings)
