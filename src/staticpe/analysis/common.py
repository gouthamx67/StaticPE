"""Shared helpers for format-specific analyzers."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

from staticpe.attack import technique
from staticpe.model import Finding


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def decode_name(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def severity_for(weight: int) -> str:
    if weight >= 20:
        return "high"
    if weight >= 10:
        return "medium"
    if weight >= 1:
        return "low"
    return "info"


@dataclass(frozen=True)
class SymbolRule:
    apis: tuple[str, ...]
    base_weight: int
    bonus_per_extra: int
    max_bonus: int
    techniques: tuple[str, ...]
    kill_chain: str


@dataclass(frozen=True)
class SymbolCapability:
    key: str
    label: str
    summary: str
    rules: tuple[SymbolRule, ...]


# Symbols are Unix names. Mach-O adds a leading underscore, which the caller
# strips before matching. The set is deliberately conservative: these are
# capability hints, not proof of malicious behaviour.
SYMBOL_CAPABILITIES: tuple[SymbolCapability, ...] = (
    SymbolCapability(
        key="process_injection",
        label="Process injection",
        summary="APIs that read or write another process's memory or create remote threads.",
        rules=(
            SymbolRule(
                apis=(
                    "process_vm_writev",
                    "process_vm_readv",
                    "mach_vm_write",
                    "mach_vm_allocate",
                    "mach_vm_protect",
                    "vm_write",
                    "vm_allocate",
                    "vm_protect",
                    "task_for_pid",
                    "thread_create",
                    "thread_create_running",
                    "processor_set_tasks",
                ),
                base_weight=20,
                bonus_per_extra=2,
                max_bonus=6,
                techniques=("T1055",),
                kill_chain="defense_evasion",
            ),
        ),
    ),
    SymbolCapability(
        key="persistence",
        label="Persistence",
        summary="Privileged service or launch mechanisms that can survive a reboot.",
        rules=(
            SymbolRule(
                apis=(
                    "SMJobBless",
                    "SMJobSubmit",
                    "AuthorizationCreate",
                    "xpc_connection_create_mach_service",
                ),
                base_weight=14,
                bonus_per_extra=2,
                max_bonus=4,
                techniques=("T1543.003",),
                kill_chain="persistence",
            ),
        ),
    ),
    SymbolCapability(
        key="credential_access",
        label="Credential access",
        summary="APIs that read password databases, keychains, or security tokens.",
        rules=(
            SymbolRule(
                apis=(
                    "getspnam",
                    "crypt",
                    "SecKeychainFindGenericPassword",
                    "SecKeychainOpen",
                    "SecItemCopyMatching",
                    "SecItemExport",
                    "AuthorizationCopyRights",
                ),
                base_weight=18,
                bonus_per_extra=2,
                max_bonus=6,
                techniques=("T1555", "T1003"),
                kill_chain="credential_access",
            ),
        ),
    ),
    SymbolCapability(
        key="anti_analysis",
        label="Anti-analysis",
        summary="Debugger, environment, and process checks used to evade analysis.",
        rules=(
            SymbolRule(
                apis=(
                    "ptrace",
                    "task_get_exception_ports",
                ),
                base_weight=9,
                bonus_per_extra=1,
                max_bonus=4,
                techniques=("T1622",),
                kill_chain="defense_evasion",
            ),
        ),
    ),
    SymbolCapability(
        key="execution",
        label="Execution",
        summary="APIs that launch commands, processes, or interpreters.",
        rules=(
            SymbolRule(
                apis=(
                    "system",
                    "popen",
                    "execve",
                    "execl",
                    "execle",
                    "execlp",
                    "execv",
                    "execvp",
                    "posix_spawn",
                    "posix_spawnp",
                ),
                base_weight=5,
                bonus_per_extra=1,
                max_bonus=3,
                techniques=("T1106",),
                kill_chain="execution",
            ),
        ),
    ),
    SymbolCapability(
        key="networking",
        label="Networking",
        summary="Socket, HTTP, TLS, and URL-session APIs usable for command and control.",
        rules=(
            SymbolRule(
                apis=(
                    "socket",
                    "connect",
                    "bind",
                    "listen",
                    "accept",
                    "send",
                    "recv",
                    "sendto",
                    "recvfrom",
                    "getaddrinfo",
                    "gethostbyname",
                    "gethostbyname2",
                    "curl_easy_init",
                    "curl_easy_perform",
                    "SSL_connect",
                    "SSL_write",
                    "NSURLSession",
                    "NSURLConnection",
                    "CFStreamCreatePairWithSocketToHost",
                    "downloadTaskWithURL",
                    "dataTaskWithURL",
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


def _symbol_index() -> dict[str, str]:
    index: dict[str, str] = {}
    for capability in SYMBOL_CAPABILITIES:
        for rule in capability.rules:
            for api in rule.apis:
                index[api.lower()] = api
    return index


_SYMBOLS = _symbol_index()


def canonical_symbol(name: str) -> str | None:
    """Match a Unix symbol name, tolerating the Mach-O leading underscore."""

    lowered = name.lower()
    if lowered.startswith("_"):
        lowered = lowered[1:]
    return _SYMBOLS.get(lowered)


def build_symbol_imports(
    symbols: list[str],
    libraries: list[dict],
    *,
    platform: str,
) -> tuple[dict, list[Finding]]:
    """Build the same import/capability document used by the PE stage."""

    matches: dict[str, dict[str, list[str]]] = {}
    for raw_name in symbols:
        canonical = canonical_symbol(raw_name)
        if canonical is None:
            continue
        for capability in SYMBOL_CAPABILITIES:
            for rule in capability.rules:
                if canonical in rule.apis:
                    matches.setdefault(capability.key, {}).setdefault(canonical, [])
                    matches[capability.key][canonical].append(raw_name)
                    break

    capabilities_out: list[dict] = []
    findings: list[Finding] = []

    for capability in SYMBOL_CAPABILITIES:
        matched = matches.get(capability.key, {})
        if not matched:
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

        rule_weights: list[tuple[int, SymbolRule]] = []
        for rule in capability.rules:
            hits = [api for api in rule.apis if api in matched]
            if not hits:
                continue
            weight = rule.base_weight + min(
                rule.max_bonus, rule.bonus_per_extra * (len(hits) - 1)
            )
            rule_weights.append((weight, rule))

        rule_weights.sort(key=lambda item: (-item[0], item[1].apis[0]))
        best_weight, best_rule = rule_weights[0]
        total_weight = best_weight + min(4, 2 * (len(rule_weights) - 1))

        matched_api_names = sorted(matched)
        evidence = sorted(
            {
                f"{api} ({'; '.join(sorted(set(matched[api])))})"
                for api in matched_api_names
            }
        )
        techniques_used = []
        for _, rule in rule_weights:
            for tech_id in rule.techniques:
                tech = technique(tech_id)
                if tech not in techniques_used:
                    techniques_used.append(tech)
        kill_chain = best_rule.kill_chain

        capabilities_out.append(
            {
                "key": capability.key,
                "label": capability.label,
                "summary": capability.summary,
                "matched": True,
                "matched_apis": matched_api_names,
                "libraries": sorted({platform}),
                "weight": total_weight,
                "techniques": [tech.to_dict() for tech in techniques_used],
                "kill_chain": kill_chain,
            }
        )
        findings.append(
            Finding(
                id=f"IMP-{capability.key.upper()}",
                stage="imports",
                severity=severity_for(total_weight),
                weight=total_weight,
                title=f"{capability.label} APIs imported",
                detail=(
                    f"{len(matched_api_names)} symbol(s) in this capability were "
                    f"imported from the dynamic symbol table. {capability.summary}"
                ),
                evidence=evidence,
                techniques=techniques_used,
                kill_chain=kill_chain,
            )
        )

    total_functions = sum(len(item.get("functions", [])) for item in libraries)
    data = {
        "total_libraries": len(libraries),
        "total_functions": total_functions,
        "has_imports": bool(symbols),
        "libraries": libraries,
        "capabilities": capabilities_out,
    }
    warnings: list[str] = []
    if not symbols:
        warnings.append("no dynamic imports parsed (stripped, static, or malformed symbol table)")
    return data, findings


def build_packer_data(
    matches: list[dict], compiler: dict, entry_bytes: bytes = b""
) -> dict:
    return {
        "matches": matches,
        "entrypoint_bytes": entry_bytes[:16].hex(" "),
        "compiler": compiler,
    }


def packer_finding(matches: list[dict]) -> Finding | None:
    if not matches:
        return None
    top = matches[0]
    confidence = int(top["confidence"])
    if confidence >= 70:
        weight = 22
        severity = "high"
    elif confidence >= 40:
        weight = 12
        severity = "medium"
    else:
        weight = 5
        severity = "low"
    extra = [match for match in matches[1:] if int(match["confidence"]) >= 40]
    weight += min(6, 3 * len(extra))
    evidence = [
        f"{match['name']} confidence={match['confidence']}% ({match['label']}): "
        + "; ".join(match["evidence"])
        for match in matches
    ]
    return Finding(
        id="PACKER",
        stage="packers",
        severity=severity,
        weight=weight,
        title=f"Packer fingerprint: {top['name']}",
        detail=(
            "Packer detection is a confidence score, not a binary verdict. "
            "Legitimate installers also use packers, so the score is additive "
            "with the rest of the evidence."
        ),
        evidence=evidence,
        techniques=[technique("T1027.002")],
        kill_chain="defense_evasion",
        confidence=top["label"],
    )
