"""MITRE ATT&CK technique metadata and kill-chain vocabulary.

The mappings are deliberately coarse. A static import or string can *support*
a technique, it cannot prove execution of that technique.
"""

from __future__ import annotations

from staticpe.model import Technique


_TECHNIQUES: dict[str, Technique] = {
    "T1003": Technique("T1003", "OS Credential Dumping", "credential-access", "credential_access"),
    "T1027": Technique(
        "T1027", "Obfuscated Files or Information", "stealth", "defense_evasion"
    ),
    "T1027.002": Technique(
        "T1027.002", "Software Packing", "stealth", "defense_evasion"
    ),
    "T1027.009": Technique(
        "T1027.009", "Embedded Payloads", "stealth", "defense_evasion"
    ),
    "T1036": Technique("T1036", "Masquerading", "stealth", "defense_evasion"),
    "T1055": Technique("T1055", "Process Injection", "stealth", "defense_evasion"),
    "T1059.001": Technique(
        "T1059.001", "PowerShell", "execution", "execution"
    ),
    "T1059.004": Technique("T1059.004", "Unix Shell", "execution", "execution"),
    "T1059.006": Technique("T1059.006", "Python", "execution", "execution"),
    "T1059.007": Technique("T1059.007", "JavaScript", "execution", "execution"),
    "T1053.003": Technique("T1053.003", "Cron", "persistence", "persistence"),
    "T1543.001": Technique(
        "T1543.001", "Launch Agent", "persistence", "persistence"
    ),
    "T1543.002": Technique(
        "T1543.002", "Systemd Service", "persistence", "persistence"
    ),
    "T1546.004": Technique(
        "T1546.004", "Unix Shell Configuration Modification", "persistence", "persistence"
    ),
    "T1098.004": Technique(
        "T1098.004", "SSH Authorized Keys", "persistence", "persistence"
    ),
    "T1548": Technique(
        "T1548", "Abuse Elevation Control Mechanism", "defense-evasion", "defense_evasion"
    ),
    "T1574": Technique(
        "T1574", "Hijack Execution Flow", "defense-evasion", "defense_evasion"
    ),
    "T1070.003": Technique(
        "T1070.003", "Clear Command History", "defense-evasion", "defense_evasion"
    ),
    "T1070.004": Technique(
        "T1070.004", "File Deletion", "defense-evasion", "defense_evasion"
    ),
    "T1222": Technique(
        "T1222", "File and Directory Permissions Modification", "defense-evasion", "defense_evasion"
    ),
    "T1552.001": Technique(
        "T1552.001", "Credentials In Files", "credential-access", "credential_access"
    ),
    "T1552.004": Technique(
        "T1552.004", "Private Keys", "credential-access", "credential_access"
    ),
    "T1027.010": Technique(
        "T1027.010", "Command Obfuscation", "stealth", "defense_evasion"
    ),
    "T1140": Technique(
        "T1140", "Deobfuscate/Decode Files or Information", "stealth", "defense_evasion"
    ),
    "T1071": Technique(
        "T1071", "Application Layer Protocol", "command-and-control", "command_and_control"
    ),
    "T1071.001": Technique(
        "T1071.001", "Web Protocols", "command-and-control", "command_and_control"
    ),
    "T1095": Technique(
        "T1095",
        "Non-Application Layer Protocol",
        "command-and-control",
        "command_and_control",
    ),
    "T1105": Technique(
        "T1105", "Ingress Tool Transfer", "command-and-control", "command_and_control"
    ),
    "T1106": Technique("T1106", "Native API", "execution", "execution"),
    "T1112": Technique("T1112", "Modify Registry", "stealth", "persistence"),
    "T1543.003": Technique(
        "T1543.003", "Windows Service", "persistence", "persistence"
    ),
    "T1555": Technique(
        "T1555",
        "Credentials from Password Stores",
        "credential-access",
        "credential_access",
    ),
    "T1588": Technique(
        "T1588", "Obtain Capabilities", "resource-development", "delivery"
    ),
    "T1608": Technique(
        "T1608", "Stage Capabilities", "resource-development", "delivery"
    ),
    "T1622": Technique("T1622", "Debugger Evasion", "stealth", "defense_evasion"),
}


KILL_CHAIN_STAGES: tuple[tuple[str, str], ...] = (
    ("delivery", "How the sample or its second stage reaches the victim (embedded URL, staged payload)."),
    ("execution", "Code or command execution primitives present in the file."),
    ("persistence", "Mechanisms that survive reboot or logoff."),
    ("defense_evasion", "Packing, injection, anti-debug, timestomping and other hiding behaviour."),
    ("credential_access", "Access to stored credentials or logon sessions."),
    ("command_and_control", "Network channels a sample could use to receive instructions."),
)


def technique(technique_id: str) -> Technique:
    return _TECHNIQUES[technique_id]


def techniques(*ids: str) -> list[Technique]:
    return [_TECHNIQUES[i] for i in ids]
