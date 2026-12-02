"""Derive ATT&CK and kill-chain views from the finding list."""

from __future__ import annotations

from staticpe.attack import KILL_CHAIN_STAGES
from staticpe.model import Finding


def build_attack_table(findings: list[Finding]) -> list[dict]:
    techniques: dict[str, dict] = {}
    for finding in findings:
        for tech in finding.techniques:
            entry = techniques.setdefault(
                tech.id,
                {
                    "id": tech.id,
                    "name": tech.name,
                    "tactic": tech.tactic,
                    "kill_chain": tech.kill_chain,
                    "finding_ids": set(),
                },
            )
            entry["finding_ids"].add(finding.id)
    table = []
    for entry in techniques.values():
        entry["finding_ids"] = sorted(entry["finding_ids"])
        table.append(entry)
    table.sort(key=lambda item: item["id"])
    return table


def build_kill_chain_table(findings: list[Finding]) -> list[dict]:
    table: list[dict] = []
    for stage, description in KILL_CHAIN_STAGES:
        stage_findings = [
            finding
            for finding in findings
            if finding.kill_chain == stage and finding.weight != 0
        ]
        stage_findings.sort(key=lambda finding: (-finding.weight, finding.id))
        table.append(
            {
                "stage": stage,
                "description": description,
                "finding_ids": [finding.id for finding in stage_findings],
                "findings": [
                    {
                        "id": finding.id,
                        "title": finding.title,
                        "weight": finding.weight,
                        "severity": finding.severity,
                    }
                    for finding in stage_findings
                ],
            }
        )
    return table
