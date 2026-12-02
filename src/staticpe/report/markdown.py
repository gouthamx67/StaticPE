"""Markdown report renderer with ATT&CK and kill-chain tables."""

from __future__ import annotations

from typing import Iterable, Sequence


def _cell(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|")


def _row(values: Iterable[object]) -> str:
    return "| " + " | ".join(_cell(value) for value in values) + " |"


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    lines = [_row(headers), "|" + "|".join("---" for _ in headers) + "|"]
    lines.extend(_row(row) for row in rows)
    return lines


def _yes_no(value: object) -> str:
    if value is None:
        return "-"
    return "yes" if value else "no"


def _header_rows(result: dict) -> list[list[object]]:
    headers = result["headers"]
    sections = result["sections"]
    fmt = result["file"].get("format", "pe")
    rows: list[list[object]] = [
        ["Format", result["file"].get("format_label", fmt)],
        ["Type", headers.get("type", "-")],
        ["Machine", headers.get("machine", "-")],
        ["Bits", headers.get("bits") or "n/a"],
        ["Endianness", headers.get("endianness", "-")],
        ["OS ABI / platform", headers.get("platform") or headers.get("os_abi", "-")],
    ]
    if fmt == "pe":
        rows.extend(
            [
                ["Compile timestamp", headers.get("compile_timestamp_iso", "-")],
                ["Subsystem", headers.get("subsystem", "-")],
                ["Linker version", headers.get("linker_version", "-")],
            ]
        )
    rows.append(["Entry point", f"0x{int(headers.get('entrypoint_rva') or 0):x}"])
    if fmt == "pe":
        rows.append(["Image base", f"0x{int(headers.get('image_base') or 0):x}"])
    rows.extend(
        [
            [
                "Sections",
                headers.get("number_of_sections", headers.get("section_count", "-")),
            ],
            [
                "Segments / load commands",
                len(sections.get("segments", []))
                or headers.get("program_header_count", "-"),
            ],
            ["Interpreter", headers.get("interpreter") or "-"],
            [
                "Needed libraries",
                ", ".join(headers.get("needed_libraries", []) or []) or "-",
            ],
            ["PIE", _yes_no(headers.get("pie"))],
            ["NX", _yes_no(headers.get("nx"))],
            [
                "Signature",
                "present (not validated)" if headers.get("signature_present") else "absent",
            ],
            ["Build ID / UUID", headers.get("build_id") or "-"],
            [
                "Min OS / SDK",
                " / ".join(
                    value
                    for value in (headers.get("min_os"), headers.get("sdk"))
                    if value
                )
                or "-",
            ],
            ["Encrypted", _yes_no(headers.get("encrypted", False))],
        ]
    )
    if fmt == "pe":
        rows.append(
            [
                "Rich header",
                "present" if headers.get("rich_header_present") else "absent",
            ]
        )
    return rows


def _format_detail_rows(result: dict) -> list[list[object]]:
    details = result.get("format_specific") or {}
    rows: list[list[object]] = []
    bundle = details.get("bundle")
    if bundle:
        rows.extend(
            [
                ["Bundle identifier", bundle.get("identifier") or "-"],
                ["Bundle version", bundle.get("version") or "-"],
                ["Bundle executable", bundle.get("main_executable") or "-"],
                ["Bundle minimum OS", bundle.get("minimum_os") or "-"],
                ["Bundle frameworks", len(bundle.get("frameworks", []))],
                ["Bundle resources", len(bundle.get("resources", []))],
            ]
        )
    if "elf" in details:
        elf = details["elf"]
        rows.extend([
            ["ELF type", elf.get("type", "-")],
            ["OS ABI", elf.get("os_abi", "-")],
            ["Interpreter", elf.get("interpreter") or "-"],
            ["SONAME", elf.get("soname") or "-"],
            ["Build ID", elf.get("build_id") or "-"],
            ["Exported symbols", elf.get("exports", "-")],
            ["Dynamic symbols", elf.get("dynamic_symbols", "-")],
            ["RPATH", ", ".join(elf.get("rpath", [])) or "-"],
            ["RUNPATH", ", ".join(elf.get("runpath", [])) or "-"],
            ["Needed libraries", ", ".join(elf.get("needed_libraries", [])) or "-"],
            ["Dynamic tags", len(elf.get("dynamic_tags", []))],
        ])
        return rows
    if "macho" in details:
        macho = details["macho"]
        architectures = macho.get("fat_architectures", [])
        rows.extend([
            ["Mach-O type", macho.get("filetype", "-")],
            ["Platform", macho.get("platform") or "-"],
            ["Minimum OS", macho.get("min_os") or "-"],
            ["SDK", macho.get("sdk") or "-"],
            ["UUID", macho.get("uuid") or "-"],
            ["Dynamic linker", macho.get("dylinker") or "-"],
            ["Encrypted", _yes_no(macho.get("encrypted"))],
            ["Symbols parsed", macho.get("symbols", "-")],
            ["Exports", macho.get("exports", "-")],
            ["Dylibs", ", ".join(macho.get("dylibs", [])) or "-"],
            ["RPATH", ", ".join(macho.get("rpaths", [])) or "-"],
            [
                "Fat slices",
                ", ".join(arch.get("machine", "?") for arch in architectures)
                or "thin",
            ],
        ])
        return rows
    if "script" in details:
        script = details["script"]
        rows.extend([
            ["Language", script.get("language", "-")],
            ["Shebang", script.get("shebang") or "-"],
            ["Encoding", result["headers"].get("encoding", "-")],
            ["Lines", result["headers"].get("line_count", "-")],
            ["Longest line", result["headers"].get("max_line_length", "-")],
            ["Base64-like blocks", script.get("base64_blocks", 0)],
            ["Indicators", ", ".join(script.get("indicators", [])) or "-"],
            ["URLs", ", ".join(script.get("urls", [])) or "-"],
            ["Suspicious URLs", ", ".join(script.get("suspicious_urls", [])) or "-"],
        ])
        return rows
    return rows


def render(result: dict) -> str:
    scoring = result["scoring"]
    headers = result["headers"]
    hashes = result["hashes"]
    sections = result["sections"]
    imports = result["imports"]
    strings = result["strings"]
    packer = result["packer"]

    lines: list[str] = []
    lines.append(f"# StaticPE triage report: `{result['file']['name']}`")
    lines.append("")
    lines.append(
        f"**Verdict: {scoring['band_label']} ({scoring['score']}/100)**  "
        f"Bands: clean 0-{scoring['thresholds']['clean_max']}, "
        f"suspicious {scoring['thresholds']['clean_max'] + 1}-"
        f"{scoring['thresholds']['suspicious_max']}, "
        f"likely-malicious {scoring['thresholds']['malicious_min']}-100."
    )
    if scoring["capped"]:
        lines.append("")
        lines.append(
            f"The raw reason total is {scoring['raw_score']}; the displayed score is capped at 100."
        )
    lines.append("")
    lines.append("Static-only analysis. The sample was never executed and no network call was made.")
    lines.append("")

    lines.append("## File")
    lines.append("")
    lines.extend(
        _table(
            ["Field", "Value"],
            [
                ["Path", f"`{result['file']['path']}`"],
                [
                    "Format",
                    result["file"].get(
                        "format_label", result["file"].get("format", "-")
                    ),
                ],
                ["Size", f"{result['file']['size']} bytes"],
                ["Tool version", result["tool"]["version"]],
                ["Schema", result["schema_version"]],
            ],
        )
    )
    lines.append("")

    lines.append("## Hashes")
    lines.append("")
    lines.extend(
        _table(
            ["Algorithm", "Digest"],
            [
                ["MD5", f"`{hashes.get('md5', '-')}`"],
                ["SHA1", f"`{hashes.get('sha1', '-')}`"],
                ["SHA256", f"`{hashes.get('sha256', '-')}`"],
                ["imphash", f"`{hashes.get('imphash') or 'not applicable'}`"],
            ],
        )
    )
    lines.append("")

    lines.append("## Headers")
    lines.append("")
    lines.extend(_table(["Field", "Value"], _header_rows(result)))
    if headers.get("timestamp_anomalies"):
        lines.append("")
        lines.append(
            "**Timestamp anomalies:** " + "; ".join(headers["timestamp_anomalies"])
        )
    lines.append("")

    lines.append("## Sections")
    lines.append("")
    section_rows = []
    for section in sections.get("sections", []):
        ratio = section.get("raw_virtual_ratio")
        section_rows.append(
            [
                f"`{section['name'] or '<unnamed>'}`",
                f"0x{section['virtual_address']:x}",
                section["virtual_size"],
                section["raw_size"],
                f"{section['entropy']:.2f}",
                section["flags"] or "-",
                f"{ratio:.2f}x" if ratio is not None else "-",
            ]
        )
    if section_rows:
        lines.extend(
            _table(
                ["Name", "RVA", "Virtual size", "Raw size", "Entropy", "Flags", "Virt/Raw"],
                section_rows,
            )
        )
    else:
        lines.append("No sections for this format.")
    lines.append("")

    lines.append("## Imports by capability")
    lines.append("")
    capability_rows = []
    for capability in imports.get("capabilities", []):
        attack_ids = ", ".join(
            f"`{tech['id']}`" for tech in capability.get("techniques", [])
        ) or "-"
        capability_rows.append(
            [
                capability["label"],
                ", ".join(capability.get("matched_apis", [])) or "-",
                attack_ids,
                capability.get("weight", 0) if capability.get("matched") else "-",
            ]
        )
    lines.extend(
        _table(["Capability", "Matched APIs", "ATT&CK", "Weight"], capability_rows)
    )
    lines.append("")
    lines.append(
        f"Parsed {imports.get('total_libraries', 0)} imported libraries and "
        f"{imports.get('total_functions', 0)} functions."
    )
    if imports.get("has_imports"):
        lines.append("")
        lines.append("<details><summary>Imported libraries</summary>")
        lines.append("")
        for library in imports.get("libraries", []):
            names = ", ".join(
                item["name"] for item in library.get("functions", [])
            )
            lines.append(f"- `{library['name']}`: {names}")
        lines.append("")
        lines.append("</details>")
    lines.append("")

    lines.append("## Strings and indicators")
    lines.append("")
    counts = strings.get("counts", {})
    indicators = strings.get("indicators", {})
    indicator_rows = [
        ["URLs", counts.get("urls", 0), ", ".join(indicators.get("urls", [])) or "-"],
        ["IP addresses", counts.get("ips", 0), ", ".join(indicators.get("ips", [])) or "-"],
        ["Domains", counts.get("domains", 0), ", ".join(indicators.get("domains", [])) or "-"],
        [
            "Windows paths",
            counts.get("windows_paths", 0),
            ", ".join(indicators.get("windows_paths", [])) or "-",
        ],
        [
            "Registry keys",
            counts.get("registry_keys", 0),
            ", ".join(indicators.get("registry_keys", [])) or "-",
        ],
        [
            "PowerShell commands",
            counts.get("powershell_commands", 0),
            "<br>".join(indicators.get("powershell_commands", [])) or "-",
        ],
        [
            "Unix paths",
            counts.get("unix_paths", 0),
            ", ".join(indicators.get("unix_paths", [])) or "-",
        ],
        [
            "Shell commands",
            counts.get("shell_commands", 0),
            "<br>".join(indicators.get("shell_commands", [])) or "-",
        ],
    ]
    lines.extend(_table(["Indicator", "Count", "Values"], indicator_rows))
    lines.append("")
    lines.append(
        f"Extracted {strings.get('ascii_count', 0)} ASCII strings and "
        f"{strings.get('utf16_count', 0)} UTF-16LE strings "
        f"({strings.get('unique_count', 0)} unique)."
    )
    if strings.get("preview"):
        lines.append("")
        lines.append("<details><summary>Longest extracted strings (preview)</summary>")
        lines.append("")
        for value in strings["preview"]:
            lines.append(f"- `{value}`")
        lines.append("")
        lines.append("</details>")
    lines.append("")

    lines.append("## Packer and compiler fingerprints")
    lines.append("")
    fingerprint_rows = []
    for match in packer.get("matches", []):
        fingerprint_rows.append(
            [
                "Packer",
                match["name"],
                f"{match['confidence']}% ({match['label']})",
                "; ".join(match["evidence"]),
            ]
        )
    for match in packer.get("compiler", {}).get("matches", []):
        fingerprint_rows.append(
            [
                "Compiler",
                match["name"],
                f"{match['confidence']}% ({match['label']})",
                "; ".join(match["evidence"]),
            ]
        )
    if not fingerprint_rows:
        fingerprint_rows.append(["Packer", "none matched", "-", "-"])
    lines.extend(_table(["Kind", "Fingerprint", "Confidence", "Evidence"], fingerprint_rows))
    lines.append("")

    lines.append("## Format details")
    lines.append("")
    detail_rows = _format_detail_rows(result)
    if detail_rows:
        lines.extend(_table(["Field", "Value"], detail_rows))
    else:
        lines.append("No format-specific details.")
    lines.append("")

    lines.append("## Scored reasons")
    lines.append("")
    reasons = scoring.get("reasons", [])
    if reasons:
        lines.extend(
            _table(
                ["Weight", "Finding", "Severity", "Reason"],
                [
                    [
                        f"{reason['weight']:+d}"
                        if reason["weight"] < 0
                        else f"+{reason['weight']}",
                        f"`{reason['finding_id']}`",
                        reason["severity"],
                        reason["title"],
                    ]
                    for reason in reasons
                ],
            )
        )
        lines.append("")
        lines.append(
            f"Raw reason total: **{scoring['raw_score']}**. "
            f"Verdict: **{scoring['band_label']} ({scoring['score']}/100)**."
        )
    else:
        lines.append(
            "No scored indicators. The verdict is clean because no weighted finding fired."
        )
    lines.append("")

    lines.append("## MITRE ATT&CK techniques")
    lines.append("")
    attack = result.get("attack", [])
    if attack:
        lines.extend(
            _table(
                ["Technique", "Name", "Tactic", "Kill chain", "Findings"],
                [
                    [
                        f"`{entry['id']}`",
                        entry["name"],
                        entry["tactic"],
                        entry["kill_chain"],
                        ", ".join(f"`{finding_id}`" for finding_id in entry["finding_ids"]),
                    ]
                    for entry in attack
                ],
            )
        )
    else:
        lines.append("No ATT&CK techniques were mapped.")
    lines.append("")

    lines.append("## Kill-chain mapping")
    lines.append("")
    lines.extend(
        _table(
            ["Stage", "Findings", "Why it matters"],
            [
                [
                    entry["stage"],
                    ", ".join(f"`{finding_id}`" for finding_id in entry["finding_ids"])
                    or "-",
                    entry["description"],
                ]
                for entry in result.get("kill_chain", [])
            ],
        )
    )
    lines.append("")

    warnings = result.get("diagnostics", {}).get("warnings", [])
    if warnings:
        lines.append("## Diagnostics")
        lines.append("")
        for warning in warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- Static-only analysis cannot see a payload that is decrypted or unpacked at runtime."
    )
    lines.append(
        "- Import tables can be obfuscated, resolved dynamically, or rebuilt, so missing APIs do not prove safety."
    )
    lines.append(
        "- Entropy thresholds produce false positives on compressed resources, installers, and some legitimate protectors."
    )
    lines.append(
        "- A signature table is reported but not cryptographically validated, and a signature does not prove benign intent."
    )
    lines.append(
        "- Strings and ATT&CK mappings are supporting evidence, not proof that a technique executes."
    )
    lines.append("")
    return "\n".join(lines)
