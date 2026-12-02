"""Table-based terminal renderer."""

from __future__ import annotations

import textwrap
from typing import Iterable, Sequence


def _cell(value: object, width: int) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if len(text) > width:
        text = text[: max(0, width - 3)] + "..."
    return text


def table(headers: Sequence[str], rows: Iterable[Sequence[object]], max_width: int = 64) -> str:
    rows = [[_cell(value, max_width) for value in row] for row in rows]
    header_cells = [_cell(header, max_width) for header in headers]
    widths = [len(header) for header in header_cells]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def render(row: Sequence[str]) -> str:
        padded = [value.ljust(widths[index]) for index, value in enumerate(row)]
        return "| " + " | ".join(padded) + " |"

    lines = [border, render(header_cells), border]
    lines.extend(render(row) for row in rows)
    lines.append(border)
    return "\n".join(lines)


def _short_list(values: list[str], limit: int = 3, width: int = 110) -> str:
    if not values:
        return "-"
    text = "; ".join(values[:limit])
    if len(values) > limit:
        text += f" (+{len(values) - limit} more)"
    wrapped = textwrap.shorten(text, width=width, placeholder="...")
    return wrapped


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
                ["Compile time (UTC)", headers.get("compile_timestamp_iso", "-")],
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
                _short_list(headers.get("needed_libraries", []) or [], limit=3, width=60),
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
            ["RPATH", _short_list(elf.get("rpath", []), width=90)],
            ["RUNPATH", _short_list(elf.get("runpath", []), width=90)],
            ["Needed libraries", _short_list(elf.get("needed_libraries", []), width=90)],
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
            ["Dylibs", _short_list(macho.get("dylibs", []), width=90)],
            ["RPATH", _short_list(macho.get("rpaths", []), width=90)],
            [
                "Fat slices",
                ", ".join(
                    arch.get("machine", "?") for arch in architectures
                )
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
            ["Indicators", _short_list(script.get("indicators", []), width=90)],
            ["URLs", _short_list(script.get("urls", []), width=90)],
            ["Suspicious URLs", _short_list(script.get("suspicious_urls", []), width=90)],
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
    lines.append("=" * 78)
    lines.append(" StaticPE - offline static-only triage")
    lines.append("=" * 78)
    lines.append(f"File     : {result['file']['path']}")
    lines.append(f"Format   : {result['file'].get('format_label', result['file'].get('format', '-'))}")
    lines.append(f"Size     : {result['file']['size']} bytes")
    lines.append(
        f"Verdict  : {scoring['band_label']} ({scoring['score']}/100)"
        f"   bands: clean 0-{scoring['thresholds']['clean_max']}, "
        f"suspicious {scoring['thresholds']['clean_max'] + 1}-"
        f"{scoring['thresholds']['suspicious_max']}, "
        f"likely-malicious {scoring['thresholds']['malicious_min']}-100"
    )
    if scoring["capped"]:
        lines.append(
            f"Note     : raw reason total {scoring['raw_score']} was capped at 100"
        )
    lines.append("")

    lines.append("HASHES")
    lines.append(
        table(
            ["Algorithm", "Digest"],
            [
                ["MD5", hashes.get("md5", "-")],
                ["SHA1", hashes.get("sha1", "-")],
                ["SHA256", hashes.get("sha256", "-")],
                ["imphash", hashes.get("imphash") or "(not applicable)"],
            ],
            max_width=80,
        )
    )
    lines.append("")

    lines.append("HEADERS")
    lines.append(table(["Field", "Value"], _header_rows(result), max_width=72))
    if headers.get("timestamp_anomalies"):
        lines.append("Timestamp anomalies: " + "; ".join(headers["timestamp_anomalies"]))
    lines.append("")

    lines.append("SECTIONS")
    section_rows = []
    for section in sections.get("sections", []):
        ratio = section.get("raw_virtual_ratio")
        section_rows.append(
            [
                section["name"] or "<unnamed>",
                f"0x{section['virtual_address']:x}",
                section["virtual_size"],
                section["raw_size"],
                f"{section['entropy']:.2f}",
                section["flags"] or "-",
                f"{ratio:.2f}x" if ratio is not None else "-",
            ]
        )
    if section_rows:
        lines.append(
            table(
                ["Name", "RVA", "VSize", "RawSize", "Entropy", "Flags", "Virt/Raw"],
                section_rows,
                max_width=32,
            )
        )
    else:
        lines.append("(no sections for this format)")
    lines.append("")

    lines.append("IMPORTS BY CAPABILITY")
    capability_rows = []
    for capability in imports.get("capabilities", []):
        attack_ids = ", ".join(
            tech["id"] for tech in capability.get("techniques", [])
        ) or "-"
        capability_rows.append(
            [
                capability["label"],
                _short_list(capability.get("matched_apis", []), limit=6, width=70),
                attack_ids,
                capability.get("weight", 0) if capability.get("matched") else "-",
            ]
        )
    lines.append(
        table(
            ["Capability", "Matched APIs", "ATT&CK", "Weight"],
            capability_rows,
            max_width=64,
        )
    )
    lines.append(
        f"Imported libraries: {imports.get('total_libraries', 0)}; "
        f"functions: {imports.get('total_functions', 0)}"
    )
    lines.append("")

    lines.append("STRINGS")
    counts = strings.get("counts", {})
    indicators = strings.get("indicators", {})
    string_rows = [
        [
            "URLs",
            counts.get("urls", 0),
            _short_list(indicators.get("urls", []), width=70),
        ],
        [
            "IP addresses",
            counts.get("ips", 0),
            _short_list(indicators.get("ips", []), width=70),
        ],
        [
            "Domains",
            counts.get("domains", 0),
            _short_list(indicators.get("domains", []), width=70),
        ],
        [
            "Windows paths",
            counts.get("windows_paths", 0),
            _short_list(indicators.get("windows_paths", []), width=70),
        ],
        [
            "Registry keys",
            counts.get("registry_keys", 0),
            _short_list(indicators.get("registry_keys", []), width=70),
        ],
        [
            "PowerShell commands",
            counts.get("powershell_commands", 0),
            _short_list(indicators.get("powershell_commands", []), width=70),
        ],
        [
            "Unix paths",
            counts.get("unix_paths", 0),
            _short_list(indicators.get("unix_paths", []), width=70),
        ],
        [
            "Shell commands",
            counts.get("shell_commands", 0),
            _short_list(indicators.get("shell_commands", []), width=70),
        ],
    ]
    lines.append(table(["Indicator", "Count", "Examples"], string_rows, max_width=70))
    lines.append(
        f"Extracted strings: {strings.get('ascii_count', 0)} ASCII, "
        f"{strings.get('utf16_count', 0)} UTF-16LE, "
        f"{strings.get('unique_count', 0)} unique"
    )
    lines.append("")

    lines.append("PACKER / COMPILER")
    fingerprint_rows = []
    for match in packer.get("matches", []):
        fingerprint_rows.append(
            ["Packer", match["name"], f"{match['confidence']}% ({match['label']})", _short_list(match["evidence"])]
        )
    for match in packer.get("compiler", {}).get("matches", []):
        fingerprint_rows.append(
            ["Compiler", match["name"], f"{match['confidence']}% ({match['label']})", _short_list(match["evidence"])]
        )
    if not fingerprint_rows:
        fingerprint_rows.append(["Packer", "none matched", "-", "-"])
    lines.append(
        table(["Kind", "Fingerprint", "Confidence", "Evidence"], fingerprint_rows, max_width=56)
    )
    lines.append("")

    lines.append("FORMAT DETAILS")
    detail_rows = _format_detail_rows(result)
    if detail_rows:
        lines.append(table(["Field", "Value"], detail_rows, max_width=90))
    else:
        lines.append("(no format-specific details)")
    lines.append("")

    lines.append("SCORED REASONS")
    reasons = scoring.get("reasons", [])
    if reasons:
        reason_rows = [
            [
                f"{reason['weight']:+d}" if reason["weight"] < 0 else f"+{reason['weight']}",
                reason["finding_id"],
                reason["title"],
            ]
            for reason in reasons
        ]
        lines.append(table(["Weight", "Finding", "Reason"], reason_rows, max_width=72))
        lines.append(
            f"Raw reason total: {scoring['raw_score']}  |  verdict: "
            f"{scoring['band_label']} ({scoring['score']}/100)"
        )
    else:
        lines.append("No scored indicators. Verdict is clean by absence of weighted findings.")
    lines.append("")

    lines.append("ATT&CK TECHNIQUES")
    attack_rows = [
        [
            entry["id"],
            entry["name"],
            entry["tactic"],
            entry["kill_chain"],
            ", ".join(entry["finding_ids"]),
        ]
        for entry in result.get("attack", [])
    ]
    if attack_rows:
        lines.append(
            table(["ID", "Technique", "Tactic", "Kill chain", "Findings"], attack_rows, max_width=42)
        )
    else:
        lines.append("No techniques mapped.")
    lines.append("")

    lines.append("KILL CHAIN")
    kill_rows = []
    for entry in result.get("kill_chain", []):
        kill_rows.append(
            [
                entry["stage"],
                ", ".join(entry["finding_ids"]) if entry["finding_ids"] else "-",
            ]
        )
    lines.append(table(["Stage", "Findings"], kill_rows, max_width=64))
    lines.append("")

    warnings = result.get("diagnostics", {}).get("warnings", [])
    if warnings:
        lines.append("DIAGNOSTICS")
        for warning in warnings:
            lines.append(f"- {warning}")
        lines.append("")

    lines.append(
        "Static-only: nothing was executed and no network access was performed. "
        "Read the Limitations section before acting on this verdict."
    )
    return "\n".join(lines)
