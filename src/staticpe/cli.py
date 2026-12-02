"""Command-line entry point for StaticPE."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from staticpe import __version__
from staticpe.analysis.orchestrator import AnalysisError, analyze_file
from staticpe.report import console, markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="staticpe",
        description=(
            "Offline, static-only triage for Windows PE, Linux ELF, macOS "
            "Mach-O, application bundles, and text scripts. The sample is "
            "parsed, never executed, and no network call is made."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    triage = subparsers.add_parser(
        "triage",
        help="analyse one supported file or .app bundle",
        description="Run all static analysis stages and produce a scored verdict.",
    )
    triage.add_argument(
        "path",
        help="path to a PE, ELF, Mach-O, text script, or macOS .app bundle",
    )
    triage.add_argument(
        "--json",
        action="store_true",
        help="write the complete structured result to stdout as JSON",
    )
    triage.add_argument(
        "--report",
        metavar="OUT.md",
        help="also write a Markdown report to this path",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "triage":  # argparse already enforces this
        parser.print_help()
        return 2

    path = Path(args.path)
    try:
        result = analyze_file(path)
    except AnalysisError as exc:
        print(f"staticpe: error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError:
        print(f"staticpe: error: file not found: {path}", file=sys.stderr)
        return 2
    except IsADirectoryError:
        print(f"staticpe: error: path is a directory: {path}", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"staticpe: error: permission denied: {path}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"staticpe: error: could not read {path}: {exc}", file=sys.stderr)
        return 2

    if args.report:
        report_path = Path(args.report)
        try:
            report_path.write_text(markdown.render(result), encoding="utf-8")
        except OSError as exc:
            print(
                f"staticpe: error: could not write report {report_path}: {exc}",
                file=sys.stderr,
            )
            return 2
        print(f"staticpe: Markdown report written to {report_path}", file=sys.stderr)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        print(console.render(result))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
