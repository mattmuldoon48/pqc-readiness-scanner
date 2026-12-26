from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .baseline import BaselineLoadError, compare_to_baseline
from .reports import write_report_set
from .rules import RuleLoadError
from .scanner import scan_path

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqc_scanner", description="Scan folders for PQC migration-relevant cryptography indicators.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan a target folder")
    scan.add_argument("target_path", type=Path, help="folder to scan")
    scan.add_argument("--out", required=True, type=Path, dest="output_dir", help="directory for generated reports")
    scan.add_argument("--rules", type=Path, default=None, help="optional YAML rules file")
    scan.add_argument("--suppressions", type=Path, default=None, help="optional YAML suppressions file")
    scan.add_argument("--baseline", type=Path, default=None, help="previous crypto_inventory.json for diff output")
    scan.add_argument(
        "--fail-on-new-high",
        action="store_true",
        help="exit 3 after writing reports if a new high or critical finding appears (requires --baseline)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        if args.fail_on_new_high and args.baseline is None:
            parser.error("--fail-on-new-high requires --baseline")
        return run_scan(
            args.target_path,
            args.output_dir,
            args.rules,
            args.suppressions,
            args.baseline,
            fail_on_new_high=args.fail_on_new_high,
        )
    parser.error("unknown command")
    return 2


def run_scan(
    target_path: Path,
    output_dir: Path,
    rules_path: Path | None = None,
    suppressions_path: Path | None = None,
    baseline_path: Path | None = None,
    *,
    fail_on_new_high: bool = False,
) -> int:
    try:
        if fail_on_new_high and baseline_path is None:
            raise ValueError("--fail-on-new-high requires --baseline")
        with console.status("Scanning for cryptographic indicators..."):
            result = scan_path(
                target_path,
                output_dir=output_dir,
                rules_path=rules_path,
                suppressions_path=suppressions_path,
            )
            diff = compare_to_baseline(result, baseline_path)
            paths = write_report_set(result, output_dir, diff)
    except (FileNotFoundError, NotADirectoryError, RuleLoadError, BaselineLoadError, OSError, ValueError) as exc:
        console.print("[red]Error:[/red]", Text(str(exc)))
        return 1

    console.print("[bold green]PQC Readiness Scan Complete[/bold green]")
    table = Table()
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Files scanned", str(result.files_scanned))
    table.add_row("Findings", str(result.summary.total_findings))
    table.add_row("Highest risk", str(result.summary.highest_risk_score))
    console.print(table)
    if result.warnings:
        count = len(result.warnings)
        label = "warning" if count == 1 else "warnings"
        console.print(f"[bold yellow]{count} {label}.[/bold yellow] See the Markdown report for details.")
    for label, path in paths.items():
        console.print(f"[green]{label}[/green]:", Text(str(path)))
    if fail_on_new_high and diff is not None:
        count = sum(f["severity"] in {"high", "critical"} for f in diff.new_findings)
        if count:
            console.print(f"[red]New high or critical findings: {count}[/red]")
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
