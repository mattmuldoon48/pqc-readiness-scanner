from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from urllib.parse import quote

from .baseline import BaselineDiff, compare_to_baseline

from .models import ScanResult

JSON_NAME = "crypto_inventory.json"
MARKDOWN_NAME = "pqc_readiness_report.md"
CSV_NAME = "risk_summary.csv"
SARIF_NAME = "pqc_findings.sarif"
BASELINE_DIFF_NAME = "baseline_diff.json"

CSV_FIELDS = [
    "rule_id",
    "file_path",
    "line_number",
    "matched_text",
    "crypto_family",
    "usage_category",
    "severity",
    "confidence",
    "risk_score",
    "risk_level",
    "reason",
    "recommendation",
]


def write_reports(result: ScanResult, output_dir: Path, baseline_path: Path | None = None) -> dict[str, Path]:
    return write_report_set(result, output_dir, compare_to_baseline(result, baseline_path))


def write_report_set(
    result: ScanResult, output_dir: Path, baseline_diff: BaselineDiff | None
) -> dict[str, Path]:
    """Write the exact comparison used for the CLI policy decision."""
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": output / JSON_NAME,
        "markdown": output / MARKDOWN_NAME,
        "csv": output / CSV_NAME,
        "sarif": output / SARIF_NAME,
    }
    if baseline_diff is not None:
        paths["baseline_diff"] = output / BASELINE_DIFF_NAME
    paths["json"].write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["markdown"].write_text(render_markdown(result, baseline_diff), encoding="utf-8")
    write_csv(result, paths["csv"])
    paths["sarif"].write_text(json.dumps(render_sarif(result), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if baseline_diff is not None:
        paths["baseline_diff"].write_text(json.dumps(baseline_diff.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        (output / BASELINE_DIFF_NAME).unlink(missing_ok=True)
    return paths


def write_csv(result: ScanResult, path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for finding in result.findings:
            data = finding.model_dump() if hasattr(finding, "model_dump") else finding.dict()
            writer.writerow({field: data[field] for field in CSV_FIELDS})


def render_markdown(result: ScanResult, baseline_diff: BaselineDiff | None = None) -> str:
    lines = [
        "# PQC Readiness Report",
        "",
        "This report inventories deterministic indicators of quantum-vulnerable or migration-relevant cryptography.",
        "It is a lightweight discovery aid, not a production cryptographic audit and not a PQC implementation.",
        "",
        "## Scan Summary",
        "",
        f"- Target: {_inline_code(result.target_path)}",
        f"- Files scanned: {result.files_scanned}",
        f"- Total findings: {result.summary.total_findings}",
        f"- Highest risk score: {result.summary.highest_risk_score}",
        f"- Average risk score: {result.summary.average_risk_score}",
        "",
        "### Counts by Severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in ["critical", "high", "medium", "low"]:
        lines.append(f"| {severity} | {result.summary.by_severity.get(severity, 0)} |")

    lines.extend([
        "",
        "### Counts by Crypto Family",
        "",
        "| Crypto family | Count |",
        "| --- | ---: |",
    ])
    for family, count in result.summary.by_crypto_family.items():
        lines.append(f"| {escape_md(family)} | {count} |")

    lines.extend([
        "",
        "## Findings",
        "",
        "| Risk | Severity | Rule | Location | Crypto family | Category | Evidence | Recommendation |",
        "| ---: | --- | --- | --- | --- | --- | --- | --- |",
    ])
    if not result.findings:
        lines.append("| 0 | low | none | - | - | - | No findings | Continue maintaining inventory. |")
    for finding in result.findings:
        location = f"{finding.file_path}:{finding.line_number}"
        lines.append(
            "| "
            + " | ".join(
                [
                    str(finding.risk_score),
                    escape_md(finding.severity),
                    escape_md(finding.rule_id),
                    escape_md(location),
                    escape_md(finding.crypto_family),
                    escape_md(finding.usage_category),
                    _inline_code(escape_md(finding.matched_text)),
                    escape_md(finding.recommendation),
                ]
            )
            + " |"
        )

    if result.warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in result.warnings:
            lines.append(f"- {_inline_code(warning.file_path)}: {escape_md(warning.message)}")

    if baseline_diff is not None:
        lines.extend([
            "",
            "## Baseline Diff",
            "",
            f"- Baseline: {_inline_code(baseline_diff.baseline_path)}",
            f"- New findings: {baseline_diff.new_count}",
            f"- Resolved findings: {baseline_diff.resolved_count}",
            f"- Unchanged findings: {baseline_diff.unchanged_count}",
        ])

    lines.extend([
        "",
        "## Migration Readiness Notes",
        "",
        "- Prioritize private keys, TLS/certificate paths, JWT/auth signing, and production-like infrastructure first.",
        "- Build an owner-backed crypto inventory before selecting PQC or hybrid migration paths.",
        "- Validate findings with application owners; deterministic text matches can miss generated or runtime-only crypto use.",
        "",
    ])
    return "\n".join(lines)


def render_sarif(result: ScanResult) -> dict[str, object]:
    rules = {}
    for finding in result.findings:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.rule_name,
            "shortDescription": {"text": finding.reason},
            "fullDescription": {"text": finding.recommendation},
            "properties": {
                "crypto_family": finding.crypto_family,
                "usage_category": finding.usage_category,
                "severity": finding.severity,
                "confidence": finding.confidence,
            },
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqc-readiness-scanner",
                        "informationUri": "https://github.com/mattmuldoon48/pqc-readiness-scanner",
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "results": [sarif_result(finding) for finding in result.findings],
            }
        ],
    }


def sarif_result(finding) -> dict[str, object]:
    return {
        "ruleId": finding.rule_id,
        "level": sarif_level(finding.severity),
        "message": {
            "text": f"{finding.crypto_family} {finding.usage_category}: {finding.matched_text}. {finding.recommendation}"
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(finding.file_path, safe="/")},
                    "region": {
                        "startLine": finding.line_number,
                        "snippet": {"text": finding.matched_text},
                    },
                }
            }
        ],
        "properties": {
            "risk_score": finding.risk_score,
            "risk_level": finding.risk_level,
            "confidence": finding.confidence,
        },
    }


def sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _single_line(value: object) -> str:
    return re.sub(r"\r\n?|\n", " ", str(value))


def escape_md(value: object) -> str:
    return _single_line(value).replace("|", "\\|")


def _inline_code(value: object) -> str:
    text = _single_line(value)
    delimiter = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    if text.startswith("`") or text.endswith("`") or (
        text.startswith(" ") and text.endswith(" ") and text.strip()
    ):
        text = f" {text} "
    return f"{delimiter}{text}{delimiter}"
