import csv
import json
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

from pqc_scanner.baseline import (
    BaselineLoadError,
    compare_to_baseline,
    finding_fingerprint,
    load_baseline_findings,
)
from pqc_scanner.reports import (
    BASELINE_DIFF_NAME,
    render_markdown,
    render_sarif,
    write_reports,
)
from pqc_scanner.scanner import scan_path


def test_nested_report_output_is_excluded_from_repeat_scans(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "key.pem").write_text("-----BEGIN RSA PRIVATE KEY-----", encoding="utf-8")
    output_dir = target / "reports"

    first = scan_path(target, output_dir=output_dir)
    first_paths = write_reports(first, output_dir)
    first_inventory = json.loads(first_paths["json"].read_text(encoding="utf-8"))

    repeated = scan_path(target, output_dir=output_dir)
    repeated_paths = write_reports(repeated, output_dir)
    repeated_inventory = json.loads(repeated_paths["json"].read_text(encoding="utf-8"))

    assert repeated.files_scanned == 1
    assert {finding["file_path"] for finding in repeated_inventory["findings"]} == {"key.pem"}
    assert repeated_inventory["findings"] == first_inventory["findings"]
    assert repeated_inventory["summary"] == first_inventory["summary"]



def test_csv_round_trips_quoted_paths_and_evidence(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / 'keys,"legacy".txt').write_text(
        'RSA,"legacy"\nRSA,"replacement"\n', encoding="utf-8"
    )
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(
        "rules:\n"
        "  - id: csv_evidence\n"
        "    name: CSV evidence\n"
        "    description: Match an RSA inventory label including punctuation\n"
        "    patterns: ['RSA,\"[^\"]+\"']\n"
        "    crypto_family: RSA\n"
        "    usage_category: config\n"
        "    severity: high\n"
        "    reason: Inventory classical signing dependencies\n"
        "    recommendation: Review migration options\n",
        encoding="utf-8",
    )
    result = scan_path(target, rules_path=rules_path)
    paths = write_reports(result, tmp_path / "reports")

    with paths["csv"].open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)

    assert reader.fieldnames == [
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
    assert all(None not in row and None not in row.values() for row in rows)
    assert [
        (row["rule_id"], row["file_path"], row["line_number"], row["matched_text"])
        for row in rows
    ] == [
        ("csv_evidence", 'keys,"legacy".txt', "1", 'RSA,"legacy"'),
        ("csv_evidence", 'keys,"legacy".txt', "2", 'RSA,"replacement"'),
    ]


def test_suppression_requires_all_selectors_before_omitting_inventory_finding(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "accepted.txt").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "-----BEGIN RSA PUBLIC KEY-----\n"
        "-----BEGIN PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (target / "production.txt").write_text("-----BEGIN RSA PRIVATE KEY-----\n", encoding="utf-8")
    policy = tmp_path / "suppressions.yml"
    policy.write_text(
        "suppressions:\n"
        "  - rule_id: 'rsa_*_key_marker'\n"
        "    file_path: accepted.txt\n"
        "    matched_text: private key\n"
        "    reason: Reviewed RSA private-key fixture only\n",
        encoding="utf-8",
    )
    before = {
        (finding.file_path, finding.line_number, finding.rule_id)
        for finding in scan_path(target).findings
    }
    removed = ("accepted.txt", 1, "rsa_private_key_marker")
    partial_matches = {
        ("accepted.txt", 2, "rsa_public_key_marker"),
        ("accepted.txt", 3, "generic_private_key_marker"),
        ("production.txt", 1, "rsa_private_key_marker"),
    }
    assert partial_matches | {removed} <= before

    result = scan_path(target, suppressions_path=policy)
    paths = write_reports(result, tmp_path / "reports")
    inventory = json.loads(paths["json"].read_text(encoding="utf-8"))
    after = {
        (finding["file_path"], finding["line_number"], finding["rule_id"])
        for finding in inventory["findings"]
    }

    assert after == before - {removed}


def test_baseline_diff_report_identifies_new_and_resolved_findings(tmp_path: Path):
    baseline_result = scan_path(Path("examples/mock_enterprise_app"))
    baseline_paths = write_reports(baseline_result, tmp_path / "baseline")

    changed_app = tmp_path / "changed_app"
    changed_app.mkdir()
    (changed_app / "new_jwt_config.json").write_text('{"jwt_algorithm": "RS256"}', encoding="utf-8")
    current_result = scan_path(changed_app)
    current_paths = write_reports(current_result, tmp_path / "current", baseline_path=baseline_paths["json"])

    assert current_paths["baseline_diff"].name == BASELINE_DIFF_NAME
    diff = json.loads(current_paths["baseline_diff"].read_text(encoding="utf-8"))
    assert diff["new_count"] >= 1
    assert diff["resolved_count"] >= 1

    report = current_paths["markdown"].read_text(encoding="utf-8")
    assert "## Baseline Diff" in report


def test_in_place_baseline_compares_previous_inventory_before_replacement(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    marker = "-----BEGIN RSA PRIVATE KEY-----\n"
    (target / "kept.txt").write_text(marker, encoding="utf-8")
    old_path = target / "old.txt"
    old_path.write_text(marker, encoding="utf-8")
    output_dir = tmp_path / "reports"
    baseline_path = write_reports(scan_path(target), output_dir)["json"]

    old_path.rename(target / "new.txt")
    paths = write_reports(scan_path(target), output_dir, baseline_path=baseline_path)

    diff = json.loads(paths["baseline_diff"].read_text(encoding="utf-8"))
    assert (diff["new_count"], diff["resolved_count"], diff["unchanged_count"]) == (1, 1, 1)
    assert [finding["file_path"] for finding in diff["new_findings"]] == ["new.txt"]
    assert [finding["file_path"] for finding in diff["resolved_findings"]] == ["old.txt"]
    inventory = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert {finding["file_path"] for finding in inventory["findings"]} == {"kept.txt", "new.txt"}


def test_reusing_output_without_baseline_removes_only_obsolete_comparison(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "key.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\n", encoding="utf-8")
    result = scan_path(target)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps({"findings": []}), encoding="utf-8")
    output_dir = tmp_path / "reports"

    write_reports(result, output_dir, baseline_path=baseline_path)
    comparison_path = output_dir / BASELINE_DIFF_NAME
    assert comparison_path.is_file()
    notes_path = output_dir / "reviewer_notes.txt"
    notes_path.write_text("Keep the migration review notes.\n", encoding="utf-8")

    write_reports(result, output_dir)

    assert not comparison_path.exists()
    assert notes_path.read_text(encoding="utf-8") == "Keep the migration review notes.\n"
    write_reports(result, output_dir, baseline_path=baseline_path)
    assert comparison_path.is_file()


def test_baseline_loader_preserves_valid_empty_findings_list(tmp_path: Path):
    baseline_path = tmp_path / "empty_baseline.json"
    baseline_path.write_text(json.dumps({"findings": []}), encoding="utf-8")

    assert load_baseline_findings(baseline_path) == []


@pytest.mark.parametrize(
    ("invalid_finding", "expected_context"),
    [
        ("not a finding object", "valid dictionary"),
        ({}, "rule_id"),
    ],
)
def test_baseline_loader_rejects_invalid_entries_atomically(
    tmp_path: Path, invalid_finding: object, expected_context: str
):
    scanner_result = scan_path(Path("examples/mock_enterprise_app"))
    valid_finding = scanner_result.to_dict()["findings"][0]
    baseline_path = tmp_path / "invalid_baseline.json"
    baseline_path.write_text(
        json.dumps({"findings": [valid_finding, invalid_finding]}),
        encoding="utf-8",
    )

    with pytest.raises(BaselineLoadError) as error:
        load_baseline_findings(baseline_path)

    assert "index 1" in str(error.value)
    assert expected_context in str(error.value)


def test_baseline_loader_rejects_duplicate_findings(tmp_path: Path):
    scanner_result = scan_path(Path("examples/mock_enterprise_app"))
    finding = scanner_result.to_dict()["findings"][0]
    baseline_path = tmp_path / "duplicate_baseline.json"
    baseline_path.write_text(
        json.dumps({"findings": [finding, finding]}),
        encoding="utf-8",
    )

    with pytest.raises(
        BaselineLoadError,
        match="Duplicate baseline finding at index 1; first seen at index 0",
    ):
        load_baseline_findings(baseline_path)


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("line_number", 0),
        ("line_number", True),
        ("line_number", "42"),
        ("line_number", 3.0),
        ("severity", "urgent"),
        ("risk_score", 101),
        ("risk_score", "50"),
    ],
)
def test_baseline_loader_rejects_invalid_finding_fields(tmp_path: Path, field: str, invalid_value: object):
    scanner_result = scan_path(Path("examples/mock_enterprise_app"))
    finding = scanner_result.to_dict()["findings"][0]
    finding[field] = invalid_value
    baseline_path = tmp_path / "invalid_field_baseline.json"
    baseline_path.write_text(json.dumps({"findings": [finding]}), encoding="utf-8")

    with pytest.raises(BaselineLoadError) as error:
        load_baseline_findings(baseline_path)

    message = str(error.value)
    assert "index 0" in message
    assert field in message


def _compare_occurrence_lines(tmp_path: Path, previous_lines: list[int], current_lines: list[int]):
    scanned = scan_path(Path("examples/mock_enterprise_app"))
    template = scanned.findings[0]
    previous_findings = [template.model_copy(update={"line_number": line}) for line in previous_lines]
    current_findings = [template.model_copy(update={"line_number": line}) for line in current_lines]
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps({"findings": [finding.model_dump() for finding in previous_findings]}),
        encoding="utf-8",
    )
    current = scanned.model_copy(update={"findings": current_findings})

    diff = compare_to_baseline(current, baseline_path)

    assert diff is not None
    return diff, current_findings


def test_baseline_diff_treats_line_movement_as_unchanged(tmp_path: Path):
    diff, current = _compare_occurrence_lines(tmp_path, [10], [25])

    assert diff.new_count == 0
    assert diff.resolved_count == 0
    assert diff.unchanged_count == 1
    assert diff.unchanged_fingerprints == [finding_fingerprint(current[0])]


def test_baseline_diff_preserves_two_moved_duplicate_occurrences(tmp_path: Path):
    diff, current = _compare_occurrence_lines(tmp_path, [20, 10], [40, 30])

    assert diff.new_findings == []
    assert diff.resolved_findings == []
    assert diff.unchanged_count == 2
    assert diff.unchanged_fingerprints == [
        finding_fingerprint(current[1]),
        finding_fingerprint(current[0]),
    ]


def test_baseline_diff_reports_surplus_when_occurrences_grow_from_two_to_three(tmp_path: Path):
    diff, current = _compare_occurrence_lines(tmp_path, [10, 20], [20, 30, 40])

    assert diff.new_count == 1
    assert diff.resolved_count == 0
    assert diff.unchanged_count == 2
    assert [finding["line_number"] for finding in diff.new_findings] == [40]
    assert diff.unchanged_fingerprints == [
        finding_fingerprint(current[0]),
        finding_fingerprint(current[1]),
    ]


def test_baseline_diff_reports_surplus_when_occurrences_shrink_from_three_to_two(tmp_path: Path):
    diff, current = _compare_occurrence_lines(tmp_path, [30, 10, 20], [40, 20])

    assert diff.new_count == 0
    assert diff.resolved_count == 1
    assert diff.unchanged_count == 2
    assert [finding["line_number"] for finding in diff.resolved_findings] == [30]
    assert diff.unchanged_fingerprints == [
        finding_fingerprint(current[1]),
        finding_fingerprint(current[0]),
    ]


def test_sarif_artifact_locations_are_uri_encoded(tmp_path: Path):
    source_dir = tmp_path / "dir #"
    source_dir.mkdir()
    (source_dir / "key.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)

    sarif = render_sarif(result)

    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri == "dir%20%23/key.pem"


def test_sarif_severity_is_independent_of_contextual_risk(tmp_path: Path):
    target = tmp_path / "app"
    (target / "prod").mkdir(parents=True)
    for relative_path in ("README.md", "prod/key.pem"):
        (target / relative_path).write_text("RSA", encoding="utf-8")
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(
        "rules:\n"
        "  - id: rsa_config\n"
        "    name: RSA configuration\n"
        "    description: Match RSA configuration references\n"
        "    patterns: ['RSA']\n"
        "    crypto_family: RSA\n"
        "    usage_category: config\n"
        "    severity: high\n"
        "    reason: Inventory classical cryptography\n"
        "    recommendation: Review migration options\n",
        encoding="utf-8",
    )

    result = scan_path(target, rules_path=rules_path)
    paths = write_reports(result, tmp_path / "reports")
    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    run, = sarif["runs"]
    findings = {
        finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: finding
        for finding in run["results"]
    }

    assert {
        path: (finding["level"], finding["properties"]["risk_level"])
        for path, finding in findings.items()
    } == {
        "README.md": ("error", "medium"),
        "prod/key.pem": ("error", "critical"),
    }
    assert findings["README.md"]["properties"]["risk_score"] < findings["prod/key.pem"]["properties"]["risk_score"]
    rule, = run["tool"]["driver"]["rules"]
    assert rule["id"] == "rsa_config"
    assert rule["properties"]["severity"] == "high"


@pytest.mark.parametrize("line_break", ["\r\n", "\r", "\n"])
def test_markdown_keeps_multiline_values_in_one_finding_row(tmp_path: Path, line_break: str):
    (tmp_path / "example.txt").write_text("ECDSA\n", encoding="utf-8")
    result = scan_path(tmp_path)
    finding, = result.findings
    finding.recommendation = f"review{line_break}owner"
    result.target_path = f"example{line_break}app"

    markdown = render_markdown(result)
    findings = MarkdownIt().enable("table").render(markdown.partition("## Findings")[2])

    assert findings.count("<td") == 8
    assert "<td>review owner</td>" in findings
    assert "- Target: `example app`" in markdown


def test_markdown_preserves_literal_code_evidence_and_paths(tmp_path: Path):
    target = tmp_path / "app`|name"
    target.mkdir()
    evidence = "`RSA``legacy|key`"
    (target / "key.pem").write_text(evidence + "\n", encoding="utf-8")
    warning_path = "binary`|file.dat"
    (target / warning_path).write_bytes(b"\x00")
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(
        "rules:\n"
        "  - id: rsa_literal\n"
        "    name: RSA literal\n"
        "    description: Match RSA evidence\n"
        "    patterns: ['.*RSA.*']\n"
        "    crypto_family: RSA\n"
        "    usage_category: config\n"
        "    severity: high\n"
        "    reason: Inventory classical cryptography\n"
        "    recommendation: Review migration options\n",
        encoding="utf-8",
    )
    result = scan_path(target, rules_path=rules_path)
    baseline_paths = write_reports(result, tmp_path / "baseline`|reports")

    paths = write_reports(result, tmp_path / "reports", baseline_path=baseline_paths["json"])
    markdown = paths["markdown"].read_text(encoding="utf-8")
    tokens = MarkdownIt().enable("table").parse(markdown)
    code_spans = {
        child.content
        for token in tokens
        for child in (token.children or [])
        if child.type == "code_inline"
    }

    assert {evidence, str(result.target_path), warning_path, str(baseline_paths["json"])} <= code_spans
    inventory = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert [finding["matched_text"] for finding in inventory["findings"]] == [evidence]
