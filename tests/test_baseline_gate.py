"""Policy checks use only the synthetic inventories created here."""

import json
from pathlib import Path

import pytest

from pqc_scanner.cli import main


def test_gate_requires_baseline_before_scanning(tmp_path: Path, capsys):
    output = tmp_path / "reports"
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(tmp_path), "--out", str(output), "--fail-on-new-high"])
    assert exc.value.code == 2
    assert "--fail-on-new-high requires --baseline" in capsys.readouterr().err
    assert not output.exists()


def test_gate_uses_diff_before_replacing_rolling_baseline(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    source = target / "policy.txt"
    output = tmp_path / "reports"
    scan = ["scan", str(target), "--out", str(output)]
    compare = [*scan, "--baseline", str(output / "crypto_inventory.json")]
    gate = [*compare, "--fail-on-new-high"]

    source.write_text("ECDSA\n", encoding="utf-8")
    assert main(scan) == 0
    source.write_text("Heading\nECDSA\n", encoding="utf-8")
    assert main(gate) == 0
    diff = json.loads((output / "baseline_diff.json").read_text(encoding="utf-8"))
    assert (diff["new_count"], diff["unchanged_count"]) == (0, 1)

    source.write_text("Heading\nECDSA\nECDSA\n", encoding="utf-8")
    assert main(gate) == 3
    diff = json.loads((output / "baseline_diff.json").read_text(encoding="utf-8"))
    assert (diff["new_count"], diff["unchanged_count"]) == (1, 1)
    assert diff["new_findings"][0]["line_number"] == 3
    assert (output / "pqc_findings.sarif").exists()
    assert (output / "risk_summary.csv").exists()
    assert (output / "pqc_readiness_report.md").exists()


@pytest.mark.parametrize(
    ("text", "severity", "expected"),
    [
        ("-----BEGIN RSA PRIVATE KEY-----", "critical", 3),
        ("ECDSA", "high", 3),
        ("-----BEGIN PUBLIC KEY-----", "medium", 0),
    ],
)
def test_new_severity_gate_is_optional(tmp_path: Path, text: str, severity: str, expected: int):
    target = tmp_path / "app"
    target.mkdir()
    (target / "fixture.txt").write_text(text, encoding="utf-8")
    baseline = tmp_path / "empty.json"
    baseline.write_text('{"findings": []}', encoding="utf-8")
    output = tmp_path / "reports"
    compare = ["scan", str(target), "--out", str(output), "--baseline", str(baseline)]
    assert main(compare) == 0
    assert main([*compare, "--fail-on-new-high"]) == expected
    diff = json.loads((output / "baseline_diff.json").read_text(encoding="utf-8"))
    assert [entry["severity"] for entry in diff["new_findings"]] == [severity]


def test_gate_ignores_suppressed_high_matches(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "fixture.txt").write_text("ECDSA", encoding="utf-8")
    baseline = tmp_path / "empty.json"
    baseline.write_text('{"findings": []}', encoding="utf-8")
    policy = tmp_path / "policy.yml"
    policy.write_text(
        "suppressions:\n  - file_path: fixture.txt\n    reason: Synthetic example only\n",
        encoding="utf-8",
    )
    output = tmp_path / "reports"
    assert main([
        "scan", str(target), "--out", str(output), "--baseline", str(baseline),
        "--suppressions", str(policy), "--fail-on-new-high",
    ]) == 0
    assert json.loads((output / "baseline_diff.json").read_text(encoding="utf-8"))["new_count"] == 0
