import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pqc_scanner.cli import main


def test_cli_prints_bracketed_paths_literally(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("app").mkdir()

    assert main(["scan", "app", "--out", "[review]"]) == 0
    assert str(Path("[review]") / "crypto_inventory.json") in capsys.readouterr().out

    assert main(["scan", "[missing]", "--out", "reports"]) == 1
    assert "[missing]" in capsys.readouterr().out


def test_python_module_cli_scan_generates_reports(tmp_path: Path):
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pqc_scanner",
            "scan",
            "examples/mock_enterprise_app",
            "--out",
            str(tmp_path),
        ],
        check=False,
        text=True,
        capture_output=True,
        env=env,
    )

    assert completed.returncode == 0, completed.stderr + completed.stdout
    assert (tmp_path / "crypto_inventory.json").exists()
    assert (tmp_path / "pqc_readiness_report.md").exists()
    assert (tmp_path / "risk_summary.csv").exists()
    assert (tmp_path / "pqc_findings.sarif").exists()

    inventory = json.loads((tmp_path / "crypto_inventory.json").read_text(encoding="utf-8"))
    assert inventory["summary"]["total_findings"] > 0
    assert "PQC Readiness Scan Complete" in completed.stdout
    assert "See the Markdown report" not in completed.stdout


def test_cli_missing_target_exits_nonzero(tmp_path: Path):
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"
    completed = subprocess.run(
        [sys.executable, "-m", "pqc_scanner", "scan", "does-not-exist", "--out", str(tmp_path)],
        check=False,
        text=True,
        capture_output=True,
        env=env,
    )

    assert completed.returncode == 1
    assert "does not exist" in completed.stdout


@pytest.mark.parametrize("kind", ["rules", "suppressions", "baseline"])
def test_cli_identifies_invalid_utf8_input(tmp_path: Path, monkeypatch, capsys, kind):
    monkeypatch.chdir(tmp_path)
    Path("app").mkdir()
    bad_input = Path("bad-input.json" if kind == "baseline" else "bad-input.yml")
    bad_input.write_bytes(b"\xff")

    assert main(["scan", "app", f"--{kind}", str(bad_input), "--out", "reports"]) == 1
    message = capsys.readouterr().out
    assert bad_input.name in message
    assert "utf-8" in message.lower()
    assert not Path("reports").exists()


@pytest.mark.parametrize("kind", ["rules", "suppressions"])
def test_cli_rejects_non_string_yaml_keys_before_writing_reports(tmp_path: Path, capsys, kind):
    target = tmp_path / "app"
    target.mkdir()
    config = tmp_path / "config.yml"
    # PyYAML reads an unquoted 'on' key as a boolean.
    config.write_text(f"{kind}:\n  - on: true\n", encoding="utf-8")
    output = tmp_path / "reports"

    assert main(["scan", str(target), f"--{kind}", str(config), "--out", str(output)]) == 1
    assert "entry 1 must use string keys" in capsys.readouterr().out
    assert not output.exists()


def test_cli_invalid_pattern_type_reports_configuration_error(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "crypto.txt").write_text("RSA\n", encoding="utf-8")
    rules = tmp_path / "rules.yml"
    rules.write_text(json.dumps({"rules": [{
        "id": "rsa_marker",
        "name": "RSA marker",
        "description": "Find RSA references",
        "patterns": ["RSA", 123],
        "crypto_family": "RSA",
        "usage_category": "config",
        "severity": "high",
        "reason": "Inventory",
        "recommendation": "Review",
    }]}), encoding="utf-8")
    output = tmp_path / "reports"
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"

    completed = subprocess.run(
        [
            sys.executable, "-m", "pqc_scanner", "scan", str(target),
            "--rules", str(rules), "--out", str(output),
        ],
        check=False, text=True, capture_output=True, env=env,
    )

    assert completed.returncode == 1
    assert "patterns" in completed.stdout
    assert "Traceback" not in completed.stderr
    assert not output.exists()


def test_cli_duplicate_rule_ids_reject_entire_scan(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "crypto.txt").write_text("RSA ECDSA\n", encoding="utf-8")
    rule = {
        "id": "shared_marker",
        "name": "RSA marker",
        "description": "Find RSA references",
        "patterns": ["RSA"],
        "crypto_family": "RSA",
        "usage_category": "config",
        "severity": "high",
        "reason": "Inventory",
        "recommendation": "Review",
    }
    rules = tmp_path / "rules.yml"
    rules.write_text(json.dumps({"rules": [
        rule,
        {**rule, "name": "ECDSA marker", "patterns": ["ECDSA"], "crypto_family": "ECC"},
    ]}), encoding="utf-8")
    output = tmp_path / "reports"
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"

    completed = subprocess.run(
        [
            sys.executable, "-m", "pqc_scanner", "scan", str(target),
            "--rules", str(rules), "--out", str(output),
        ],
        check=False, text=True, capture_output=True, env=env,
    )

    assert completed.returncode == 1
    assert "shared_marker" in completed.stdout
    assert not output.exists()


def test_cli_invalid_baseline_preserves_existing_reports(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    source = target / "key.pem"
    source.write_text("-----BEGIN RSA PRIVATE KEY-----\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
    output = tmp_path / "reports"
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"
    command = [
        sys.executable, "-m", "pqc_scanner", "scan", str(target),
        "--out", str(output), "--baseline", str(baseline),
    ]
    initial = subprocess.run(
        command, check=False, text=True, capture_output=True, env=env,
    )
    assert initial.returncode == 0, initial.stderr + initial.stdout
    original = {path.name: path.read_bytes() for path in output.iterdir()}
    assert "baseline_diff.json" in original

    source.write_text("-----BEGIN RSA PUBLIC KEY-----\n", encoding="utf-8")
    baseline.write_text('{"findings":', encoding="utf-8")

    failed = subprocess.run(
        command, check=False, text=True, capture_output=True, env=env,
    )

    assert failed.returncode == 1, failed.stderr + failed.stdout
    assert {path.name: path.read_bytes() for path in output.iterdir()} == original


def test_cli_partial_scan_displays_warning_count_and_preserves_details(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "key.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n", encoding="utf-8",
    )
    (target / "binary.dat").write_bytes(b"\x00-----BEGIN RSA PUBLIC KEY-----\n")
    output = tmp_path / "reports"
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"

    completed = subprocess.run(
        [
            sys.executable, "-m", "pqc_scanner", "scan", str(target),
            "--out", str(output),
        ],
        check=False, text=True, capture_output=True, env=env,
    )

    assert completed.returncode == 0, completed.stderr + completed.stdout
    inventory = json.loads((output / "crypto_inventory.json").read_text(encoding="utf-8"))
    assert inventory["files_scanned"] == 1
    assert {finding["file_path"] for finding in inventory["findings"]} == {"key.pem"}
    assert "rsa_private_key_marker" in {
        finding["rule_id"] for finding in inventory["findings"]
    }
    assert [warning["file_path"] for warning in inventory["warnings"]] == ["binary.dat"]
    assert "1 warning. See the Markdown report" in completed.stdout
    markdown = (output / "pqc_readiness_report.md").read_text(encoding="utf-8")
    assert "`binary.dat`" in markdown.partition("## Warnings\n")[2]
