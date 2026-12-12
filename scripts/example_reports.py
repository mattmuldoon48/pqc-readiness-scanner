"""Rebuild the public fixture or compare it to a fresh scan without changing tracked files."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from pqc_scanner.baseline import compare_to_baseline
from pqc_scanner.reports import JSON_NAME, write_report_set
from pqc_scanner.scanner import scan_path

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path("examples/mock_enterprise_app")
RULES = Path("src/pqc_scanner/rules/default_rules.yml")
REPORTS = Path("reports/mock_enterprise_app")
BASELINE = "unsuppressed_inventory.json"


def generate(output: Path) -> list[Path]:
    """Run both policies against the same fixture and publish portable metadata."""
    target = ROOT / TARGET
    before = scan_path(target)
    after = scan_path(target, suppressions_path=target / ".pqc-scanner-ignore.yml")
    for result in (before, after):
        result.target_path = TARGET.as_posix()
        result.rules_path = RULES.as_posix()
    baseline = output / BASELINE
    baseline.write_text(json.dumps(before.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    diff = compare_to_baseline(after, baseline)
    assert diff is not None
    diff.baseline_path = (REPORTS / BASELINE).as_posix()
    paths = write_report_set(after, output, diff)
    return [baseline, *paths.values()]


def comparable(path: Path) -> object:
    text = path.read_text(encoding="utf-8")
    if path.name in {BASELINE, JSON_NAME}:
        inventory = json.loads(text)
        inventory.pop("generated_at")
        return inventory
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on report drift without writing")
    args = parser.parse_args()
    stale = []
    with TemporaryDirectory() as directory:
        for fresh in generate(Path(directory)):
            tracked = ROOT / REPORTS / fresh.name
            if tracked.exists():
                try:
                    if comparable(tracked) == comparable(fresh):
                        continue
                except (KeyError, ValueError):
                    pass  # Replace malformed snapshots in regeneration mode.
            stale.append(fresh.name)
            if not args.check:
                tracked.parent.mkdir(parents=True, exist_ok=True)
                tracked.write_text(fresh.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
    if args.check and stale:
        print("Stale sample reports:", ", ".join(stale))
        print("Run python scripts/example_reports.py and review the diff.")
        return 1
    print("Updated " + ", ".join(stale) if stale else "Sample reports match the mock scan.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
