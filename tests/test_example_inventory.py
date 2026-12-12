"""Small, hand-labeled fixture checks independent of the generated reports."""

import json
from pathlib import Path

from pqc_scanner.scanner import scan_path


def test_example_distinguishes_generic_key_from_rsa():
    target = Path("examples/mock_enterprise_app")
    before = scan_path(target)
    after = scan_path(target, suppressions_path=target / ".pqc-scanner-ignore.yml")
    assert before.summary.total_findings == 39
    assert after.summary.total_findings == 36
    assert after.summary.by_crypto_family["RSA"] == 9
    assert after.summary.by_crypto_family["Unidentified PEM key algorithm"] == 1
    public_keys = [
        (f.file_path, f.crypto_family)
        for f in after.findings
        if f.matched_text == "-----BEGIN PUBLIC KEY-----"
    ]
    assert public_keys == [("jwt_config.json", "Unidentified PEM key algorithm")]


def test_jwt_indicators_against_labeled_algorithm_choices(tmp_path: Path):
    """Measure the difference between a lexical hit and an explicit public-key setting."""
    # Labels describe the configured algorithm. A mention in notes alone is negative.
    cases = [
        ({"alg": "RS256"}, True),
        ({"jwt_algorithm": "ES256"}, True),
        ({"alg": "EdDSA"}, True),
        ({"alg": "RS512"}, True),
        ({"alg": "HS256"}, False),
        ({"alg": "none"}, False),
        ({"jwt_algorithm": "HS256"}, False),
        ({"alg": "HS256", "notes": "Previously RS256"}, False),
    ]
    for index, (document, _) in enumerate(cases):
        (tmp_path / f"{index}.json").write_text(json.dumps(document), encoding="utf-8")
    expected = {f"{index}.json" for index, (_, positive) in enumerate(cases) if positive}
    flagged = {
        f.file_path for f in scan_path(tmp_path).findings if f.rule_id == "jwt_classical_algorithms"
    }
    assert expected <= flagged
    assert flagged - expected == {"6.json", "7.json"}
