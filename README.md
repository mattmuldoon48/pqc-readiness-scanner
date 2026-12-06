# PQC Readiness Scanner

A lightweight Python CLI that scans a code or configuration folder for deterministic evidence of quantum-vulnerable cryptography and writes a post-quantum cryptography readiness report.

This is a practical quantum-adjacent cybersecurity project. It builds a cryptographic inventory for migration planning. It does **not** implement post-quantum algorithms, does **not** simulate quantum computing, and is **not** a production cryptographic audit.

## Why this matters

RSA, ECDSA, ECDH, Ed25519, and related public-key systems are important migration inventory targets because cryptographically relevant quantum computers would threaten their security assumptions. Organizations need to know where these algorithms appear before they can plan PQC or hybrid migrations. Inventory is the first step: certificates, TLS configs, JWT signing, SSH keys, dependencies, and application crypto code all have different owners and migration paths.

## What it scans

Rules are loaded from `src/pqc_scanner/rules/default_rules.yml` and matched deterministically against text files under the target folder. The default rules include indicators for:

- RSA private and public key PEM markers
- RSA in TLS and certificate configuration
- ECDSA, ECDH, ECC, and named elliptic curves
- Ed25519 and EdDSA references
- OpenSSL dependency or configuration usage
- JWT algorithms such as `RS256`, `ES256`, and `EdDSA`
- SSH key references such as `ssh-rsa` and `ecdsa-sha2-*`
- X.509 and certificate references

JWT detection is lexical, not a JWT configuration parser. The algorithm pattern matches whole tokens case-insensitively: `rs256` matches, while identifier fragments such as `prefix_RS256` or `RS256suffix` do not. A plain `HS256` value does not match the public-key algorithm pattern, but the separate `jwt_algorithm` context marker can still produce a finding even when its configured value is symmetric. Review the matched snippet before interpreting a finding as evidence of a particular signing algorithm.

For each finding the scanner records rule ID, file path, line number, matched snippet, crypto family, usage category, severity, confidence, reason, recommendation, risk score, and risk level.

### Traversal scope

The scanner does not use `.gitignore`. It excludes descendants of directories named `.git`, `.hg`, `.svn`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `node_modules`, `dist`, or `build`, and files named `.pqc-scanner-ignore.yml` or `.pqc-scanner-ignore.yaml`. File and directory symlinks encountered beneath the target are not followed. These exclusions are silent: they do not appear in report warnings or count toward “Files scanned.”

A directory explicitly selected as the target is still scanned even if its own name is on the excluded list—for example, scan `app/build` separately to inventory that generated output. “Files scanned” counts successfully read, nonbinary files, including files with no findings; a warning-free report does not mean every file under the target was inspected.

Files containing a NUL byte are skipped as likely binary. Other files are decoded as UTF-8 with invalid bytes replaced, not rejected: intact ASCII crypto markers can still produce findings with their original line numbers, and decoding replacements do not generate warnings. This is not automatic detection of legacy encodings; corrupted or differently encoded text can still hide evidence.

## Install

Python **3.10 or newer** is required. These examples use `python3.11`; if you choose another installed interpreter, check that it meets the requirement before creating the environment. Run installation and bundled-example commands from the repository root.

```bash
python3.11 --version
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Run

```bash
python -m pqc_scanner scan examples/mock_enterprise_app --out reports/mock_enterprise_app
```

Choose an output directory separate from the scan target: `--out` cannot be the target itself or an ancestor of it. A directory nested inside the target is allowed, but its entire contents are excluded from scanning, including on later runs, so generated reports do not become new findings. Reserve that directory for reports rather than source files you want scanned; the example above keeps reports outside the target altogether.

For a suppression-aware baseline comparison, first save the baseline inventory:

```bash
python -m pqc_scanner scan examples/mock_enterprise_app \
  --out reports/previous \
  --suppressions examples/mock_enterprise_app/.pqc-scanner-ignore.yml
```

After changing the target, compare against that saved inventory using the same suppression policy:

```bash
python -m pqc_scanner scan examples/mock_enterprise_app \
  --out reports/mock_enterprise_app \
  --suppressions examples/mock_enterprise_app/.pqc-scanner-ignore.yml \
  --baseline reports/previous/crypto_inventory.json
```

Keep `reports/previous` unchanged while comparing later scans; rerunning the first command replaces that baseline. With no source or suppression changes, the comparison reports no new or resolved findings.

To customize detection rules, copy the bundled YAML and edit the copy before scanning:

```bash
cp src/pqc_scanner/rules/default_rules.yml custom_rules.yml
python -m pqc_scanner scan examples/mock_enterprise_app \
  --out reports/custom_rules \
  --rules custom_rules.yml
```

`--rules` replaces the bundled rule set; it does not add rules to it. Keep the bundled rules in your copy if you want to preserve their coverage. The file must contain a nonempty top-level `rules` list with unique rule IDs; use the bundled definitions as the schema examples.

Each entry in `rules` must be a rule object, not a scalar, list, or null value. A non-object entry rejects the entire scan with its one-based entry number before reports are written; valid entries are not used as a partial rule set.

When editing a rule's `patterns`:

- Patterns are Python regular expressions, not literal strings or shell globs. Single-quoted YAML preserves regex backslashes, for example `'\bRSA\b'`.
- Each pattern is searched independently on each decoded line. A match from any pattern can produce a finding; patterns do not require one another to match. Matches cannot span lines, even with an inline DOTALL flag such as `(?s)`.
- Matching is case-insensitive by default. Set `case_sensitive: true` on the rule to make case significant.
- `patterns` must be a nonempty list of strings; quote numeric-looking expressions such as `'123'`. Non-string entries, blank patterns, invalid regex syntax, and patterns that match the empty string are rejected when rules are loaded.

A rule's `file_globs` controls where its regexes apply. These are shell-style path patterns, not regular expressions, and entries are alternatives:

- Omitting `file_globs`, or using `['*']` or `['**/*']`, allows the rule to match any file that survives the scanner's traversal exclusions.
- Both `['*.pem']` and `['**/*.pem']` include PEM files at the target root and in nested directories. Matching checks target-relative paths and basenames, not only files directly under the target.
- A directory pattern is not a strict depth boundary: `['config/*.pem']` can also match `config/nested/key.pem`. Review the inventory's `file_path` values when checking a custom rule's intended scope.

File globs restrict a rule's findings, not traversal: a readable text file can still count toward “Files scanned” even when no rule's globs match it. They do not override excluded directories, symlinks, or other scan skips.

Generated files:

- `crypto_inventory.json` — machine-readable inventory and summary
- `pqc_readiness_report.md` — human-readable readiness report
- `risk_summary.csv` — spreadsheet-friendly finding list
- `pqc_findings.sarif` — SARIF output for security tooling and code scanning workflows
- `baseline_diff.json` — new/resolved/unchanged finding comparison when `--baseline` is provided; a successful scan without `--baseline` removes an older comparison from the same output directory

Use `crypto_inventory.json` as the source of truth for automation, `pqc_readiness_report.md` for reviewer handoff, `risk_summary.csv` for sorting and owner triage, and SARIF for code-scanning integrations.

Finding paths and SARIF locations are relative to the **scanned target**, not `--out` or necessarily the repository root; line numbers are one-based. For the example scan above, `auth_service.py` means `examples/mock_enterprise_app/auth_service.py`, not a file under the report directory or at the checkout root.

SARIF URI-encodes those relative paths but does not embed the scan root. Configure the receiving tool's source root or path mapping to the scanned directory; moving the SARIF file does not rebase its source locations. The companion inventory's `target_path` records the original absolute scan root, which may need remapping on another machine.

Finding totals count retained inventory entries, not unique keys/assets or every regex hit. Repeated matches with the same reported snippet, rule, line number, and file collapse to one finding, including matches from overlapping patterns. Different files, lines, rules, or reported snippets remain separate entries, so one source line can still contribute multiple findings.

A successful scan exits with status `0` even when it finds critical issues or skips files with warnings; this signals scan completion, not a clean security assessment. For CI gates, inspect `findings` and `summary` in `crypto_inventory.json` rather than relying on the exit status alone. Review its `warnings` array, or the Markdown report's `Warnings` section, for oversized, unreadable, or likely binary files that were skipped.

### Handling report artifacts

Generated reports are source-derived artifacts, not sanitized exports. They retain filenames and matched snippets without secret redaction; whitespace normalization and the 160-character snippet limit are not redaction. Custom patterns can capture sensitive values. The inventory includes absolute target and rules paths, Markdown includes the scan root, and baseline comparisons can retain earlier finding evidence. Review and redact a separate sharing copy before public commits, ticket attachments, or external uploads. Restrict access to originals and keep inventories used for automation or baselines unchanged.

Markdown code spans preserve literal backticks in matched evidence and in scan-root, warning, and baseline paths; this formatting does not sanitize or redact those values.

CSV quoting preserves cell values but does not neutralize spreadsheet formulas. Even a filename can be formula-like, such as `=1+1`, which a spreadsheet may interpret as a formula. When reviewing reports from untrusted source trees, import CSV columns as text with formula interpretation disabled rather than opening the CSV directly.

### Reports after a failed run

An invalid target or missing/invalid rules or baseline file fails before report files are written, leaving any previous reports in place. Those files do not describe the failed attempt. Report writes themselves are not atomic: a filesystem error partway through writing can leave some files refreshed and others old, absent, or incomplete.

Treat a report set as the current run's output only after the scan command succeeds. Use a distinct output directory per run when preserving historical successful results matters. For example, gate inspection on success:

```bash
python -m pqc_scanner scan examples/mock_enterprise_app \
  --out reports/review_run && \
  python -m json.tool reports/review_run/crypto_inventory.json
```

The JSON inspection runs only after successful report generation; success still does not imply zero findings or complete scan coverage.

## Sample output

```text
PQC Readiness Scan Complete
Files scanned: 7
Findings: 39
Highest risk: 100
json: reports/mock_enterprise_app/crypto_inventory.json
markdown: reports/mock_enterprise_app/pqc_readiness_report.md
csv: reports/mock_enterprise_app/risk_summary.csv
sarif: reports/mock_enterprise_app/pqc_findings.sarif
```

A Markdown finding row looks like:

| Risk | Severity | Rule | Location | Crypto family | Category | Evidence |
| ---: | --- | --- | --- | --- | --- | --- |
| 100 | critical | rsa_private_key_marker | auth_service.py:10 | RSA | private_key | `-----BEGIN RSA PRIVATE KEY-----` |

## Risk scoring

Risk scoring is intentionally simple and explainable:

- Higher risk: private keys, TLS/certificate configuration, authentication/JWT/signing, and production-like paths.
- Medium risk: dependencies and configuration references.
- Lower risk: documentation, examples, and README-style mentions.

Scores help triage inventory review; they are not cryptographic proof of exploitability.

The report classifications serve different purposes:

- `severity` is the rule's fixed rating. It drives `summary.by_severity` and the Markdown severity counts and column.
- `confidence` is copied from the matching rule (`low`, `medium`, or `high`; defaults to `medium` for custom rules). It is not calculated from each match and does not affect `risk_score` or `risk_level`. A low-confidence finding can still receive a high risk score; review the evidence rather than treating the score as certainty.
- `risk_score` adds path, usage, and matched-text context to that rating, then clamps the result to `0–100`. `risk_level` follows this score: `critical` at `85–100`, `high` at `65–84`, `medium` at `35–64`, and `low` below `35`. Context can change risk level without changing severity.
- SARIF `level` maps rule severity, not computed risk: `critical`/`high` become `error`, `medium` becomes `warning`, and `low` becomes `note`. The separate `risk_score` and `risk_level` remain in each SARIF result's `properties`.

Use `risk_score`/`risk_level` for context-sensitive triage, and `severity` for rule-level policy. A medium-risk finding can still be a SARIF `error` when its rule severity is high; those labels are not contradictory.

## Suppressions and baselines

Suppressions are opt-in: pass `--suppressions path/to/policy.yml` to load a policy. The scanner does not automatically discover `.pqc-scanner-ignore.yml` or `.pqc-scanner-ignore.yaml`, even inside the target; those names are excluded from scanned content, not automatically applied. The basic Run command above therefore includes findings that the bundled example policy would suppress.

The `--suppressions` path is relative to the shell's working directory, not the scan target. From the repository root, use `--suppressions examples/mock_enterprise_app/.pqc-scanner-ignore.yml` for the bundled policy, as in the baseline commands above.

Suppression files are YAML documents with explicit reasons:

```yaml
suppressions:
  - rule_id: x509_certificate_reference
    file_path: README.md
    reason: Documentation-only mention in mock app README.
```

Suppressions should be narrow and reviewable: match on `rule_id`, `file_path`, or `matched_text`, and keep the required reason specific enough for a later reviewer to decide whether the exception still applies.

Within one suppression entry, **all configured selectors must match**; separate entries are alternatives, so any matching entry suppresses the finding. `rule_id` and `file_path` use shell-style wildcard patterns, not regular expressions; paths match the target-relative path shown in the inventory. `matched_text` is a case-insensitive literal substring of the finding's matched snippet, not a pattern or a search of the whole source line. For example, combining `rule_id: rsa_private_*`, `file_path: "fixtures/*.pem"`, and `matched_text: RSA PRIVATE KEY` suppresses only findings that satisfy all three conditions; it does not suppress every finding in those files.

Baseline mode compares the current scan's findings after suppressions with the findings saved in a previous `crypto_inventory.json`, and writes `baseline_diff.json` with new, resolved, and unchanged findings. Suppressed findings are omitted from the inventory, not retained as accepted findings. Adding a suppression can therefore mark a previously reported finding as resolved without changing the source; removing a suppression can make a finding appear new when it was absent from the baseline.

You can use the output directory's existing `crypto_inventory.json` as `--baseline`: the comparison reads that inventory before replacing it with the current scan. This creates a rolling baseline, so the next run compares against the most recent successful scan. Keep the baseline in a separate location if you need to preserve a historical inventory.

Baseline identity uses `rule_id`, the target-relative `file_path`, and `matched_text`, not the line number. Moving the same match within a file can remain unchanged; renaming the file produces resolved findings at the old path and new findings at the new path. “Unchanged” means the finding identity matched, not that all metadata stayed the same: severity, confidence, and risk-score changes do not change that classification. Compare the inventories themselves when reviewing risk changes, rather than relying only on new/resolved counts.

Use the same suppression policy when generating a baseline and comparing scans if you want to isolate source changes. Review suppression-policy changes alongside the diff: new findings need owner triage, resolved findings need confirmation of actual crypto removal rather than a rename or newly applied suppression, and unchanged findings should keep their existing migration owner.


## Limitations and honesty

- Not a production cryptographic audit.
- Does not implement PQC algorithms.
- Does not prove whether a finding is reachable in runtime code.
- Does not parse every language or binary format.
- May miss generated, encrypted, remote, or dynamically assembled configuration.
- May flag benign documentation or fake examples.
- Uses deterministic local rules only; no paid APIs and no external AI calls.

Use the output to start conversations with service owners, PKI teams, platform teams, and application security reviewers.

## Roadmap

Completed:

- SARIF output for security tooling integration.
- Allowlist/suppression support for accepted findings.
- Baseline/diff mode to compare scans over time.
- GitHub Actions CI.

Future:

- Add configurable severity and risk-scoring weights.
- Add file-type-aware scanners for Terraform, Nginx, Python, and package manifests.
- Add owner/team metadata mapping for findings.
- Add a Docker image for repeatable CLI runs.

## Development

```bash
pytest
python -m pqc_scanner scan examples/mock_enterprise_app --out reports/mock_enterprise_app
```
