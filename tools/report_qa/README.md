# Offline report QA

Run from the repository root with Python 3.12 in PowerShell.

```powershell
$env:PYTHONPATH="src"
py -3.12 -m vxis.evaluation.report_qa tools/report_qa/manifest.json tools/report_qa/base.json tools/report_qa/candidate.json output/check-001
```

Use a new output directory for each comparison. The committed demo uses invented costs and four synthetic records. Its blind label tests grouping only. Keep real holdouts outside the repository and away from report producers. CI replays only public fixtures.

## Review cycle

1. Freeze a reviewed manifest before comparing exports. Change revision when labels, evidence snapshots or applicability change. Assign an independent reviewer. The ID check alone cannot verify independence.
2. Export redacted records using the example schema. A source is the expected snapshot ID, including for insufficient evidence. Source equality checks provenance references only. Reviewers must check underlying content separately.
3. Run both exports against the same manifest. Accuracy counts an exact decision and source match. Missing and duplicate submissions count as failures. Unknown and inapplicable cases leave the denominator. Unknown cases require review. Confidence estimates the probability of a correct decision and citation together. Brier loss averages squared error over single submitted decisions. Lower is better.
4. Inspect audit.json for hashes and review reasons. Exit 1 indicates a hold or input failure. Exit 0 still requires human approval. The conservative demo holds any candidate error or cost increase. Costs are supplied by the exporter.
5. Record reviewer sign-off outside the producer workspace. Retain the prior approved export for rollback. Convert confirmed reporting errors into redacted regression fixtures and refresh private holdouts separately. Never promote model guesses to reference labels.

No model calls, live collection, automatic training or deployment. This compares saved decisions and does not reproduce model inference.

## Confirmed report errors

Use a private local database outside git. The example simulates reviewer confirmation on synthetic data only.

```powershell
$db = Join-Path $env:LOCALAPPDATA "vxis-demo.sqlite"
$m = "tools/report_qa/manifest.json"
py -3.12 -m vxis.evaluation.registry register $db $m tools/report_qa/base.json --case record-1 --reviewer demo-editor --note "Synthetic citation mismatch"
py -3.12 -m vxis.evaluation.registry replay $db $m tools/report_qa/candidate.json
```

Registration requires manual confirmation. Reviewer names are self-declared. Use redacted notes only. One entry per manifest hash and record ID retains the first example. Private blind cases cannot be registered. Replay checks registered cases only and requires the identical manifest. Run full report QA separately to catch new issues.
