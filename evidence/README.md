# Execution evidence

The canonical verified local campaign is in `local/`. Run it again from the project root with:

```text
python scripts/run_checks.py --output evidence/local --iterations 100
```

The runner overwrites its output files for the new campaign, clears its own forensic log, and assigns a new run ID. Preserve a copy elsewhere first if an older run is needed.

Screenshots are snapshots of the captured run. After regenerating results, refresh the screenshots on Windows with `powershell -File scripts/capture_evidence.ps1` (requires installed Chrome or Edge), or capture the two HTML reports manually. The screenshot script uses an isolated `.qa-browser/` profile, excluded from Git and the packaged archive.

| Evidence | What it establishes |
|---|---|
| `local/summary.json` | Environment, UTC timestamp, run ID, exit codes, source hashes, forensic validation |
| `local/upstream-tests.txt` | 23 original parser tests |
| `local/sqa-tests.txt` | 9 regression and 9 forensic tests |
| `local/fuzz-baseline.json` | Seven reproducible original-parser defect groups; 292 failing cases |
| `local/fuzz-fixed.json` | All 1,032 cases pass for the repaired parser |
| `local/forensics.jsonl` | 2,188 records: 1,094 starts, 1,093 returns, one controlled error |
| `local/forensics-demo.txt` | Controlled demo execution output |
| `local/runner-failure-check.txt` | Separate negative experiment: a stale report cannot hide a crashing baseline process |
| `local/report.html` | Browser-readable summary generated from these real outputs |
| `screenshots/local-checks.png` | Screenshot of the rendered local evidence report |
| `screenshots/local-forensics.png` | Screenshot of actual local forensic event examples |
| `source-provenance.json` | Hash of the supplied archive and hashes of its original files |
| [Hosted run 44456696381](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381) | Successful GitHub Actions execution, including tests, fuzzing, forensic validation, and artifact upload |
| `sqa-evidence-44456696381-1` (download from the hosted run) | Evidence artifact produced by the hosted checks; available until December 19, 2026 |

The existing screenshots display actual local results; they are **not GitHub Actions screenshots**. Capture the successful hosted run and save its screenshot as `screenshots/github-actions.png` for the final submission. Hosted CI execution is verified independently through the successful [run and job-step results](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381) at commit [`97de3393c05808e38870c71d8cc18f230515c4c5`](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/commit/97de3393c05808e38870c71d8cc18f230515c4c5). The workflow writes its own evidence to `evidence/ci/` on the runner and uploads it as a downloadable artifact, including when checks fail. The successful run's artifact is **`sqa-evidence-44456696381-1`** and expires **December 19, 2026**.

The baseline and fixed JSON files directly under `evidence/`, if regenerated using `fuzz.py` defaults, are standalone campaigns. Use `local/` for the coordinated run that matches the report. Fuzzing uses synthetic inputs; forensic logs omit raw application values and paths.
