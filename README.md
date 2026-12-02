# Jackson's team — FALL 2026 SQA

Software Quality Assurance (COMP 5710/6710), Auburn University.

| Team member | Auburn email |
|---|---|
| Jackson Fulks (sole member) | jlf0095@auburn.edu |

Public repository: [JacksonFulks/Jacksons-Team-FALL2026-SQA](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA).

## Project and current results

This project extends the assigned `slikube.zip` codebase. The original README is preserved in [README-UPSTREAM.md](README-UPSTREAM.md); the unchanged parser is in [baseline/parser.py](baseline/parser.py).

- `fuzz.py` exercises **10 existing parser methods** with deterministic regression seeds and randomly generated inputs.
- **1,032 cases** pass against the repaired parser (seed 5710; 100 generated cases per method).
- The same campaign reproduces **292 failing cases across seven defect groups** in the original parser.
- Forensic logging instruments those same **10 methods**, producing correlated JSONL start, return, and error records.
- **23 original parser tests + 18 new regression/forensics tests pass**.
- GitHub Actions runs automatically on pushes and pull requests and supports manual dispatch. The [verified hosted run](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381) passed every step, including tests, fuzzing, forensic validation, and evidence upload.

See [SQA-REPO.md](SQA-REPO.md) for the method inventory, bugs, fixes, evidence, lessons, and limitations.

## Reproduce the checks

Use Python 3.11 and run commands from this repository's root. Only the assigned parser's YAML dependency is needed for this QA scope.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-sqa.txt
.\.venv\Scripts\python.exe scripts/run_checks.py --output evidence/local --iterations 100
```

If `py` is unavailable, use the path to your installed Python 3.11 executable for the first command. The local virtual environment is already prepared on Jackson's current computer.

### macOS / Linux

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements-sqa.txt
.venv/bin/python scripts/run_checks.py --output evidence/local --iterations 100
```

The runner exits nonzero if a repaired check fails, a baseline reproduction is unexpected, or forensic evidence is incomplete. The baseline fuzzer itself deliberately exits **1** when it reproduces the documented defects; this is an expected result that the runner verifies.

### Run activities separately

```powershell
.\.venv\Scripts\python.exe -m unittest TEST_PARSING -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe fuzz.py --seed 5710 --iterations 100 --output evidence/fuzz-fixed.json
.\.venv\Scripts\python.exe fuzz.py --baseline --seed 5710 --iterations 100 --output evidence/fuzz-baseline.json
$env:SQA_FORENSICS_LOG = 'evidence/demo-forensics.jsonl'
$env:SQA_RUN_ID = 'manual-demo'
.\.venv\Scripts\python.exe scripts/demo_forensics.py
```

On macOS/Linux, set the environment variables inline, for example `SQA_FORENSICS_LOG=evidence/demo-forensics.jsonl SQA_RUN_ID=manual-demo .venv/bin/python scripts/demo_forensics.py`.

## Evidence and deliverables

- [Local execution summary](evidence/local/summary.md)
- [Repaired fuzz results](evidence/local/fuzz-fixed.json) and [original-parser findings](evidence/local/fuzz-baseline.json)
- [Forensic records](evidence/local/forensics.jsonl)
- [Original tests](evidence/local/upstream-tests.txt) and [new tests](evidence/local/sqa-tests.txt)
- [Screenshots and evidence guide](evidence/README.md)
- [GitHub Actions workflow](.github/workflows/python.build.yml)
- [Successful hosted CI run](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381)
- [November 18 project-update email draft](PROJECT-UPDATE-2026-11-18.md) (historical draft; sending is not recorded)
- [Remaining submission steps](SUBMISSION-CHECKLIST.md)

## Scope and attribution

The QA work targets the parser; it does not claim full scanner, graph, or end-to-end integration coverage. The original broader environment and tests are retained, but some require packages and external fixtures absent from this archive. The original `main.py` also references `Path` and `typer` without importing them; the parser QA does not repair or validate that application entry point.

The supplied code identifies Akond Rahman, Rahul Pandita, and Shazibul Islam Shamim as original collaborators. Their attribution remains in the upstream source. Course requirements: [SQA Fall 2026 project](https://github.com/paser-group/continuous-secsoft/tree/master/sqa-fall26/project).
