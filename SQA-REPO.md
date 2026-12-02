# SQA project report

**Team:** Jackson's team  
**Member:** Jackson Fulks — jlf0095@auburn.edu (sole member)  
**Course:** COMP 5710/6710, Fall 2026  
**Status as of December 1, 2026:** Implementation and local validation are complete. The [public repository](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA) is published, and [hosted CI passed](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381). Team registration in the class spreadsheet was completed on December 1. The submission checklist tracks the remaining screenshot and Canvas steps.

## 1. Objective and source

The objective is to integrate fuzzing, software forensics, and continuous integration into the assigned slikube Python project, following the [course requirements](https://github.com/paser-group/continuous-secsoft/tree/master/sqa-fall26/project).

The supplied `slikube.zip` was unpacked from its `KubeSec-master/` directory. Its SHA-256 is `bfa2aadc6b645833c9ef8a2704ecbce3b0dab08f8f95797b76371db6badb443e`. The original parser is preserved unchanged at `baseline/parser.py` for before/after comparison, and the original project attribution and instructions are in `README-UPSTREAM.md`. The source manifest is [evidence/source-provenance.json](evidence/source-provenance.json).

The selected scope is the parser's traversal, path extraction, classification, comment counting, and multi-document utilities. These functions handle inputs that the rest of the analysis pipeline consumes. All ten selected functions are original project methods, not functions invented just for the assignment. The same ten are used for both fuzzing and forensics.

## 2. Fuzzing methodology

[`fuzz.py`](fuzz.py) combines **32 deterministic regression inputs** with **100 randomly generated cases per target** using seed **5710**, totaling **1,032 cases**. Each target uses a reproducible derived random stream. Inputs include empty containers, nested dictionaries/lists, repeated keys, varied paths, scalar values, and multi-document combinations. Comment-counting inputs are written to temporary local files that are cleaned up automatically.

Checks compare results with explicit semantic oracles, not just whether calls crash. Examples include preserved leaf order, correct sibling depth, all matching key values, stable path lists, and retained document values. The domain is bounded, acyclic synthetic YAML-like data and temporary text files. This is structured randomized fuzzing, not coverage-guided native-code fuzzing. Regression inputs deliberately retain observed failure patterns.

| Original method in `parser.py` | Checked behavior | Cases in repaired run |
|---|---|---:|
| `checkIfWeirdYAML` | Classifies ignored path patterns | 103 |
| `keyMiner` | Finds a hierarchy for a value, or returns no match | 103 |
| `getKeyRecursively` | Reports nested keys at the correct depth | 103 |
| `getValuesRecursively` | Yields scalar leaves in traversal order | 103 |
| `getValsFromKey` | Finds matching keys through nested mappings and sequences | 104 |
| `checkIfValidHelm` | Recognizes the project's Helm path rules | 103 |
| `count_initial_comment_line` | Counts leading comment/preamble lines under existing semantics | 103 |
| `find_json_path_keys` | Extracts paths and maintains document-local key mappings | 104 |
| `update_json_paths` | Normalizes leading document indexes | 103 |
| `getSingleDict4MultiDocs` | Merges documents while retaining supported values | 103 |
| **Total** | **Zero failures after repairs** | **1,032** |

Reports include input representations, expected and actual values, exception information, seed, source hash, and a reproduction command for each failure group. Inputs are synthetic; no real credentials are fed into the harness. The fuzzer returns a nonzero exit code when any case fails.

### Reproducible findings and repairs

The original parser fails **292 cases across seven distinct defect groups**; these are not 292 distinct bugs. All seven groups are represented by regression tests. The repaired parser passes the same campaign.

| ID | Method | Minimal trigger / observed original behavior | Repair |
|---|---|---|---|
| B001 | `getKeyRecursively` | `{'a': {'leaf': 1}, 'b': 2}` increments the depth for sibling `b`; list siblings also drift | Pass `depth_ + 1` to child recursion without mutating the sibling depth |
| B002 | `getValsFromKey` | `{'name': {'name': 'inner'}}` misses the inner match; nested lists also hide matches | Continue traversal after a match and recurse through sequence nodes |
| B003 | `find_json_path_keys` | A valid non-string YAML key such as `None` or `1.25` reaches a string regex and raises `TypeError` | Consistently skip unsupported non-string keys, extending the existing integer-key exclusion |
| B004 | `find_json_path_keys` | Repeated `name` keys under two parents overwrite earlier paths and change a list into a string | Append unique occurrences while retaining the list representation |
| B005 | `find_json_path_keys` | A second top-level traversal inherits mappings from the previous document | Clear the mapping when a fresh traversal starts |
| B006 | `getSingleDict4MultiDocs` | `[[]]` attempts to read the first element of an empty sequence and raises `IndexError` | Skip empty sequence documents |
| B007 | `getSingleDict4MultiDocs` | `[{1: 'first'}, {1: 'second'}]` concatenates an integer key with a string suffix and raises `TypeError` | Convert the duplicate key to text when constructing the disambiguated output key |

The repairs intentionally preserve existing conventions where possible. In particular, JSON-path extraction still does not represent non-string YAML keys; it now skips them consistently. `getKeyRecursively` retains the original list-parent key-count behavior so downstream expectations and all 23 original parser tests remain intact. These are explicit limits, not claims of comprehensive YAML support.

## 3. Forensics implementation

Each of the ten methods listed above is modified with an `@forensic` decorator from [`forensics.py`](forensics.py). Set `SQA_FORENSICS_LOG` to a JSONL path to enable it and optionally set `SQA_RUN_ID` to correlate one execution. Logging is disabled by default.

Every recorded call has a `start` event followed by `return` or `error`. Records contain UTC time, method, process ID, run ID, and call ID. Terminal events include elapsed milliseconds. Argument/result summaries contain types and, for supported containers, lengths; they do not contain raw input values, results, keyword names, or exception messages. Errors record exception type. This supports reconstructing which methods executed and how each call ended without copying manifest secrets into diagnostic logs.

The generator method is audited during actual iteration, and tests check lazy execution and generator protocol behavior. Repeated recursive calls to the same method are summarized by the outer call to keep evidence manageable. A controlled `FileNotFoundError` in `scripts/demo_forensics.py` demonstrates the error path.

The verified local run contains **2,188 records**: **1,094 starts**, **1,093 returns**, and **one controlled error**. The runner verifies all ten methods appear, every call has a matching terminal event, and run IDs match. Forensic tests verify output/exception preservation, generator behavior, value redaction, recursive event suppression, and behavior when the log destination is unavailable.

These records are diagnostic execution evidence. They are not signed or tamper-proof and do not establish a legal chain of custody. Storage errors deliberately do not change parser results; the evidence runner separately detects missing or incomplete records. Concurrent processes should use separate log files.

## 4. Continuous integration

The workflow is [`.github/workflows/python.build.yml`](.github/workflows/python.build.yml), named **SQA checks**. It triggers on pushes, pull requests, and manual dispatch, runs on an Ubuntu hosted runner with Python 3.11, uses read-only repository contents permission, and has a ten-minute job timeout.

It installs `requirements-sqa.txt`, then invokes `scripts/run_checks.py`. That command:

1. Runs all 23 supplied parser tests.
2. Runs the 18 added regression and forensic tests.
3. Runs baseline fuzzing and verifies the expected seven defect groups and expected exit status 1.
4. Runs the repaired fuzzer and requires exit status 0.
5. Executes the forensic demonstration and validates the combined log.
6. Writes transcripts, JSON reports, source hashes, a Markdown summary, and browser-readable evidence.

The workflow publishes the summary and uploads the evidence artifact even if checks fail. Artifacts are retained for 30 days. Any unexpected check failure causes the job to fail. Dependencies are deliberately restricted to the parser QA scope: `ruamel.yaml==0.17.21` matches the supplied environment, while the original full dependency list remains available for future application work.

**Hosted execution is verified.** [SQA checks run 44456696381](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/actions/runs/44456696381) completed successfully at commit [`97de3393c05808e38870c71d8cc18f230515c4c5`](https://github.com/JacksonFulks/Jacksons-Team-FALL2026-SQA/commit/97de3393c05808e38870c71d8cc18f230515c4c5). GitHub's job-step results confirm success for the tests, fuzzing, forensic validation, and evidence upload. The run provides artifact **`sqa-evidence-44456696381-1`**, available until **December 19, 2026**. The same runner also passed locally on Windows with Python 3.11.5. The existing local screenshots establish local execution. For the CI screenshot, capture the linked hosted run with its successful status and save it as `evidence/screenshots/github-actions.png`.

## 5. Validation and evidence

| Check | Observed result |
|---|---|
| Supplied parser tests on original code | 23 pass |
| Supplied parser tests after changes | 23 pass |
| Added tests | 9 regression + 9 forensic tests pass |
| Original-parser fuzz campaign | 740 pass, 292 fail, seven defect groups; expected exit 1 |
| Repaired-parser fuzz campaign | 1,032 pass, zero fail; exit 0 |
| Forensic evidence validation | Ten methods, complete call pairs, controlled error observed |
| Hosted GitHub Actions | Run 44456696381 passed all steps and uploaded the evidence artifact |

Canonical artifacts are indexed in [evidence/README.md](evidence/README.md). [summary.json](evidence/local/summary.json) records the actual UTC execution time, environment, run ID, exit codes, and source SHA-256 hashes. The baseline and repaired reports retain the exact observed results, and screenshots show the rendered local evidence. Re-run everything from the repository root with:

```text
python -m pip install -r requirements-sqa.txt
python scripts/run_checks.py --output evidence/local --iterations 100
```

## 6. Technical lessons

- Passing the original example tests did not establish correctness on empty documents, repeated keys, and unusual nesting. Semantic fuzz oracles exposed behavior those examples did not exercise.
- A seed and a preserved baseline made the failures reproducible and the repairs directly comparable. Distinct defect groups need to be separated from the number of failing inputs.
- Recursive state can accidentally leak between siblings or documents. Keeping depth local and resetting document-specific mappings fixed two different forms of state leakage.
- Execution logging must preserve program behavior. Generators require special treatment because their work occurs during iteration, and an inaccessible log file should not create a parsing failure.
- CI should retain evidence when a command fails. Otherwise the most useful debugging information may disappear with the runner.
- Reusing the local check command in CI made results comparable. Observing the successful hosted run confirmed that the checks also execute in the Ubuntu runner environment.

## 7. Remaining work and limitations

The implementation does not establish exhaustive parser correctness. Generated inputs have bounded depth and size and exclude cycles, resource-exhaustion workloads, coverage-guided exploration, and every possible YAML feature. No production Kubernetes cluster is contacted or deployed.

The original scanner, graph, and integration suites contain 152 additional tests outside this verified parser scope. They require extra dependencies and external fixture paths such as `/Users/arahman/...`; they were not executed here. The original application entry point also has unresolved `Path` and `typer` imports. Full end-to-end application validation remains separate work; the original source is retained so those limitations are visible.

The team roster is recorded in the README, and team registration in the class spreadsheet was completed on December 1. The public repository and successful hosted CI run are linked above. Final submission consists of the repository URL in Canvas under Semester Long Project by **December 1, 2026, 11:59 PM CST**. See [SUBMISSION-CHECKLIST.md](SUBMISSION-CHECKLIST.md) for the screenshot and submission steps.
