# SQA execution evidence

Status: PASS

Environment: local execution; Python 3.11.5; Windows
UTC: 2026-11-18T23:32:25.741500+00:00
Run ID: be62792741c54b3d960ac095ae0f3240

| Check | Exit code | Expected | Result |
|---|---:|---:|---|
| upstream-tests | 0 | 0 | PASS |
| sqa-tests | 0 | 0 | PASS |
| fuzz-baseline | 1 | 1 | PASS |
| fuzz-fixed | 0 | 0 | PASS |
| forensics-demo | 0 | 0 | PASS |

The original parser is expected to fail fuzzing; the repaired parser must pass.
Forensic targets: 10; events: 2188.

