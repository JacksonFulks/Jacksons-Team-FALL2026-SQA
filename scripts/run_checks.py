"""Run the same bounded quality checks locally and in GitHub Actions."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "checkIfWeirdYAML", "keyMiner", "getKeyRecursively", "getValuesRecursively",
    "getValsFromKey", "checkIfValidHelm", "count_initial_comment_line",
    "find_json_path_keys", "update_json_paths", "getSingleDict4MultiDocs",
}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--output", type=Path, default=Path("evidence/local"))
    cli.add_argument("--iterations", type=int, default=100)
    cli.add_argument("--seed", type=int, default=5710)
    args = cli.parse_args()
    if not 1 <= args.iterations <= 10000:
        cli.error("--iterations must be between 1 and 10000")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    # Never let a crashed child process reuse successful evidence from an old run.
    for report_name in ("fuzz-baseline.json", "fuzz-fixed.json"):
        (output / report_name).unlink(missing_ok=True)
    trace = output / "forensics.jsonl"
    trace.write_text("", encoding="utf-8")
    run_id = uuid.uuid4().hex
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONHASHSEED="0", SQA_RUN_ID=run_id)
    env.pop("SQA_FORENSICS_LOG", None)
    results = []

    def execute(name, command, expected=0, logged=False):
        child_env = dict(env)
        if logged:
            child_env["SQA_FORENSICS_LOG"] = str(trace)
        try:
            run = subprocess.run([sys.executable, *command], cwd=ROOT, env=child_env,
                                 text=True, encoding="utf-8", errors="replace",
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
            code, transcript = run.returncode, run.stdout
        except subprocess.TimeoutExpired as error:
            code, transcript = 124, "Timed out after 180 seconds.\n"
            if error.stdout:
                transcript += error.stdout.decode("utf-8", "replace") if isinstance(error.stdout, bytes) else error.stdout
        (output / f"{name}.txt").write_text(transcript, encoding="utf-8")
        display = [item.replace(str(output), "<evidence>") for item in command]
        results.append({"name": name, "command": ["python", *display], "exit_code": code,
                        "expected_exit_code": expected, "passed": code == expected})
        print(f"{name}: exit {code} (expected {expected})", flush=True)

    execute("upstream-tests", ["-m", "unittest", "TEST_PARSING", "-v"])
    execute("sqa-tests", ["-m", "unittest", "discover", "-s", "tests", "-v"])
    fuzz_args = ["--seed", str(args.seed), "--iterations", str(args.iterations)]
    execute("fuzz-baseline", ["fuzz.py", "--baseline", *fuzz_args, "--output", str(output / "fuzz-baseline.json")], expected=1)
    execute("fuzz-fixed", ["fuzz.py", *fuzz_args, "--output", str(output / "fuzz-fixed.json")], logged=True)
    execute("forensics-demo", ["scripts/demo_forensics.py"], logged=True)

    issues = []
    events = []
    try:
        events = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
        observed = {event["method"] for event in events}
        if observed != TARGETS:
            issues.append(f"Forensic methods mismatch: {sorted(observed ^ TARGETS)}")
        calls = {}
        for event in events:
            calls.setdefault(event["call_id"], []).append(event)
            if event["run_id"] != run_id:
                issues.append("Unexpected forensic run_id")
        for call_id, records in calls.items():
            if len(records) != 2 or records[0]["event"] != "start" or records[1]["event"] not in {"return", "error"}:
                issues.append(f"Unmatched forensic call {call_id}")
        if not any(event["event"] == "error" for event in events):
            issues.append("Controlled error evidence is missing")
    except (ValueError, KeyError, OSError) as error:
        issues.append(f"Forensic validation failed: {type(error).__name__}")

    baseline = fixed = {}
    try:
        baseline = json.loads((output / "fuzz-baseline.json").read_text(encoding="utf-8"))
        fixed = json.loads((output / "fuzz-fixed.json").read_text(encoding="utf-8"))
        for report, mode, source in ((baseline, "baseline", ROOT / "baseline/parser.py"), (fixed, "current", ROOT / "parser.py")):
            if (report["mode"] != mode or report["seed"] != args.seed
                    or report["iterations_per_target"] != args.iterations
                    or report["source_sha256"] != hashlib.sha256(source.read_bytes()).hexdigest()):
                issues.append(f"Mismatched {mode} fuzz evidence metadata")
        if {target["name"] for target in fixed["targets"]} != TARGETS:
            issues.append("Fuzzer must exercise exactly the 10 selected methods")
        if any(target["cases"] < args.iterations or target["failed"] for target in fixed["targets"]):
            issues.append("A repaired fuzz target failed or had insufficient cases")
        if {failure["bug_id"] for failure in baseline["failures"]} != {f"B{number:03}" for number in range(1, 8)}:
            issues.append("Baseline did not reproduce exactly the seven documented bug groups")
    except (ValueError, KeyError, OSError) as error:
        issues.append(f"Fuzz evidence validation failed: {type(error).__name__}")

    passed = all(result["passed"] for result in results) and not issues
    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    summary = {
        "schema_version": 1, "run_id": run_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": "GitHub Actions" if on_github else "local execution",
        "github_run_url": (f"{os.environ.get('GITHUB_SERVER_URL')}/{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ.get('GITHUB_RUN_ID')}" if on_github else None),
        "python": platform.python_version(), "platform": platform.system(),
        "seed": args.seed, "iterations_per_target": args.iterations,
        "passed": passed, "checks": results, "validation_issues": issues,
        "forensic_event_count": len(events),
        "forensic_event_types": dict(Counter(event["event"] for event in events)),
        "forensic_targets": sorted({event["method"] for event in events}),
        "sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                   for name in ["parser.py", "forensics.py", "fuzz.py", "baseline/parser.py"]},
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    lines = ["# SQA execution evidence", "", f"Status: {'PASS' if passed else 'FAIL'}", "",
             f"Environment: {summary['environment']}; Python {summary['python']}; {summary['platform']}",
             f"UTC: {summary['timestamp_utc']}", f"Run ID: {run_id}", "",
             "| Check | Exit code | Expected | Result |", "|---|---:|---:|---|"]
    lines += [f"| {item['name']} | {item['exit_code']} | {item['expected_exit_code']} | {'PASS' if item['passed'] else 'FAIL'} |" for item in results]
    lines += ["", "The original parser is expected to fail fuzzing; the repaired parser must pass.",
              f"Forensic targets: {len(summary['forensic_targets'])}; events: {len(events)}.",
              "", *[f"- {issue}" for issue in issues]]
    (output / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    style = "body{font:17px system-ui;margin:42px;max-width:1120px;color:#172c38;background:#f5f8fb}h1{font-size:32px;margin-bottom:8px}h2{margin-top:28px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:18px;border:1px solid #cddbe3;border-radius:8px;line-height:1.45;font-size:14px}table{border-collapse:collapse;width:100%;background:white}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #dce5ed}th{background:#173e53;color:white}.status{font-size:24px;font-weight:700;color:#166248}.note{color:#455d6c}"
    title = "Jackson's team — SQA execution evidence"
    context = f"{summary['environment']} · Python {summary['python']} · {summary['platform']} · UTC {summary['timestamp_utc']}"
    check_rows = "".join(f"<tr><td>{html.escape(item['name'])}</td><td>{item['exit_code']}</td><td>{item['expected_exit_code']}</td><td>{'PASS' if item['passed'] else 'FAIL'}</td></tr>" for item in results)
    target_rows = "".join(f"<tr><td><code>{html.escape(item['name'])}</code></td><td>{item['cases']}</td><td>{item['passed']}</td><td>{item['failed']}</td></tr>" for item in fixed.get("targets", []))
    report = f"""<!doctype html><meta charset="utf-8"><title>SQA execution evidence</title><style>{style}</style>
<h1>{title}</h1><p class="note">{html.escape(context)}</p>
<p class="status">{'PASS' if passed else 'FAIL'} — {'GitHub Actions' if on_github else 'local'} quality checks</p>
<p>Run ID: <code>{run_id}</code><br>Seed: {args.seed} · Generated cases per method: {args.iterations}</p>
<h2>Executed checks</h2><table><tr><th>Check</th><th>Exit</th><th>Expected</th><th>Result</th></tr>{check_rows}</table>
<p class="note">The baseline parser is expected to fail; the repaired parser must pass. Baseline: {baseline.get('totals', {}).get('failed', '?')} failing cases in {baseline.get('totals', {}).get('failure_groups', '?')} defect groups.</p>
<h2>All 10 repaired fuzz targets</h2><table><tr><th>Original parser method</th><th>Cases</th><th>Passed</th><th>Failed</th></tr>{target_rows}</table>
<p><strong>Forensics:</strong> {len(summary['forensic_targets'])} methods · {len(events)} records · matched calls and outcomes.</p>
<p class="note">Generated directly from execution outputs. {'Hosted run: ' + html.escape(summary['github_run_url']) if on_github else 'This local report does not establish a GitHub Actions run.'}</p>"""
    (output / "report.html").write_text(report, encoding="utf-8")
    sample = events[:2] + events[-2:]
    event_blocks = "".join(f"<pre>{html.escape(json.dumps(event, indent=2, sort_keys=True))}</pre>" for event in sample)
    forensic_report = f"""<!doctype html><meta charset="utf-8"><title>SQA forensic evidence</title><style>{style}</style>
<h1>Forensic execution evidence</h1><p class="note">{html.escape(context)}</p>
<p>Actual first and last call pairs from <code>forensics.jsonl</code>. Raw values and file paths are omitted by the logger.</p>
<p><strong>{len(summary['forensic_targets'])} methods · {len(events)} events</strong> · {html.escape(json.dumps(summary['forensic_event_types']))}</p>
{event_blocks}<p class="note">The missing-file error is intentional. Source: scripts/demo_forensics.py. Diagnostic logs are not tamper-proof.</p>"""
    (output / "forensics.html").write_text(forensic_report, encoding="utf-8")
    print(f"Overall: {'PASS' if passed else 'FAIL'}; {len(events)} forensic events; evidence in {args.output}")
    for issue in issues:
        print(f"ERROR: {issue}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
