"""Deterministic, bounded, property-based fuzzing of ten original slikube methods.

Only synthetic data and temporary local files are used. The baseline mode imports
the unmodified supplied parser so the recorded defects can be reproduced later.
An exception or failed semantic oracle is always a failure, including in baseline
mode. No known failures are silently allowed in the current implementation.
"""

from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import re
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
TARGETS = (
    "checkIfWeirdYAML", "keyMiner", "getKeyRecursively",
    "getValuesRecursively", "getValsFromKey", "checkIfValidHelm",
    "count_initial_comment_line", "find_json_path_keys",
    "update_json_paths", "getSingleDict4MultiDocs",
)


def random_tree(rng, depth=0):
    """Small acyclic YAML-like values, with bounded width and nesting."""
    if depth >= 3 or rng.random() < 0.35:
        return rng.choice([None, True, False, rng.randint(-100, 100), "", "text"])
    if rng.random() < 0.3:
        return [random_tree(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {key: random_tree(rng, depth + 1)
            for key in rng.sample(["a", "b", "name", "value"], rng.randrange(5))}


def leaves(value):
    """Independent iterative oracle, preserving document traversal order."""
    result, pending = [], [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            pending.extend(reversed(item))
        else:
            result.append(item)
    return result


def key_depths(value):
    """Check existing collection conventions while keeping sibling depths equal.

    The upstream function repeats a list's parent key for each dictionary element,
    and omits list parents that contain only scalars. This oracle preserves that
    convention rather than silently changing its callers' expected key counts.
    """
    result, pending = [], [("visit", value, 0)]
    while pending:
        action, item, depth = pending.pop()
        if action == "emit":
            result.append((item, depth))
            continue
        if not isinstance(item, dict):
            continue
        operations = []
        for key in sorted(item, key=str):
            child = item[key]
            if isinstance(child, dict):
                operations.extend([("emit", key, depth), ("visit", child, depth + 1)])
            elif isinstance(child, list):
                for element in child:
                    if isinstance(element, dict):
                        operations.extend([("emit", key, depth), ("visit", element, depth + 1)])
            else:
                operations.append(("emit", key, depth))
        # Expand in source order. A separate explicit stack keeps this independent
        # of the target's recursive depth mutation.
        pending.extend(reversed(operations))
    return result


def all_named_values(tree, target):
    result, pending = [], [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            entries = []
            for key, value in node.items():
                if key == target:
                    entries.append(("match", value))
                entries.append(("child", value))
            pending.extend((kind, value) for kind, value in reversed(entries))
        elif isinstance(node, list):
            pending.extend(reversed(node))
        elif isinstance(node, tuple) and len(node) == 2:
            kind, value = node
            if kind == "match":
                result.append(value)
            else:
                pending.append(value)
    return result


def path_oracle(tree):
    """Expected paths and complete key occurrence index for a single document.

    Non-string YAML keys are intentionally unsupported, matching the existing
    policy for integer keys. They should be skipped rather than crash a scan.
    """
    paths, mapping = [], {}

    def visit(node, parent):
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    continue
                segment = re.sub(r"[^A-Za-z0-9]+", "*", key) if "." in key else key
                path = parent + "." + segment
                paths.append(path)
                mapping.setdefault(key, [])
                if path not in mapping[key]:
                    mapping[key].append(path)
                visit(value, path)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                path = parent + f"[{index}]" if parent else ""
                paths.append(path)
                visit(value, path)

    visit(tree, "")
    return {"paths": paths, "mapping": mapping}


def document_values(documents):
    values = []
    for document in documents:
        first = document[0] if isinstance(document, list) and document else document
        if isinstance(first, dict):
            values.extend(first.values())
    return sorted(map(repr, values))


def deterministic_cases(name):
    cases = {
        "checkIfWeirdYAML": [("plain/pod.yaml", False), (".github/workflows/ci.yml", True), ("", False)],
        "keyMiner": [({"a": [0, {"b": "needle"}]}, "needle", ["a", "1", "b", "needle"]),
                     ({"a": 0}, "missing", None), (False, False, [False])],
        "getKeyRecursively": [{"a": {"leaf": 1}, "b": 2}, {"a": [{"x": 1}, {"y": 2}]}, {}],
        "getValuesRecursively": [{"a": [False, 0, None, ""]}, [], {"a": {"b": [1, 2]}}],
        "getValsFromKey": [{"name": {"name": "inner"}}, {"a": [{"name": 0}, {"name": False}]}, {},
                           {"items": [[{"name": "inner"}]]}],
        "checkIfValidHelm": [("helm/chart/values.yaml", True), ("pod.yaml", False), ("values.yaml", False)],
        "count_initial_comment_line": [("# first\n# second\nkind: Pod\n", 2), ("\n---\n# note\nkind: Pod\n", 3), ("\nkind: Pod\n", 0)],
        "find_json_path_keys": [({None: 1, 1.25: "value"}, "nonstring"),
                                ({"a": {"name": 1}, "b": {"name": 2}}, "repeated"),
                                ({"new": 1}, "fresh_document"),
                                ({"app.kubernetes.io/name": "value"}, "ordinary")],
        "update_json_paths": [["[0].a", "[17].b", "[2]", ".c"], [], ["/\u005b3].a", "prefix[1].b"]],
        "getSingleDict4MultiDocs": [[[]], [{1: "first"}, {1: "second"}], [None, {"a": 1}, {"a": 2}]],
    }
    return cases[name]


def random_case(name, rng):
    if name == "checkIfWeirdYAML":
        bad = rng.choice([True, False])
        prefix = "root/" + "".join(rng.choices("abcdef012345", k=rng.randrange(20))) + "/"
        return prefix + (rng.choice([".github/ci.yaml", ".travis.yml", "github/workflows/a.yml"]) if bad else "pod.yaml"), bad
    if name == "keyMiner":
        value, route = "needle", ["needle"]
        for depth in range(rng.randrange(1, 6)):
            if rng.choice([True, False]):
                key = "branch" + str(depth)
                value, route = {"other": -1, key: value}, [key] + route
            else:
                value, route = [None, value], ["1"] + route
        return (value, "needle", route) if rng.random() < 0.8 else (value, "absent", None)
    if name in ("getKeyRecursively", "getValuesRecursively", "getValsFromKey"):
        return {"a": random_tree(rng), "b": random_tree(rng), "name": random_tree(rng)}
    if name == "checkIfValidHelm":
        keyword = rng.choice(["helm", "chart", "services", "k8s-ingress", "deploy", "configuration", "plain"])
        has_values = rng.choice([True, False])
        return f"root/{keyword}/{rng.randint(0, 999)}/" + ("values.yaml" if has_values else "pod.yaml"), has_values and keyword != "plain"
    if name == "count_initial_comment_line":
        prefix = [rng.choice(["", "---"]) for _ in range(rng.randrange(4))]
        comments = ["# comment " + str(i) for i in range(rng.randrange(5))]
        return "\n".join(prefix + comments + ["kind: Pod", ""]), len(prefix) + len(comments) if comments else 0
    if name == "find_json_path_keys":
        tree = {"a": random_tree(rng), "b": random_tree(rng)}
        return tree, rng.choice(["ordinary", "fresh_document"])
    if name == "update_json_paths":
        return [rng.choice([f"[{rng.randrange(1000)}].field{index}", f".field{index}", "", f"[{index}]"])
                for index in range(rng.randrange(10))]
    if name == "getSingleDict4MultiDocs":
        key = rng.choice(["name", "kind", 7, 0])
        return [rng.choice([None, [], {key: index}, [{key: index}]]) for index in range(rng.randrange(8))]
    raise AssertionError(name)


def evaluate(module, name, data, temp_path):
    """Return a semantic oracle and actual result; any thrown exception fails."""
    function = getattr(module, name)
    if name in ("checkIfWeirdYAML", "checkIfValidHelm"):
        path, expected = data
        return expected, function(path), "PATH-CLASSIFICATION"
    if name == "keyMiner":
        tree, value, expected = data
        return expected, function(tree, value), "KEY-SEARCH"
    if name == "getKeyRecursively":
        expected, actual = key_depths(data), []
        function(data, actual)
        return expected, actual, "B001"
    if name == "getValuesRecursively":
        return leaves(data), list(function(data)), "VALUE-TRAVERSAL"
    if name == "getValsFromKey":
        expected, actual = all_named_values(data, "name"), []
        function(data, "name", actual)
        return expected, actual, "B002"
    if name == "count_initial_comment_line":
        text, expected = data
        temp_path.write_text(text, encoding="utf-8")
        return expected, function(str(temp_path)), "COMMENT-COUNT"
    if name == "find_json_path_keys":
        tree, variant = data
        module.key_jsonpath_mapping.clear()
        if variant == "fresh_document":
            function({"previous_document_only": 1})
        expected = path_oracle(tree)
        paths = function(tree)
        actual = {"paths": paths, "mapping": deepcopy(module.key_jsonpath_mapping)}
        return expected, actual, {"nonstring": "B003", "fresh_document": "B005"}.get(variant, "B004")
    if name == "update_json_paths":
        expected = []
        for path in data:
            candidate = path[1:] if path.startswith("/") else path
            if candidate.startswith("[") and "]" in candidate and candidate[1:candidate.index("]")].isdigit():
                path = candidate[candidate.index("]") + 1:]
            if path:
                expected.append(path)
        return expected, function(data), "PATH-NORMALIZATION"
    if name == "getSingleDict4MultiDocs":
        actual = function(data)
        return document_values(data), sorted(map(repr, actual.values())), "DOCUMENT-MERGE"
    raise AssertionError(name)


def failure_id(name, data, fallback):
    if name == "getSingleDict4MultiDocs":
        if any(isinstance(item, list) and not item for item in data):
            return "B006"
        return "B007"
    if name == "find_json_path_keys":
        return {"nonstring": "B003", "fresh_document": "B005"}.get(data[1], "B004")
    return {"getKeyRecursively": "B001", "getValsFromKey": "B002"}.get(name, fallback)


def run(seed, iterations, baseline=False):
    source = ROOT / "baseline" / "parser.py" if baseline else ROOT / "parser.py"
    spec = importlib.util.spec_from_file_location("sqa_fuzz_parser", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    started = time.perf_counter()
    report = {
        "schema_version": 1,
        "mode": "baseline" if baseline else "current",
        "seed": seed,
        "iterations_per_target": iterations,
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "input_domain": "Bounded, acyclic synthetic YAML-like objects and local temporary text files",
        "targets": [], "failures": [],
    }
    groups = {}
    with tempfile.TemporaryDirectory(prefix="slikube-fuzz-") as temporary:
        path = Path(temporary) / "comments.yaml"
        for target_index, name in enumerate(TARGETS):
            rng = random.Random(seed + target_index * 1000003)
            cases = [("regression", item) for item in deterministic_cases(name)]
            cases.extend(("generated", random_case(name, rng)) for _ in range(iterations))
            counts = Counter()
            for index, (origin, data) in enumerate(cases):
                expected = actual = None
                error_type = error_message = None
                bug_id = failure_id(name, data, "UNEXPECTED-EXCEPTION")
                try:
                    expected, actual, oracle = evaluate(module, name, deepcopy(data), path)
                    failed = actual != expected
                    bug_id = failure_id(name, data, oracle)
                except Exception as error:
                    failed = True
                    error_type, error_message = type(error).__name__, str(error)
                    if name == "find_json_path_keys":
                        expected = path_oracle(data[0])
                    elif name == "getSingleDict4MultiDocs":
                        expected = document_values(data)
                        bug_id = {"IndexError": "B006", "TypeError": "B007"}.get(error_type, "UNEXPECTED-EXCEPTION")
                counts["failed" if failed else "passed"] += 1
                if failed:
                    key = (name, bug_id)
                    if key not in groups:
                        groups[key] = {
                            "bug_id": bug_id, "target": name, "occurrences": 0,
                            "case_index": index, "source": origin,
                            "input_repr": repr(data), "expected_repr": repr(expected),
                            "actual_repr": repr(actual), "error_type": error_type,
                            "error_message": error_message,
                            "reproduce": (
                                f"python fuzz.py {'--baseline ' if baseline else ''}--seed {seed} --iterations {iterations} "
                                f"--output evidence/reproduced-{'baseline' if baseline else 'current'}.json"
                            ),
                        }
                    groups[key]["occurrences"] += 1
            report["targets"].append({
                "name": name, "cases": len(cases), "passed": counts["passed"],
                "failed": counts["failed"],
                "failure_groups": [bug for target, bug in groups if target == name],
            })
    report["failures"] = list(groups.values())
    report["totals"] = {
        "targets": len(TARGETS),
        "cases": sum(target["cases"] for target in report["targets"]),
        "passed": sum(target["passed"] for target in report["targets"]),
        "failed": sum(target["failed"] for target in report["targets"]),
        "failure_groups": len(groups),
    }
    report["duration_seconds"] = round(time.perf_counter() - started, 6)
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--seed", type=int, default=5710)
    cli.add_argument("--iterations", type=int, default=100, help="Generated cases per target, in addition to regression seeds")
    cli.add_argument("--output", type=Path, help="Defaults to evidence/fuzz-baseline.json in baseline mode, otherwise evidence/fuzz-fixed.json")
    cli.add_argument("--baseline", action="store_true", help="Exercise the preserved original parser; confirmed bugs cause exit status 1")
    args = cli.parse_args()
    if not 0 <= args.iterations <= 10000:
        cli.error("--iterations must be between 0 and 10000")
    if args.output is None:
        args.output = ROOT / "evidence" / ("fuzz-baseline.json" if args.baseline else "fuzz-fixed.json")
    report = run(args.seed, args.iterations, args.baseline)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"Mode: {report['mode']} | Seed: {args.seed} | Targets: {len(TARGETS)}")
    for target in report["targets"]:
        print(f"{target['name']}: {target['passed']}/{target['cases']} passed; {target['failed']} failed")
    totals = report["totals"]
    print(f"TOTAL: {totals['passed']}/{totals['cases']} passed; {totals['failed']} failed; {totals['failure_groups']} failure groups")
    print(f"JSON evidence: {args.output}")
    return 1 if totals["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
