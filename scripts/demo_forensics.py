"""Exercise each instrumented method, including one controlled file error."""
import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import parser


def main():
    tree = {"metadata": {"name": "synthetic-demo"}, "items": [1, 2]}
    parser.checkIfWeirdYAML(".github/workflows/build.yaml")
    parser.keyMiner(tree, "synthetic-demo")
    parser.getKeyRecursively(tree, [])
    list(parser.getValuesRecursively(tree))
    parser.getValsFromKey(tree, "name", [])
    parser.checkIfValidHelm("charts/demo/values.yaml")
    parser.find_json_path_keys(tree)
    parser.update_json_paths(["[0].metadata.name", "[1].kind"])
    parser.getSingleDict4MultiDocs([{"kind": "Pod"}, {"kind": "Service"}])
    with tempfile.TemporaryDirectory(prefix="sqa-demo-") as directory:
        sample = Path(directory) / "sample.yaml"
        sample.write_text("# synthetic fixture\nkind: Pod\n", encoding="utf-8")
        parser.count_initial_comment_line(sample)
        try:
            parser.count_initial_comment_line(Path(directory) / "missing.yaml")
        except FileNotFoundError:
            print("Expected FileNotFoundError recorded without leaking the path.")
    print("Completed all 10 forensic targets and one controlled error.")


if __name__ == "__main__":
    main()
