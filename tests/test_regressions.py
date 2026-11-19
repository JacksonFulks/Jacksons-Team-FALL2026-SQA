"""Minimal regression cases observed against the supplied parser, B001-B007."""

import unittest

import parser


class ParserRegressions(unittest.TestCase):
    def setUp(self):
        parser.key_jsonpath_mapping.clear()

    def test_b001_nested_sibling_keeps_original_depth(self):
        keys = []
        parser.getKeyRecursively({"a": {"leaf": 1}, "b": 2}, keys)
        self.assertEqual(keys, [("a", 0), ("leaf", 1), ("b", 0)])

    def test_b001_list_elements_are_siblings(self):
        keys = []
        parser.getKeyRecursively({"a": [{"x": 1}, {"y": 2}]}, keys)
        self.assertEqual(keys, [("a", 0), ("x", 1), ("a", 0), ("y", 1)])

    def test_b002_all_nested_values_for_same_key_are_found(self):
        values = []
        parser.getValsFromKey({"name": {"name": "inner"}}, "name", values)
        self.assertEqual(values, [{"name": "inner"}, "inner"])

    def test_b002_nested_sequences_are_traversed(self):
        values = []
        parser.getValsFromKey({"items": [[{"name": "inner"}]]}, "name", values)
        self.assertEqual(values, ["inner"])

    def test_b003_unsupported_nonstring_yaml_keys_do_not_crash(self):
        self.assertEqual(parser.find_json_path_keys({None: 1, 1.25: "value", 7: False}), [])

    def test_b004_mapping_keeps_every_repeated_key_occurrence(self):
        parser.find_json_path_keys({"a": {"name": 1}, "b": {"name": 2}})
        self.assertEqual(parser.key_jsonpath_mapping["name"], [".a.name", ".b.name"])

    def test_b005_new_document_does_not_inherit_previous_paths(self):
        parser.find_json_path_keys({"previous_document_only": 1})
        parser.find_json_path_keys({"new": 2})
        self.assertEqual(parser.key_jsonpath_mapping, {"new": [".new"]})

    def test_b006_empty_sequence_document_is_skipped(self):
        self.assertEqual(parser.getSingleDict4MultiDocs([[], {"kind": "Pod"}]), {"kind": "Pod"})

    def test_b007_duplicate_integer_keys_preserve_both_values(self):
        result = parser.getSingleDict4MultiDocs([{1: "first"}, {1: "second"}])
        self.assertEqual(result[1], "first")
        self.assertEqual(sorted(result.values()), ["first", "second"])


if __name__ == "__main__":
    unittest.main()
