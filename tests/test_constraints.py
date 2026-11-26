import unittest

from bgptopofuzz.constraints import extract_constraints, parse_prefix_lists
from bgptopofuzz.oracle import evaluate_assignment
from fixture_support import daemon_evidence, materialized, prefix_texts


class ExtractedConstraintTests(unittest.TestCase):
    def setUp(self):
        self.materialized = materialized()
        self.daemon = daemon_evidence(self.materialized)
        self.prefix_texts = prefix_texts()

    def test_daemon_ast_becomes_independent_peer_constraints(self):
        constraints = extract_constraints(self.materialized, self.daemon, self.prefix_texts)
        self.assertEqual(set(constraints["nodes"]), {"X", "N"})
        speaker = constraints["nodes"]["X"]["peers"]["10.0.12.1"]
        self.assertEqual(speaker["remote_as"], 65010)
        denied = evaluate_assignment(speaker["import"], {"prefix": "198.51.100.0/24"})
        allowed = evaluate_assignment(speaker["import"], {"prefix": "203.0.113.0/24"})
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["statement"], "10")
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["statement"], "65535")
        export = constraints["nodes"]["X"]["peers"]["10.0.23.2"]["export"]
        self.assertFalse(evaluate_assignment(export, {"prefix": "192.0.2.0/24"})["allowed"])
        accept_all = constraints["nodes"]["N"]["peers"]["10.0.23.1"]["import"]
        self.assertTrue(evaluate_assignment(accept_all, {"prefix": "203.0.113.0/24"})["allowed"])

    def test_prefix_list_parser_preserves_entries(self):
        parsed = parse_prefix_lists(self.prefix_texts["X"])
        self.assertEqual(parsed["PL_X-import-T_deny-P-IMPORT"],
                         [("permit", "198.51.100.0/24")])
        self.assertEqual(parsed["PL_X-export-N_deny-P-EXPORT"],
                         [("permit", "192.0.2.0/24")])

    def test_non_satisfied_daemon_evidence_is_rejected(self):
        self.daemon["status"] = "INCOMPLETE"
        with self.assertRaisesRegex(ValueError, "not SATISFIED"):
            extract_constraints(self.materialized, self.daemon, self.prefix_texts)


if __name__ == "__main__":
    unittest.main()
