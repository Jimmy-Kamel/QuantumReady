import unittest

import oqs

from quantumready.pqc.oqs_mapping import PQC_TO_OQS_MECHANISM


class TestPQCToOQSMapping(unittest.TestCase):

    def test_all_mapping_entries_are_strings(self):
        for parameter_set, mechanism in PQC_TO_OQS_MECHANISM.items():
            with self.subTest(parameter_set=parameter_set):
                self.assertIsInstance(parameter_set, str)
                self.assertIsInstance(mechanism, str)

    def test_all_parameter_set_names_are_unique(self):
        names = list(PQC_TO_OQS_MECHANISM.keys())
        self.assertEqual(len(names), len(set(names)))

    def test_all_oqs_mechanism_names_are_unique(self):
        names = list(PQC_TO_OQS_MECHANISM.values())
        self.assertEqual(len(names), len(set(names)))

    def test_all_mapped_mechanisms_are_enabled(self):
        enabled_mechanisms = (
            set(oqs.get_enabled_kem_mechanisms())
            | set(oqs.get_enabled_sig_mechanisms())
        )

        for parameter_set, mechanism in PQC_TO_OQS_MECHANISM.items():
            with self.subTest(parameter_set=parameter_set):
                self.assertIn(mechanism, enabled_mechanisms)

    def test_mapping_contains_all_registry_parameter_sets(self):
        from quantumready.pqc.registry import list_pqc_algorithms

        registry_names = {
            parameter_set.name
            for algorithm in list_pqc_algorithms()
            for parameter_set in algorithm.parameter_sets
        }

        self.assertEqual(
            set(PQC_TO_OQS_MECHANISM.keys()),
            registry_names,
        )

    def test_mapping_contains_18_parameter_sets(self):
        self.assertEqual(len(PQC_TO_OQS_MECHANISM), 18)


if __name__ == "__main__":
    unittest.main()