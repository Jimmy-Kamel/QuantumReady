
import unittest

from quantumready.pqc.models import (
    AlgorithmFamily,
    CryptographicPrimitive,
    StandardisationStatus,
)
from quantumready.pqc.registry import (
    ML_DSA,
    ML_KEM,
    PQC_REGISTRY,
    SLH_DSA,
    get_pqc_algorithm,
    get_pqc_parameter_set,
    list_pqc_algorithms,
)


class TestPQCRegistry(unittest.TestCase):

    def test_registry_contains_three_algorithms(self):
        self.assertEqual(len(PQC_REGISTRY), 3)

    def test_registry_contains_all_nist_algorithms(self):
        names = {
            algorithm.name
            for algorithm in list_pqc_algorithms()
        }

        self.assertEqual(
            names,
            {"ML-KEM", "ML-DSA", "SLH-DSA"},
        )

    def test_ml_kem_configuration(self):
        self.assertEqual(ML_KEM.standard, "FIPS 203")
        self.assertEqual(
            ML_KEM.primitive,
            CryptographicPrimitive.KEM,
        )
        self.assertEqual(
            ML_KEM.family,
            AlgorithmFamily.LATTICE_BASED,
        )
        self.assertEqual(len(ML_KEM.parameter_sets), 3)

    def test_ml_dsa_configuration(self):
        self.assertEqual(ML_DSA.standard, "FIPS 204")
        self.assertEqual(
            ML_DSA.primitive,
            CryptographicPrimitive.DIGITAL_SIGNATURE,
        )
        self.assertEqual(
            ML_DSA.family,
            AlgorithmFamily.LATTICE_BASED,
        )
        self.assertEqual(len(ML_DSA.parameter_sets), 3)

    def test_slh_dsa_configuration(self):
        self.assertEqual(SLH_DSA.standard, "FIPS 205")
        self.assertEqual(
            SLH_DSA.primitive,
            CryptographicPrimitive.DIGITAL_SIGNATURE,
        )
        self.assertEqual(
            SLH_DSA.family,
            AlgorithmFamily.HASH_BASED,
        )
        self.assertEqual(len(SLH_DSA.parameter_sets), 12)

    def test_all_algorithms_are_final(self):
        for algorithm in PQC_REGISTRY:
            self.assertEqual(
                algorithm.standardisation_status,
                StandardisationStatus.FINAL,
            )

    def test_all_parameter_set_names_are_unique(self):
        for algorithm in PQC_REGISTRY:
            names = [
                parameter_set.name
                for parameter_set in algorithm.parameter_sets
            ]

            self.assertEqual(len(names), len(set(names)))

    def test_get_algorithm_by_name(self):
        algorithm = get_pqc_algorithm("ML-KEM")
        self.assertEqual(algorithm, ML_KEM)

    def test_lookup_is_case_insensitive(self):
        algorithm = get_pqc_algorithm("ml-kem")
        self.assertEqual(algorithm, ML_KEM)

    def test_algorithm_lookup_ignores_surrounding_whitespace(self):
        algorithm = get_pqc_algorithm("  ML-KEM  ")
        self.assertEqual(algorithm, ML_KEM)

    def test_unknown_algorithm_raises_key_error(self):
        with self.assertRaises(KeyError):
            get_pqc_algorithm("UNKNOWN")

    def test_algorithm_lookup_rejects_non_string(self):
        with self.assertRaises(TypeError):
            get_pqc_algorithm(None)

    def test_algorithm_lookup_rejects_empty_name(self):
        with self.assertRaises(ValueError):
            get_pqc_algorithm("   ")

    def test_get_parameter_set_by_name(self):
        parameter_set = get_pqc_parameter_set(
            "ML-KEM",
            "ML-KEM-768",
        )

        self.assertEqual(parameter_set.name, "ML-KEM-768")
        self.assertEqual(parameter_set.security_category, 3)
        self.assertEqual(
            parameter_set.classical_security_strength_bits,
            192,
        )

    def test_parameter_set_lookup_is_case_insensitive(self):
        parameter_set = get_pqc_parameter_set(
            "ml-kem",
            "ml-kem-768",
        )

        self.assertEqual(parameter_set.name, "ML-KEM-768")

    def test_parameter_set_lookup_ignores_whitespace(self):
        parameter_set = get_pqc_parameter_set(
            " ML-KEM ",
            " ML-KEM-768 ",
        )

        self.assertEqual(parameter_set.name, "ML-KEM-768")

    def test_unknown_parameter_set_raises_key_error(self):
        with self.assertRaises(KeyError):
            get_pqc_parameter_set(
                "ML-KEM",
                "UNKNOWN",
            )

    def test_parameter_set_must_belong_to_selected_algorithm(self):
        with self.assertRaises(KeyError):
            get_pqc_parameter_set(
                "ML-KEM",
                "ML-DSA-65",
            )

    def test_parameter_set_lookup_rejects_non_string(self):
        with self.assertRaises(TypeError):
            get_pqc_parameter_set(
                "ML-KEM",
                None,
            )

    def test_parameter_set_lookup_rejects_empty_name(self):
        with self.assertRaises(ValueError):
            get_pqc_parameter_set(
                "ML-KEM",
                "   ",
            )


if __name__ == "__main__":
    unittest.main()
