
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

    def test_unknown_algorithm_raises_key_error(self):
        with self.assertRaises(KeyError):
            get_pqc_algorithm("UNKNOWN")


if __name__ == "__main__":
    unittest.main()
