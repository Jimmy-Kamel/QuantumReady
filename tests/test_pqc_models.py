
import unittest

from quantumready.pqc.models import (
    AlgorithmFamily,
    CryptographicPrimitive,
    PQCAlgorithm,
    PQCParameterSet,
    StandardisationStatus,
)


class TestPQCParameterSet(unittest.TestCase):

    def test_valid_parameter_set(self):
        parameter_set = PQCParameterSet(
            name="ML-KEM-768",
            security_category=3,
            classical_security_strength_bits=192,
        )

        self.assertEqual(parameter_set.name, "ML-KEM-768")
        self.assertEqual(parameter_set.security_category, 3)

    def test_empty_parameter_set_name(self):
        with self.assertRaises(ValueError):
            PQCParameterSet(
                name="",
                security_category=3,
                classical_security_strength_bits=192,
            )

    def test_invalid_security_category(self):
        with self.assertRaises(ValueError):
            PQCParameterSet(
                name="INVALID",
                security_category=6,
                classical_security_strength_bits=192,
            )

    def test_invalid_security_strength(self):
        with self.assertRaises(ValueError):
            PQCParameterSet(
                name="INVALID",
                security_category=3,
                classical_security_strength_bits=0,
            )


class TestPQCAlgorithm(unittest.TestCase):

    def setUp(self):
        self.parameter_set = PQCParameterSet(
            name="ML-KEM-768",
            security_category=3,
            classical_security_strength_bits=192,
        )

    def test_valid_pqc_algorithm(self):
        algorithm = PQCAlgorithm(
            name="ML-KEM",
            standard="FIPS 203",
            family=AlgorithmFamily.LATTICE_BASED,
            primitive=CryptographicPrimitive.KEM,
            intended_use="Key establishment",
            parameter_sets=(self.parameter_set,),
            standardisation_status=StandardisationStatus.FINAL,
            official_reference=(
                "https://csrc.nist.gov/pubs/fips/203/final"
            ),
        )

        self.assertEqual(algorithm.name, "ML-KEM")
        self.assertEqual(algorithm.standard, "FIPS 203")
        self.assertEqual(
            algorithm.primitive,
            CryptographicPrimitive.KEM,
        )

    def test_empty_algorithm_name(self):
        with self.assertRaises(ValueError):
            PQCAlgorithm(
                name="",
                standard="FIPS 203",
                family=AlgorithmFamily.LATTICE_BASED,
                primitive=CryptographicPrimitive.KEM,
                intended_use="Key establishment",
                parameter_sets=(self.parameter_set,),
                standardisation_status=StandardisationStatus.FINAL,
                official_reference="https://example.com",
            )

    def test_empty_parameter_sets(self):
        with self.assertRaises(ValueError):
            PQCAlgorithm(
                name="ML-KEM",
                standard="FIPS 203",
                family=AlgorithmFamily.LATTICE_BASED,
                primitive=CryptographicPrimitive.KEM,
                intended_use="Key establishment",
                parameter_sets=(),
                standardisation_status=StandardisationStatus.FINAL,
                official_reference="https://example.com",
            )

    def test_duplicate_parameter_set_names(self):
        duplicate_sets = (
            self.parameter_set,
            self.parameter_set,
        )

        with self.assertRaises(ValueError):
            PQCAlgorithm(
                name="ML-KEM",
                standard="FIPS 203",
                family=AlgorithmFamily.LATTICE_BASED,
                primitive=CryptographicPrimitive.KEM,
                intended_use="Key establishment",
                parameter_sets=duplicate_sets,
                standardisation_status=StandardisationStatus.FINAL,
                official_reference="https://example.com",
            )

    def test_algorithm_is_immutable(self):
        algorithm = PQCAlgorithm(
            name="ML-KEM",
            standard="FIPS 203",
            family=AlgorithmFamily.LATTICE_BASED,
            primitive=CryptographicPrimitive.KEM,
            intended_use="Key establishment",
            parameter_sets=(self.parameter_set,),
            standardisation_status=StandardisationStatus.FINAL,
            official_reference="https://example.com",
        )

        with self.assertRaises(AttributeError):
            algorithm.name = "CHANGED"


if __name__ == "__main__":
    unittest.main()
