import unittest
from dataclasses import FrozenInstanceError

from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


class TestPQCMigrationConfiguration(unittest.TestCase):

    def setUp(self):
        self.resolution = PQCResolution(
            algorithm_name="ML-KEM",
            parameter_set_name="ML-KEM-768",
            oqs_mechanism_name="ML-KEM-768",
            security_category=3,
        )

        self.configuration = PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            resolution=self.resolution,
        )

    def test_creates_valid_configuration(self):
        self.assertEqual(
            self.configuration.classical_algorithm,
            "RSA",
        )
        self.assertEqual(
            self.configuration.purpose,
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )
        self.assertEqual(
            self.configuration.pqc_algorithm,
            "ML-KEM",
        )
        self.assertEqual(
            self.configuration.parameter_set,
            "ML-KEM-768",
        )
        self.assertEqual(
            self.configuration.resolution,
            self.resolution,
        )

    def test_stores_oqs_mechanism_name(self):
        self.assertEqual(
            self.configuration.resolution.oqs_mechanism_name,
            "ML-KEM-768",
        )

    def test_stores_security_category(self):
        self.assertEqual(
            self.configuration.resolution.security_category,
            3,
        )

    def test_rejects_non_string_classical_algorithm(self):
        with self.assertRaises(TypeError):
            PQCMigrationConfiguration(
                classical_algorithm=123,
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_empty_classical_algorithm(self):
        with self.assertRaises(ValueError):
            PQCMigrationConfiguration(
                classical_algorithm=" ",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_invalid_purpose(self):
        with self.assertRaises(TypeError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose="key_establishment",
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_non_string_pqc_algorithm(self):
        with self.assertRaises(TypeError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm=123,
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_empty_pqc_algorithm(self):
        with self.assertRaises(ValueError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm=" ",
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_non_string_parameter_set(self):
        with self.assertRaises(TypeError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set=768,
                resolution=self.resolution,
            )

    def test_rejects_empty_parameter_set(self):
        with self.assertRaises(ValueError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set=" ",
                resolution=self.resolution,
            )

    def test_rejects_invalid_resolution_type(self):
        with self.assertRaises(TypeError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                resolution="ML-KEM-768",
            )

    def test_rejects_mismatched_resolved_algorithm(self):
        with self.assertRaises(ValueError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-DSA",
                parameter_set="ML-KEM-768",
                resolution=self.resolution,
            )

    def test_rejects_mismatched_resolved_parameter_set(self):
        with self.assertRaises(ValueError):
            PQCMigrationConfiguration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-512",
                resolution=self.resolution,
            )

    def test_configuration_is_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            self.configuration.classical_algorithm = "ECC"


if __name__ == "__main__":
    unittest.main()