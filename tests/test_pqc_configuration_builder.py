import unittest

from quantumready.pqc.backend import UnsupportedMechanismError
from quantumready.pqc.configuration_builder import (
    build_pqc_migration_configuration,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose


class FakeBackend:

    def __init__(
        self,
        kem_mechanisms=(),
        signature_mechanisms=(),
    ):
        self.kem_mechanisms = tuple(kem_mechanisms)
        self.signature_mechanisms = tuple(signature_mechanisms)

    def get_enabled_kem_mechanisms(self):
        return self.kem_mechanisms

    def get_enabled_signature_mechanisms(self):
        return self.signature_mechanisms


class TestPQCMigrationConfigurationBuilder(unittest.TestCase):

    def test_builds_valid_ml_kem_configuration(self):
        backend = FakeBackend(
            kem_mechanisms=["ML-KEM-768"],
        )

        result = build_pqc_migration_configuration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            backend=backend,
        )

        self.assertIsInstance(
            result,
            PQCMigrationConfiguration,
        )
        self.assertEqual(result.classical_algorithm, "RSA")
        self.assertEqual(result.pqc_algorithm, "ML-KEM")
        self.assertEqual(result.parameter_set, "ML-KEM-768")
        self.assertEqual(
            result.resolution.oqs_mechanism_name,
            "ML-KEM-768",
        )

    def test_builds_valid_ml_dsa_configuration(self):
        backend = FakeBackend(
            signature_mechanisms=["ML-DSA-65"],
        )

        result = build_pqc_migration_configuration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
            pqc_algorithm="ML-DSA",
            parameter_set="ML-DSA-65",
            backend=backend,
        )

        self.assertEqual(result.classical_algorithm, "RSA")
        self.assertEqual(result.pqc_algorithm, "ML-DSA")
        self.assertEqual(result.parameter_set, "ML-DSA-65")
        self.assertEqual(
            result.resolution.oqs_mechanism_name,
            "ML-DSA-65",
        )

    def test_rejects_classical_algorithm_without_direct_mapping(self):
        with self.assertRaises(ValueError):
            build_pqc_migration_configuration(
                classical_algorithm="AES",
                purpose=CryptographicPurpose.SYMMETRIC_ENCRYPTION,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
            )

    def test_rejects_unrecommended_pqc_algorithm(self):
        with self.assertRaises(ValueError):
            build_pqc_migration_configuration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-DSA",
                parameter_set="ML-DSA-65",
            )

    def test_rejects_unknown_parameter_set(self):
        backend = FakeBackend(
            kem_mechanisms=["ML-KEM-768"],
        )

        with self.assertRaises(KeyError):
            build_pqc_migration_configuration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-999",
                backend=backend,
            )

    def test_rejects_disabled_backend_mechanism(self):
        backend = FakeBackend()

        with self.assertRaises(UnsupportedMechanismError):
            build_pqc_migration_configuration(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                pqc_algorithm="ML-KEM",
                parameter_set="ML-KEM-768",
                backend=backend,
            )


if __name__ == "__main__":
    unittest.main()