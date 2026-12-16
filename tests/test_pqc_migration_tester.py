
import pytest

from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.migration_tester import (
    PQCMigrationTester,
    run_pqc_migration_test,
)
from quantumready.pqc.resolution_models import PQCResolution


TEST_MESSAGE = b"QuantumReady PQC migration functional test message."
MODIFIED_MESSAGE = b"Modified QuantumReady PQC migration test message."


class MockKEMBackend:
    """Mock backend for KEM migration tests."""

    def __init__(self, matching_secrets=True):
        self.matching_secrets = matching_secrets

    def generate_kem_keypair(self, algorithm_name):
        return b"public-key", b"secret-key"

    def encapsulate(self, algorithm_name, public_key):
        return b"ciphertext", b"shared-secret"

    def decapsulate(self, algorithm_name, secret_key, ciphertext):
        if self.matching_secrets:
            return b"shared-secret"

        return b"different-secret"


class MockSignatureBackend:
    """Mock backend for digital signature migration tests."""

    def generate_signature_keypair(self, algorithm_name):
        return b"public-key", b"secret-key"

    def sign(self, algorithm_name, secret_key, message):
        return b"signature"

    def verify(self, algorithm_name, public_key, message, signature):
        return message == TEST_MESSAGE


def create_kem_configuration():
    resolution = PQCResolution(
        algorithm_name="ML-KEM",
        parameter_set_name="ML-KEM-768",
        oqs_mechanism_name="ML-KEM-768",
        security_category=3,
    )

    return PQCMigrationConfiguration(
        classical_algorithm="RSA",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        pqc_algorithm="ML-KEM",
        parameter_set="ML-KEM-768",
        resolution=resolution,
    )


def create_signature_configuration():
    resolution = PQCResolution(
        algorithm_name="ML-DSA",
        parameter_set_name="ML-DSA-65",
        oqs_mechanism_name="ML-DSA-65",
        security_category=3,
    )

    return PQCMigrationConfiguration(
        classical_algorithm="RSA",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
        pqc_algorithm="ML-DSA",
        parameter_set="ML-DSA-65",
        resolution=resolution,
    )


# KEM migration tests

def test_kem_migration_test_passes():
    tester = PQCMigrationTester(backend=MockKEMBackend())

    result = tester.run(create_kem_configuration())

    assert result.passed is True
    assert len(result.checks) == 4
    assert all(check.passed for check in result.checks)


def test_kem_migration_test_detects_shared_secret_mismatch():
    tester = PQCMigrationTester(
        backend=MockKEMBackend(matching_secrets=False)
    )

    result = tester.run(create_kem_configuration())

    assert result.passed is False
    assert result.checks[-1].check_name == "Shared Secret Match"
    assert result.checks[-1].passed is False


def test_kem_key_generation_failure():
    class FailingKEMBackend(MockKEMBackend):
        def generate_kem_keypair(self, algorithm_name):
            raise RuntimeError("Key generation failed")

    tester = PQCMigrationTester(backend=FailingKEMBackend())

    result = tester.run(create_kem_configuration())

    assert result.passed is False
    assert result.checks[0].check_name == "Key Generation"
    assert result.checks[0].passed is False


def test_kem_encapsulation_failure():
    class FailingEncapsulationBackend(MockKEMBackend):
        def encapsulate(self, algorithm_name, public_key):
            raise RuntimeError("Encapsulation failed")

    tester = PQCMigrationTester(backend=FailingEncapsulationBackend())

    result = tester.run(create_kem_configuration())

    assert result.passed is False
    assert result.checks[-1].check_name == "Encapsulation"
    assert result.checks[-1].passed is False


def test_kem_decapsulation_failure():
    class FailingDecapsulationBackend(MockKEMBackend):
        def decapsulate(self, algorithm_name, secret_key, ciphertext):
            raise RuntimeError("Decapsulation failed")

    tester = PQCMigrationTester(backend=FailingDecapsulationBackend())

    result = tester.run(create_kem_configuration())

    assert result.passed is False
    assert result.checks[-1].check_name == "Decapsulation"
    assert result.checks[-1].passed is False


# Digital signature migration tests

def test_signature_migration_test_passes():
    tester = PQCMigrationTester(backend=MockSignatureBackend())

    result = tester.run(create_signature_configuration())

    assert result.passed is True
    assert len(result.checks) == 4
    assert all(check.passed for check in result.checks)


def test_signature_migration_test_rejects_modified_message():
    class UnsafeSignatureBackend(MockSignatureBackend):
        def verify(self, algorithm_name, public_key, message, signature):
            return True

    tester = PQCMigrationTester(backend=UnsafeSignatureBackend())

    result = tester.run(create_signature_configuration())

    assert result.passed is False
    assert result.checks[-1].check_name == "Modified Message Rejection"
    assert result.checks[-1].passed is False


def test_signature_key_generation_failure():
    class FailingSignatureBackend(MockSignatureBackend):
        def generate_signature_keypair(self, algorithm_name):
            raise RuntimeError("Key generation failed")

    tester = PQCMigrationTester(backend=FailingSignatureBackend())

    result = tester.run(create_signature_configuration())

    assert result.passed is False
    assert result.checks[0].check_name == "Key Generation"
    assert result.checks[0].passed is False


def test_signature_signing_failure():
    class FailingSigningBackend(MockSignatureBackend):
        def sign(self, algorithm_name, secret_key, message):
            raise RuntimeError("Signing failed")

    tester = PQCMigrationTester(backend=FailingSigningBackend())

    result = tester.run(create_signature_configuration())

    assert result.passed is False
    assert result.checks[-1].check_name == "Signing"
    assert result.checks[-1].passed is False


def test_signature_verification_failure():
    class FailingVerificationBackend(MockSignatureBackend):
        def verify(self, algorithm_name, public_key, message, signature):
            if message == TEST_MESSAGE:
                raise RuntimeError("Verification failed")

            return False

    tester = PQCMigrationTester(backend=FailingVerificationBackend())

    result = tester.run(create_signature_configuration())

    assert result.passed is False
    assert result.checks[2].check_name == "Valid Signature Verification"
    assert result.checks[2].passed is False


# General migration tester tests

def test_migration_tester_rejects_invalid_configuration():
    tester = PQCMigrationTester(backend=MockKEMBackend())

    with pytest.raises(TypeError):
        tester.run("invalid configuration")


def test_migration_tester_rejects_unsupported_purpose():
    resolution = PQCResolution(
        algorithm_name="ML-KEM",
        parameter_set_name="ML-KEM-768",
        oqs_mechanism_name="ML-KEM-768",
        security_category=3,
    )

    configuration = PQCMigrationConfiguration(
        classical_algorithm="AES",
        purpose=CryptographicPurpose.SYMMETRIC_ENCRYPTION,
        pqc_algorithm="ML-KEM",
        parameter_set="ML-KEM-768",
        resolution=resolution,
    )

    tester = PQCMigrationTester(backend=MockKEMBackend())

    with pytest.raises(ValueError):
        tester.run(configuration)


def test_run_pqc_migration_test_function():
    result = run_pqc_migration_test(
        create_kem_configuration(),
        backend=MockKEMBackend(),
    )

    assert result.passed is True
    assert len(result.checks) == 4
