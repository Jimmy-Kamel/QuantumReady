
import pytest

pytest.importorskip("oqs")

from quantumready.pqc.backend import OQSBackend
from quantumready.pqc.configuration_builder import (
    build_pqc_migration_configuration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.migration_tester import PQCMigrationTester


def test_real_ml_kem_migration():
    backend = OQSBackend()

    configuration = build_pqc_migration_configuration(
        classical_algorithm="RSA",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        pqc_algorithm="ML-KEM",
        parameter_set="ML-KEM-768",
        backend=backend,
    )

    tester = PQCMigrationTester(backend=backend)
    result = tester.run(configuration)

    assert result.passed is True
    assert len(result.checks) == 4
    assert all(check.passed for check in result.checks)

    assert [check.check_name for check in result.checks] == [
        "Key Generation",
        "Encapsulation",
        "Decapsulation",
        "Shared Secret Match",
    ]


def test_real_ml_dsa_migration():
    backend = OQSBackend()

    configuration = build_pqc_migration_configuration(
        classical_algorithm="RSA",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
        pqc_algorithm="ML-DSA",
        parameter_set="ML-DSA-65",
        backend=backend,
    )

    tester = PQCMigrationTester(backend=backend)
    result = tester.run(configuration)

    assert result.passed is True
    assert len(result.checks) == 4
    assert all(check.passed for check in result.checks)

    assert [check.check_name for check in result.checks] == [
        "Key Generation",
        "Signing",
        "Valid Signature Verification",
        "Modified Message Rejection",
    ]
