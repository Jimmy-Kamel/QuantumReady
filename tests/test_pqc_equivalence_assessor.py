import pytest

from quantumready.pqc.equivalence_assessor import (
    assess_migration_compatibility,
)
from quantumready.pqc.equivalence_models import (
    EquivalenceCheckStatus,
    EquivalenceStatus,
)
from quantumready.pqc.mapping_models import CryptographicPurpose


def test_rsa_to_ml_kem_is_partially_compatible():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.classical_algorithm == "RSA"
    assert result.pqc_algorithm == "ML-KEM"
    assert result.status == EquivalenceStatus.PARTIALLY_COMPATIBLE

    assert result.checks[0].status == EquivalenceCheckStatus.PASSED
    assert result.checks[1].status == EquivalenceCheckStatus.PASSED


def test_rsa_to_ml_kem_parameter_set_is_supported():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM-768",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.pqc_algorithm == "ML-KEM-768"
    assert result.status == EquivalenceStatus.PARTIALLY_COMPATIBLE


def test_rsa_to_ml_dsa_signature_is_partially_compatible():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-DSA-65",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
    )

    assert result.pqc_algorithm == "ML-DSA-65"
    assert result.status == EquivalenceStatus.PARTIALLY_COMPATIBLE

    assert result.checks[0].status == EquivalenceCheckStatus.PASSED
    assert result.checks[1].status == EquivalenceCheckStatus.PASSED


def test_rsa_to_slh_dsa_signature_is_partially_compatible():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="SLH-DSA",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
    )

    assert result.status == EquivalenceStatus.PARTIALLY_COMPATIBLE
    assert result.checks[0].status == EquivalenceCheckStatus.PASSED
    assert result.checks[1].status == EquivalenceCheckStatus.PASSED


def test_wrong_pqc_algorithm_is_incompatible():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-DSA",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.status == EquivalenceStatus.INCOMPATIBLE
    assert result.checks[0].status == EquivalenceCheckStatus.FAILED
    assert result.checks[1].status == EquivalenceCheckStatus.FAILED


def test_wrong_primitive_is_incompatible():
    result = assess_migration_compatibility(
        classical_algorithm="ECDSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
    )

    assert result.status == EquivalenceStatus.INCOMPATIBLE
    assert result.checks[0].status == EquivalenceCheckStatus.FAILED
    assert result.checks[1].status == EquivalenceCheckStatus.FAILED


def test_unknown_purpose_requires_context():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.UNKNOWN,
    )

    assert result.status == EquivalenceStatus.CONTEXT_REQUIRED

    assert all(
        check.status == EquivalenceCheckStatus.CONTEXT_REQUIRED
        for check in result.checks
    )


def test_aes_symmetric_encryption_has_no_direct_pqc_mapping():
    result = assess_migration_compatibility(
        classical_algorithm="AES",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.SYMMETRIC_ENCRYPTION,
    )

    assert result.status == EquivalenceStatus.INCOMPATIBLE
    assert result.checks[0].status == EquivalenceCheckStatus.FAILED
    assert result.checks[1].status == EquivalenceCheckStatus.CONTEXT_REQUIRED


def test_unknown_classical_algorithm_is_not_automatically_compatible():
    result = assess_migration_compatibility(
        classical_algorithm="UNKNOWN-ALGORITHM",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.status == EquivalenceStatus.INCOMPATIBLE
    assert result.checks[0].status == EquivalenceCheckStatus.FAILED


def test_algorithm_names_are_case_insensitive():
    result = assess_migration_compatibility(
        classical_algorithm="rsa",
        pqc_algorithm="ml-kem-768",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.classical_algorithm == "RSA"
    assert result.pqc_algorithm == "ML-KEM-768"
    assert result.status == EquivalenceStatus.PARTIALLY_COMPATIBLE


def test_unregistered_pqc_algorithm_is_rejected():
    with pytest.raises(KeyError):
        assess_migration_compatibility(
            classical_algorithm="RSA",
            pqc_algorithm="UNKNOWN-PQC",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        )


def test_empty_pqc_algorithm_is_rejected():
    with pytest.raises(ValueError):
        assess_migration_compatibility(
            classical_algorithm="RSA",
            pqc_algorithm=" ",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        )


def test_security_interface_and_migration_checks_require_context():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert result.checks[2].check_name == "Security Requirements"
    assert result.checks[3].check_name == "Interface Compatibility"
    assert result.checks[4].check_name == "Migration Constraints"

    assert all(
        check.status == EquivalenceCheckStatus.CONTEXT_REQUIRED
        for check in result.checks[2:]
    )

    assert len(result.limitations) == 3


def test_all_check_names_are_unique():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    names = [check.check_name for check in result.checks]

    assert len(names) == len(set(names))


def test_result_contains_five_checks():
    result = assess_migration_compatibility(
        classical_algorithm="RSA",
        pqc_algorithm="ML-KEM",
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
    )

    assert len(result.checks) == 5