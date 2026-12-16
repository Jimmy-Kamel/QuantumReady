import pytest

from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.migration_test_models import (
    PQCMigrationCheckResult,
    PQCMigrationTestResult,
)


def create_configuration():
    """Create a valid migration configuration for testing."""
    from quantumready.pqc.resolution_models import PQCResolution
    from quantumready.pqc.mapping_models import CryptographicPurpose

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

def test_check_result_accepts_valid_values():
    result = PQCMigrationCheckResult(
        check_name="Key Generation",
        passed=True,
        message="Key pair generated successfully.",
    )

    assert result.check_name == "Key Generation"
    assert result.passed is True


def test_check_result_rejects_non_string_name():
    with pytest.raises(TypeError):
        PQCMigrationCheckResult(
            check_name=123,
            passed=True,
            message="Test message.",
        )


def test_check_result_rejects_empty_name():
    with pytest.raises(ValueError):
        PQCMigrationCheckResult(
            check_name=" ",
            passed=True,
            message="Test message.",
        )


def test_check_result_rejects_non_boolean_passed():
    with pytest.raises(TypeError):
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed="yes",
            message="Test message.",
        )


def test_check_result_rejects_non_string_message():
    with pytest.raises(TypeError):
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed=True,
            message=123,
        )


def test_check_result_rejects_empty_message():
    with pytest.raises(ValueError):
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed=True,
            message=" ",
        )


def test_migration_test_result_accepts_valid_checks():
    configuration = create_configuration()

    checks = (
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed=True,
            message="Key pair generated successfully.",
        ),
        PQCMigrationCheckResult(
            check_name="Encapsulation",
            passed=True,
            message="Encapsulation completed successfully.",
        ),
    )

    result = PQCMigrationTestResult(
        configuration=configuration,
        checks=checks,
    )

    assert result.configuration == configuration
    assert len(result.checks) == 2
    assert result.passed is True


def test_migration_test_result_fails_if_any_check_fails():
    configuration = create_configuration()

    checks = (
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed=True,
            message="Key pair generated successfully.",
        ),
        PQCMigrationCheckResult(
            check_name="Decapsulation",
            passed=False,
            message="Decapsulation failed.",
        ),
    )

    result = PQCMigrationTestResult(
        configuration=configuration,
        checks=checks,
    )

    assert result.passed is False


def test_migration_test_result_rejects_invalid_configuration():
    checks = (
        PQCMigrationCheckResult(
            check_name="Key Generation",
            passed=True,
            message="Key pair generated successfully.",
        ),
    )

    with pytest.raises(TypeError):
        PQCMigrationTestResult(
            configuration="invalid",
            checks=checks,
        )


def test_migration_test_result_rejects_non_tuple_checks():
    with pytest.raises(TypeError):
        PQCMigrationTestResult(
            configuration=create_configuration(),
            checks=[
                PQCMigrationCheckResult(
                    check_name="Key Generation",
                    passed=True,
                    message="Key pair generated successfully.",
                )
            ],
        )


def test_migration_test_result_rejects_empty_checks():
    with pytest.raises(ValueError):
        PQCMigrationTestResult(
            configuration=create_configuration(),
            checks=(),
        )


def test_migration_test_result_rejects_invalid_check_type():
    with pytest.raises(TypeError):
        PQCMigrationTestResult(
            configuration=create_configuration(),
            checks=("invalid",),
        )


def test_migration_test_result_rejects_duplicate_check_names():
    check = PQCMigrationCheckResult(
        check_name="Key Generation",
        passed=True,
        message="Key pair generated successfully.",
    )

    with pytest.raises(ValueError):
        PQCMigrationTestResult(
            configuration=create_configuration(),
            checks=(check, check),
        )