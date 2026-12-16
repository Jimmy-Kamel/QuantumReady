
from quantumready.pqc.backend import OQSBackend
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.migration_test_models import (
    PQCMigrationCheckResult,
    PQCMigrationTestResult,
)


class PQCMigrationTester:
    """Run functional tests for a PQC migration configuration."""

    TEST_MESSAGE = (
        b"QuantumReady PQC migration functional test message."
    )

    MODIFIED_MESSAGE = (
        b"QuantumReady modified PQC migration test message."
    )

    def __init__(self, backend=None):
        self.backend = backend if backend is not None else OQSBackend()

    def run(self, configuration):
        """Run functional tests for a migration configuration."""

        if not isinstance(
            configuration,
            PQCMigrationConfiguration,
        ):
            raise TypeError(
                "Configuration must be a PQCMigrationConfiguration."
            )

        if configuration.purpose == CryptographicPurpose.KEY_ESTABLISHMENT:
            checks = self._test_kem(configuration)

        elif configuration.purpose == CryptographicPurpose.DIGITAL_SIGNATURE:
            checks = self._test_signature(configuration)

        else:
            raise ValueError(
                "Migration testing supports key establishment "
                "and digital signature configurations only."
            )

        return PQCMigrationTestResult(
            configuration=configuration,
            checks=tuple(checks),
        )

    @staticmethod
    def _create_check(name, passed, success_message, failure_message):
        """Create a migration test check result."""

        return PQCMigrationCheckResult(
            check_name=name,
            passed=passed,
            message=success_message if passed else failure_message,
        )

    def _test_kem(self, configuration):
        """Test KEM key generation, encapsulation and decapsulation."""

        checks = []
        mechanism = configuration.resolution.oqs_mechanism_name

        # 1. Generate a KEM key pair.
        try:
            public_key, secret_key = (
                self.backend.generate_kem_keypair(mechanism)
            )

            checks.append(
                self._create_check(
                    name="Key Generation",
                    passed=True,
                    success_message="KEM key pair generated successfully.",
                    failure_message="KEM key pair generation failed.",
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Key Generation",
                    passed=False,
                    success_message="KEM key pair generated successfully.",
                    failure_message="KEM key pair generation failed.",
                )
            )
            return checks

        # 2. Encapsulate a shared secret.
        try:
            ciphertext, encapsulated_secret = (
                self.backend.encapsulate(
                    mechanism,
                    public_key,
                )
            )

            checks.append(
                self._create_check(
                    name="Encapsulation",
                    passed=True,
                    success_message="KEM encapsulation completed successfully.",
                    failure_message="KEM encapsulation failed.",
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Encapsulation",
                    passed=False,
                    success_message="KEM encapsulation completed successfully.",
                    failure_message="KEM encapsulation failed.",
                )
            )
            return checks

        # 3. Decapsulate the ciphertext.
        try:
            decapsulated_secret = self.backend.decapsulate(
                mechanism,
                secret_key,
                ciphertext,
            )

            checks.append(
                self._create_check(
                    name="Decapsulation",
                    passed=True,
                    success_message="KEM decapsulation completed successfully.",
                    failure_message="KEM decapsulation failed.",
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Decapsulation",
                    passed=False,
                    success_message="KEM decapsulation completed successfully.",
                    failure_message="KEM decapsulation failed.",
                )
            )
            return checks

        # 4. Compare both shared secrets.
        secrets_match = encapsulated_secret == decapsulated_secret

        checks.append(
            self._create_check(
                name="Shared Secret Match",
                passed=secrets_match,
                success_message="Both shared secrets match.",
                failure_message="The shared secrets do not match.",
            )
        )

        return checks

    def _test_signature(self, configuration):
        """Test signature key generation, signing and verification."""

        checks = []
        mechanism = configuration.resolution.oqs_mechanism_name

        # 1. Generate a signature key pair.
        try:
            public_key, secret_key = (
                self.backend.generate_signature_keypair(mechanism)
            )

            checks.append(
                self._create_check(
                    name="Key Generation",
                    passed=True,
                    success_message=(
                        "Signature key pair generated successfully."
                    ),
                    failure_message=(
                        "Signature key pair generation failed."
                    ),
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Key Generation",
                    passed=False,
                    success_message=(
                        "Signature key pair generated successfully."
                    ),
                    failure_message=(
                        "Signature key pair generation failed."
                    ),
                )
            )
            return checks

        # 2. Sign the original message.
        try:
            signature = self.backend.sign(
                mechanism,
                secret_key,
                self.TEST_MESSAGE,
            )

            checks.append(
                self._create_check(
                    name="Signing",
                    passed=True,
                    success_message="Message signed successfully.",
                    failure_message="Message signing failed.",
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Signing",
                    passed=False,
                    success_message="Message signed successfully.",
                    failure_message="Message signing failed.",
                )
            )
            return checks

        # 3. Verify the original message.
        try:
            valid_signature = self.backend.verify(
                mechanism,
                public_key,
                self.TEST_MESSAGE,
                signature,
            )

            checks.append(
                self._create_check(
                    name="Valid Signature Verification",
                    passed=valid_signature is True,
                    success_message=(
                        "The original message signature is valid."
                    ),
                    failure_message=(
                        "The original message signature is invalid."
                    ),
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Valid Signature Verification",
                    passed=False,
                    success_message=(
                        "The original message signature is valid."
                    ),
                    failure_message="Signature verification failed.",
                )
            )

        # 4. Verify that a modified message is rejected.
        try:
            modified_message_result = self.backend.verify(
                mechanism,
                public_key,
                self.MODIFIED_MESSAGE,
                signature,
            )

            modified_message_rejected = (
                modified_message_result is False
            )

            checks.append(
                self._create_check(
                    name="Modified Message Rejection",
                    passed=modified_message_rejected,
                    success_message="The modified message was rejected.",
                    failure_message=(
                        "The modified message was not rejected."
                    ),
                )
            )

        except Exception:
            checks.append(
                self._create_check(
                    name="Modified Message Rejection",
                    passed=False,
                    success_message="The modified message was rejected.",
                    failure_message=(
                        "Modified message rejection test failed."
                    ),
                )
            )

        return checks


def run_pqc_migration_test(configuration, backend=None):
    """Run a functional test for a PQC migration configuration."""

    tester = PQCMigrationTester(backend=backend)

    return tester.run(configuration)
