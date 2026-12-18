
import unittest

from quantumready.pqc.benchmark import (
    PQCBenchmarker,
    run_pqc_benchmark,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


class MockKEMBackend:
    def __init__(self, valid_shared_secret=True):
        self.keygen_calls = 0
        self.encapsulation_calls = 0
        self.decapsulation_calls = 0
        self.valid_shared_secret = valid_shared_secret

    def generate_kem_keypair(self, mechanism):
        self.keygen_calls += 1
        return b"public-key", b"secret-key"

    def encapsulate(self, mechanism, public_key):
        self.encapsulation_calls += 1
        return b"ciphertext", b"shared-secret"

    def decapsulate(self, mechanism, secret_key, ciphertext):
        self.decapsulation_calls += 1

        if self.valid_shared_secret:
            return b"shared-secret"

        return b"incorrect-shared-secret"


class MockSignatureBackend:
    def __init__(self, verification_results=None):
        self.keygen_calls = 0
        self.sign_calls = 0
        self.verify_calls = 0
        self.verification_results = verification_results or []

    def generate_signature_keypair(self, mechanism):
        self.keygen_calls += 1
        return b"public-key", b"secret-key"

    def sign(self, mechanism, secret_key, message):
        self.sign_calls += 1
        return b"signature"

    def verify(self, mechanism, public_key, message, signature):
        self.verify_calls += 1

        if self.verification_results:
            return self.verification_results.pop(0)

        return True


class TestPQCBenchmarker(unittest.TestCase):

    def create_configuration(self, purpose):
        is_kem = (
            purpose == CryptographicPurpose.KEY_ESTABLISHMENT
        )

        algorithm = "ML-KEM" if is_kem else "ML-DSA"
        parameter_set = (
            "ML-KEM-768" if is_kem else "ML-DSA-65"
        )

        return PQCMigrationConfiguration(
            classical_algorithm="RSA" if is_kem else "ECDSA",
            purpose=purpose,
            pqc_algorithm=algorithm,
            parameter_set=parameter_set,
            resolution=PQCResolution(
                algorithm_name=algorithm,
                parameter_set_name=parameter_set,
                oqs_mechanism_name=parameter_set,
                security_category=3,
            ),
        )

    def create_kem_configuration(self):
        return self.create_configuration(
            CryptographicPurpose.KEY_ESTABLISHMENT
        )

    def create_signature_configuration(self):
        return self.create_configuration(
            CryptographicPurpose.DIGITAL_SIGNATURE
        )

    # KEM benchmark tests

    def test_kem_benchmark_returns_three_operations(self):
        backend = MockKEMBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        result = benchmarker.run(
            self.create_kem_configuration(),
            iterations=3,
            warmup_iterations=1,
        )

        names = [
            operation.operation_name
            for operation in result.operations
        ]

        self.assertEqual(
            names,
            [
                "Key Generation",
                "Encapsulation",
                "Decapsulation",
            ],
        )

    def test_kem_benchmark_uses_requested_iterations(self):
        backend = MockKEMBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        result = benchmarker.run(
            self.create_kem_configuration(),
            iterations=4,
            warmup_iterations=2,
        )

        for operation in result.operations:
            self.assertEqual(operation.iterations, 4)

    def test_kem_benchmark_includes_warmup_and_preflight_calls(self):
        backend = MockKEMBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        iterations = 4
        warmup_iterations = 2

        benchmarker.run(
            self.create_kem_configuration(),
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

        expected_calls = 1 + warmup_iterations + iterations

        self.assertEqual(
            backend.keygen_calls,
            expected_calls,
        )
        self.assertEqual(
            backend.encapsulation_calls,
            expected_calls,
        )
        self.assertEqual(
            backend.decapsulation_calls,
            expected_calls,
        )

    def test_kem_benchmark_rejects_invalid_shared_secret(self):
        backend = MockKEMBackend(
            valid_shared_secret=False
        )
        benchmarker = PQCBenchmarker(backend=backend)

        with self.assertRaisesRegex(
            RuntimeError,
            "KEM shared secret validation failed",
        ):
            benchmarker.run(
                self.create_kem_configuration(),
                iterations=2,
                warmup_iterations=0,
            )

    # Digital signature benchmark tests

    def test_signature_benchmark_returns_three_operations(self):
        backend = MockSignatureBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        result = benchmarker.run(
            self.create_signature_configuration(),
            iterations=3,
            warmup_iterations=1,
        )

        names = [
            operation.operation_name
            for operation in result.operations
        ]

        self.assertEqual(
            names,
            [
                "Key Generation",
                "Signing",
                "Verification",
            ],
        )

    def test_signature_benchmark_uses_requested_iterations(self):
        backend = MockSignatureBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        result = benchmarker.run(
            self.create_signature_configuration(),
            iterations=4,
            warmup_iterations=2,
        )

        for operation in result.operations:
            self.assertEqual(operation.iterations, 4)

    def test_signature_benchmark_includes_warmup_and_preflight_calls(self):
        backend = MockSignatureBackend()
        benchmarker = PQCBenchmarker(backend=backend)

        iterations = 4
        warmup_iterations = 2

        benchmarker.run(
            self.create_signature_configuration(),
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

        expected_calls = 1 + warmup_iterations + iterations

        self.assertEqual(
            backend.keygen_calls,
            expected_calls,
        )
        self.assertEqual(
            backend.sign_calls,
            expected_calls,
        )
        self.assertEqual(
            backend.verify_calls,
            expected_calls,
        )

    def test_signature_benchmark_rejects_invalid_preflight_verification(self):
        backend = MockSignatureBackend(
            verification_results=[False]
        )
        benchmarker = PQCBenchmarker(backend=backend)

        with self.assertRaisesRegex(
            RuntimeError,
            "Signature validation failed before benchmarking",
        ):
            benchmarker.run(
                self.create_signature_configuration(),
                iterations=2,
                warmup_iterations=0,
            )

    def test_signature_benchmark_rejects_failed_verification_during_measurement(self):
        backend = MockSignatureBackend(
            verification_results=[True, False]
        )
        benchmarker = PQCBenchmarker(backend=backend)

        with self.assertRaisesRegex(
            RuntimeError,
            "Signature verification failed during benchmarking",
        ):
            benchmarker.run(
                self.create_signature_configuration(),
                iterations=2,
                warmup_iterations=0,
            )

    # Input validation tests

    def test_benchmark_rejects_invalid_configuration(self):
        benchmarker = PQCBenchmarker(
            backend=MockKEMBackend()
        )

        with self.assertRaises(TypeError):
            benchmarker.run("invalid configuration")

    def test_benchmark_rejects_zero_iterations(self):
        benchmarker = PQCBenchmarker(
            backend=MockKEMBackend()
        )

        with self.assertRaises(ValueError):
            benchmarker.run(
                self.create_kem_configuration(),
                iterations=0,
            )

    def test_benchmark_rejects_negative_warmup_iterations(self):
        benchmarker = PQCBenchmarker(
            backend=MockKEMBackend()
        )

        with self.assertRaises(ValueError):
            benchmarker.run(
                self.create_kem_configuration(),
                warmup_iterations=-1,
            )

    def test_benchmark_rejects_boolean_iterations(self):
        benchmarker = PQCBenchmarker(
            backend=MockKEMBackend()
        )

        with self.assertRaises(TypeError):
            benchmarker.run(
                self.create_kem_configuration(),
                iterations=True,
            )

    def test_benchmark_rejects_boolean_warmup_iterations(self):
        benchmarker = PQCBenchmarker(
            backend=MockKEMBackend()
        )

        with self.assertRaises(TypeError):
            benchmarker.run(
                self.create_kem_configuration(),
                warmup_iterations=True,
            )

    # Helper function test

    def test_run_pqc_benchmark_helper(self):
        backend = MockKEMBackend()

        result = run_pqc_benchmark(
            configuration=self.create_kem_configuration(),
            backend=backend,
            iterations=2,
            warmup_iterations=0,
        )

        self.assertEqual(len(result.operations), 3)
        self.assertEqual(
            result.operations[0].iterations,
            2,
        )


if __name__ == "__main__":
    unittest.main()
