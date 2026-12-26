
import unittest
from unittest.mock import Mock, patch

from quantumready.pqc.classical_benchmark import (
    ClassicalBenchmarker,
    run_classical_benchmark,
)


class TestClassicalBenchmarker(unittest.TestCase):

    def setUp(self):
        self.backend = Mock()

        self.backend.generate_signature_keypair.return_value = (
            b"public-key",
            b"private-key",
        )

        self.backend.sign.return_value = b"signature"
        self.backend.verify.return_value = True

        self.environment = {
            "python_version": "3.14.3",
            "python_implementation": "CPython",
            "operating_system": "Windows",
            "operating_system_version": "11",
            "architecture": "AMD64",
            "processor": "Test CPU",
            "cryptography_version": "51.0.1",
            "cryptography_backend_version": "OpenSSL test",
        }

        self.benchmarker = ClassicalBenchmarker(
            backend_adapter=self.backend
        )

    def test_run_returns_classical_benchmark_result(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=10,
                warmup_iterations=2,
            )

        self.assertEqual(result.algorithm_name, "ECDSA-P256")
        self.assertEqual(result.iterations, 10)
        self.assertEqual(result.warmup_iterations, 2)

    def test_run_returns_three_operations(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=5,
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

    def test_run_records_key_and_signature_sizes(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=5,
                warmup_iterations=1,
            )

        self.assertEqual(result.public_key_size_bytes, 10)
        self.assertEqual(result.private_key_size_bytes, 11)
        self.assertEqual(result.signature_size_bytes, 9)

    def test_run_uses_requested_iteration_count(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=7,
                warmup_iterations=1,
            )

        for operation in result.operations:
            self.assertEqual(operation.iterations, 7)

    def test_run_performs_warmup_iterations(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            self.benchmarker.run(
                iterations=3,
                warmup_iterations=2,
            )

        # One initial key generation, two warm-ups,
        # and three measured key generations.
        self.assertEqual(
            self.backend.generate_signature_keypair.call_count,
            1 + 2 + 3,
        )

        # One preflight signature, two warm-ups,
        # and three measured signing operations.
        self.assertEqual(
            self.backend.sign.call_count,
            1 + 2 + 3,
        )

        # One preflight verification, two warm-ups,
        # and three measured verification operations.
        self.assertEqual(
            self.backend.verify.call_count,
            1 + 2 + 3,
        )

    def test_run_rejects_failed_preflight_verification(self):
        self.backend.verify.return_value = False

        with self.assertRaises(RuntimeError):
            self.benchmarker.run(
                iterations=5,
                warmup_iterations=1,
            )

    def test_run_rejects_invalid_iterations(self):
        for value in [0, -1]:
            with self.subTest(iterations=value):
                with self.assertRaises(ValueError):
                    self.benchmarker.run(
                        iterations=value,
                        warmup_iterations=1,
                    )

    def test_run_rejects_non_integer_iterations(self):
        for value in [1.5, "10", True]:
            with self.subTest(iterations=value):
                with self.assertRaises(TypeError):
                    self.benchmarker.run(
                        iterations=value,
                        warmup_iterations=1,
                    )

    def test_run_rejects_negative_warmup_iterations(self):
        with self.assertRaises(ValueError):
            self.benchmarker.run(
                iterations=5,
                warmup_iterations=-1,
            )

    def test_run_rejects_non_integer_warmup_iterations(self):
        for value in [1.5, "5", True]:
            with self.subTest(warmup_iterations=value):
                with self.assertRaises(TypeError):
                    self.benchmarker.run(
                        iterations=5,
                        warmup_iterations=value,
                    )

    def test_run_supports_zero_warmup_iterations(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=2,
                warmup_iterations=0,
            )

        self.assertEqual(result.warmup_iterations, 0)

    def test_run_collects_environment_information(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            result = self.benchmarker.run(
                iterations=2,
                warmup_iterations=0,
            )

        self.assertEqual(result.cryptography_version, "51.0.1")
        self.assertEqual(
            result.cryptography_backend_version,
            "OpenSSL test",
        )
        self.assertEqual(result.python_version, "3.14.3")

    def test_run_passes_expected_algorithm_to_backend(self):
        with patch.object(
            ClassicalBenchmarker,
            "_collect_environment",
            return_value=self.environment,
        ):
            self.benchmarker.run(
                iterations=2,
                warmup_iterations=0,
            )

        self.assertEqual(
            self.backend.generate_signature_keypair.call_args_list[0].args,
            ("ECDSA-P256",),
        )


class TestClassicalBenchmarkHelper(unittest.TestCase):

    @patch(
        "quantumready.pqc.classical_benchmark.ClassicalBenchmarker"
    )
    def test_run_classical_benchmark_uses_benchmarker(self, mock_class):
        expected_result = object()
        mock_instance = mock_class.return_value
        mock_instance.run.return_value = expected_result

        result = run_classical_benchmark(
            iterations=20,
            warmup_iterations=3,
        )

        mock_instance.run.assert_called_once_with(
            iterations=20,
            warmup_iterations=3,
        )

        self.assertIs(result, expected_result)


if __name__ == "__main__":
    unittest.main()
