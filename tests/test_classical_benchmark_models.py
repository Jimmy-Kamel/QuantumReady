
import unittest

from quantumready.pqc.classical_benchmark_models import (
    ClassicalBenchmarkOperationResult,
    ClassicalBenchmarkResult,
)


class TestClassicalBenchmarkOperationResult(unittest.TestCase):

    def setUp(self):
        self.valid_data = {
            "operation_name": "Signing",
            "iterations": 100,
            "mean_time_ms": 0.5,
            "median_time_ms": 0.48,
            "min_time_ms": 0.3,
            "max_time_ms": 0.8,
            "stddev_time_ms": 0.1,
        }

    def test_create_valid_operation_result(self):
        result = ClassicalBenchmarkOperationResult(
            **self.valid_data
        )

        self.assertEqual(result.operation_name, "Signing")
        self.assertEqual(result.iterations, 100)
        self.assertEqual(result.mean_time_ms, 0.5)

    def test_reject_non_string_operation_name(self):
        data = dict(self.valid_data)
        data["operation_name"] = 123

        with self.assertRaises(TypeError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_empty_operation_name(self):
        data = dict(self.valid_data)
        data["operation_name"] = " "

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_non_integer_iterations(self):
        data = dict(self.valid_data)
        data["iterations"] = 10.5

        with self.assertRaises(TypeError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_boolean_iterations(self):
        data = dict(self.valid_data)
        data["iterations"] = True

        with self.assertRaises(TypeError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_zero_iterations(self):
        data = dict(self.valid_data)
        data["iterations"] = 0

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_negative_iterations(self):
        data = dict(self.valid_data)
        data["iterations"] = -1

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_non_numeric_timing(self):
        data = dict(self.valid_data)
        data["mean_time_ms"] = "0.5"

        with self.assertRaises(TypeError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_negative_timing(self):
        data = dict(self.valid_data)
        data["mean_time_ms"] = -0.5

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_infinite_timing(self):
        data = dict(self.valid_data)
        data["mean_time_ms"] = float("inf")

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_nan_timing(self):
        data = dict(self.valid_data)
        data["mean_time_ms"] = float("nan")

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_minimum_greater_than_median(self):
        data = dict(self.valid_data)
        data["min_time_ms"] = 0.6

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_median_greater_than_maximum(self):
        data = dict(self.valid_data)
        data["median_time_ms"] = 0.9

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)

    def test_reject_mean_outside_range(self):
        data = dict(self.valid_data)
        data["mean_time_ms"] = 0.9

        with self.assertRaises(ValueError):
            ClassicalBenchmarkOperationResult(**data)


class TestClassicalBenchmarkResult(unittest.TestCase):

    def setUp(self):
        self.operations = (
            ClassicalBenchmarkOperationResult(
                operation_name="Key Generation",
                iterations=100,
                mean_time_ms=0.5,
                median_time_ms=0.48,
                min_time_ms=0.3,
                max_time_ms=0.8,
                stddev_time_ms=0.1,
            ),
            ClassicalBenchmarkOperationResult(
                operation_name="Signing",
                iterations=100,
                mean_time_ms=0.4,
                median_time_ms=0.39,
                min_time_ms=0.2,
                max_time_ms=0.7,
                stddev_time_ms=0.1,
            ),
            ClassicalBenchmarkOperationResult(
                operation_name="Verification",
                iterations=100,
                mean_time_ms=0.6,
                median_time_ms=0.58,
                min_time_ms=0.4,
                max_time_ms=0.9,
                stddev_time_ms=0.1,
            ),
        )

        self.valid_data = {
            "algorithm_name": "ECDSA-P256",
            "operations": self.operations,
            "public_key_size_bytes": 91,
            "private_key_size_bytes": 138,
            "signature_size_bytes": 72,
            "iterations": 100,
            "warmup_iterations": 5,
            "python_version": "3.14.3",
            "python_implementation": "CPython",
            "operating_system": "Windows",
            "operating_system_version": "11",
            "architecture": "AMD64",
            "processor": "Test CPU",
            "cryptography_version": "51.0.1",
            "cryptography_backend_version": "OpenSSL 4.1.1",
        }

    def test_create_valid_benchmark_result(self):
        result = ClassicalBenchmarkResult(**self.valid_data)

        self.assertEqual(result.algorithm_name, "ECDSA-P256")
        self.assertEqual(result.iterations, 100)
        self.assertEqual(result.warmup_iterations, 5)
        self.assertEqual(len(result.operations), 3)

    def test_reject_non_string_algorithm_name(self):
        data = dict(self.valid_data)
        data["algorithm_name"] = 123

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_empty_algorithm_name(self):
        data = dict(self.valid_data)
        data["algorithm_name"] = " "

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_operations_as_list(self):
        data = dict(self.valid_data)
        data["operations"] = list(self.operations)

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_empty_operations(self):
        data = dict(self.valid_data)
        data["operations"] = ()

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_invalid_operation_type(self):
        data = dict(self.valid_data)
        data["operations"] = ("Signing",)

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_duplicate_operation_names(self):
        duplicate = ClassicalBenchmarkOperationResult(
            operation_name="Signing",
            iterations=100,
            mean_time_ms=0.5,
            median_time_ms=0.48,
            min_time_ms=0.3,
            max_time_ms=0.8,
            stddev_time_ms=0.1,
        )

        data = dict(self.valid_data)
        data["operations"] = (
            self.operations[0],
            self.operations[1],
            duplicate,
        )

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_mismatched_operation_iterations(self):
        mismatched = ClassicalBenchmarkOperationResult(
            operation_name="Signing",
            iterations=50,
            mean_time_ms=0.5,
            median_time_ms=0.48,
            min_time_ms=0.3,
            max_time_ms=0.8,
            stddev_time_ms=0.1,
        )

        data = dict(self.valid_data)
        data["operations"] = (
            self.operations[0],
            mismatched,
            self.operations[2],
        )

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_zero_public_key_size(self):
        data = dict(self.valid_data)
        data["public_key_size_bytes"] = 0

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_negative_private_key_size(self):
        data = dict(self.valid_data)
        data["private_key_size_bytes"] = -1

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_zero_signature_size(self):
        data = dict(self.valid_data)
        data["signature_size_bytes"] = 0

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_non_integer_size(self):
        data = dict(self.valid_data)
        data["public_key_size_bytes"] = 91.5

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_boolean_size(self):
        data = dict(self.valid_data)
        data["public_key_size_bytes"] = True

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_zero_iterations(self):
        data = dict(self.valid_data)
        data["iterations"] = 0

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_negative_warmup_iterations(self):
        data = dict(self.valid_data)
        data["warmup_iterations"] = -1

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_non_integer_warmup_iterations(self):
        data = dict(self.valid_data)
        data["warmup_iterations"] = 2.5

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)

    def test_reject_empty_environment_field(self):
        data = dict(self.valid_data)
        data["python_version"] = " "

        with self.assertRaises(ValueError):
            ClassicalBenchmarkResult(**data)

    def test_reject_non_string_environment_field(self):
        data = dict(self.valid_data)
        data["cryptography_version"] = 123

        with self.assertRaises(TypeError):
            ClassicalBenchmarkResult(**data)


if __name__ == "__main__":
    unittest.main()
