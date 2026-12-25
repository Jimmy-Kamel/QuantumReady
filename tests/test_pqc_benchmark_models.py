
import unittest

from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


class TestPQCBenchmarkModels(unittest.TestCase):

    def setUp(self):
        self.configuration = PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            resolution=PQCResolution(
                algorithm_name="ML-KEM",
                parameter_set_name="ML-KEM-768",
                oqs_mechanism_name="ML-KEM-768",
                security_category=3,
            ),
        )

    def create_operation(
        self,
        name="Key Generation",
        iterations=10,
    ):
        return PQCBenchmarkOperationResult(
            operation_name=name,
            iterations=iterations,
            mean_time_ns=1200,
            median_time_ns=1150,
            min_time_ns=900,
            max_time_ns=1500,
            standard_deviation_ns=150.5,
        )

    def test_create_valid_operation_result(self):
        result = self.create_operation()

        self.assertEqual(result.operation_name, "Key Generation")
        self.assertEqual(result.iterations, 10)
        self.assertEqual(result.mean_time_ns, 1200)
        self.assertEqual(result.median_time_ns, 1150)

    def test_operation_name_must_be_string(self):
        with self.assertRaises(TypeError):
            self.create_operation(name=123)

    def test_operation_name_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            self.create_operation(name=" ")

    def test_iterations_must_be_positive(self):
        with self.assertRaises(ValueError):
            self.create_operation(iterations=0)

    def test_iterations_must_be_integer(self):
        with self.assertRaises(TypeError):
            self.create_operation(iterations=1.5)

    def test_mean_time_must_be_integer(self):
        with self.assertRaises(TypeError):
            PQCBenchmarkOperationResult(
                operation_name="Signing",
                iterations=10,
                mean_time_ns=100.5,
                median_time_ns=100,
                min_time_ns=90,
                max_time_ns=110,
                standard_deviation_ns=5,
            )

    def test_minimum_cannot_exceed_maximum(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkOperationResult(
                operation_name="Signing",
                iterations=10,
                mean_time_ns=100,
                median_time_ns=100,
                min_time_ns=120,
                max_time_ns=110,
                standard_deviation_ns=5,
            )

    def test_median_must_be_within_time_range(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkOperationResult(
                operation_name="Signing",
                iterations=10,
                mean_time_ns=100,
                median_time_ns=120,
                min_time_ns=90,
                max_time_ns=110,
                standard_deviation_ns=5,
            )

    def test_standard_deviation_cannot_be_negative(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkOperationResult(
                operation_name="Signing",
                iterations=10,
                mean_time_ns=100,
                median_time_ns=100,
                min_time_ns=90,
                max_time_ns=110,
                standard_deviation_ns=-1,
            )

    def test_create_valid_benchmark_result(self):
        operations = (
            self.create_operation("Key Generation"),
            self.create_operation("Encapsulation"),
        )

        result = PQCBenchmarkResult(
            configuration=self.configuration,
            operations=operations,
        )

        self.assertEqual(result.configuration, self.configuration)
        self.assertEqual(len(result.operations), 2)
        self.assertEqual(result.iterations, 10)
        self.assertIsNone(result.warmup_iterations)

    def test_benchmark_records_iterations_and_warmup(self):
        result = PQCBenchmarkResult(
            configuration=self.configuration,
            operations=(
                self.create_operation(),
                self.create_operation("Encapsulation"),
            ),
            iterations=10,
            warmup_iterations=5,
        )

        self.assertEqual(result.iterations, 10)
        self.assertEqual(result.warmup_iterations, 5)

    def test_benchmark_requires_configuration(self):
        with self.assertRaises(TypeError):
            PQCBenchmarkResult(
                configuration="invalid",
                operations=(self.create_operation(),),
            )

    def test_benchmark_requires_operations(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(),
            )

    def test_operation_names_must_be_unique(self):
        operation = self.create_operation()

        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(operation, operation),
            )

    def test_all_operations_must_use_same_iterations(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(
                    self.create_operation(
                        "Key Generation",
                        iterations=10,
                    ),
                    self.create_operation(
                        "Encapsulation",
                        iterations=20,
                    ),
                ),
            )

    def test_result_iterations_must_match_operation_iterations(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(self.create_operation(),),
                iterations=20,
            )

    def test_result_iterations_must_be_positive(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(self.create_operation(),),
                iterations=0,
            )

    def test_warmup_iterations_cannot_be_negative(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(self.create_operation(),),
                warmup_iterations=-1,
            )

    def test_warmup_iterations_must_be_integer(self):
        with self.assertRaises(TypeError):
            PQCBenchmarkResult(
                configuration=self.configuration,
                operations=(self.create_operation(),),
                warmup_iterations=1.5,
            )


if __name__ == "__main__":
    unittest.main()
