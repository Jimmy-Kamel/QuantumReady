
import unittest

from quantumready.pqc.benchmark_comparator import (
    PQCBenchmarkComparator,
    compare_pqc_benchmarks,
)
from quantumready.pqc.benchmark_comparison_models import (
    PQCBenchmarkWarningType,
)
from quantumready.pqc.benchmark_environment import (
    PQCBenchmarkEnvironment,
)
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


class TestPQCBenchmarkComparator(unittest.TestCase):

    def setUp(self):
        self.comparator = PQCBenchmarkComparator()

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

        self.environment = PQCBenchmarkEnvironment(
            python_version="3.12.0",
            python_implementation="CPython",
            operating_system="Windows",
            operating_system_version="Windows 11",
            architecture="AMD64",
            processor="Test CPU",
            liboqs_version="0.12.0",
            liboqs_python_version="0.12.0",
        )

    def create_operation(
        self,
        name="Key Generation",
        mean=1000,
        median=950,
        minimum=800,
        maximum=1200,
        standard_deviation=100.0,
        iterations=10,
    ):
        return PQCBenchmarkOperationResult(
            operation_name=name,
            iterations=iterations,
            mean_time_ns=mean,
            median_time_ns=median,
            min_time_ns=minimum,
            max_time_ns=maximum,
            standard_deviation_ns=standard_deviation,
        )

    def create_benchmark(
        self,
        operations=None,
        purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        environment=None,
        iterations=10,
        warmup_iterations=5,
    ):
        configuration = PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=purpose,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            resolution=self.configuration.resolution,
        )

        if operations is None:
            operations = (
                self.create_operation(
                    iterations=iterations,
                ),
                self.create_operation(
                    name="Encapsulation",
                    mean=500,
                    median=480,
                    minimum=400,
                    maximum=600,
                    iterations=iterations,
                ),
            )

        return PQCBenchmarkResult(
            configuration=configuration,
            operations=operations,
            environment=environment or self.environment,
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

    def test_compare_valid_benchmarks(self):
        baseline = self.create_benchmark()

        candidate = self.create_benchmark(
            operations=(
                self.create_operation(
                    mean=1200,
                    median=1150,
                    minimum=1000,
                    maximum=1400,
                ),
                self.create_operation(
                    name="Encapsulation",
                    mean=400,
                    median=390,
                    minimum=350,
                    maximum=450,
                ),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(
            result.purpose,
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )
        self.assertEqual(len(result.operation_comparisons), 2)
        self.assertEqual(result.baseline_only_operations, ())
        self.assertEqual(result.candidate_only_operations, ())

    def test_positive_percentage_means_candidate_is_slower(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation(mean=1000),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation(
                    mean=1200,
                    median=1150,
                    minimum=1000,
                    maximum=1400,
                ),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(comparison.absolute_delta_ns, 200)
        self.assertAlmostEqual(
            comparison.percentage_change,
            20.0,
        )

    def test_negative_percentage_means_candidate_is_faster(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation(mean=1000),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation(
                    mean=800,
                    median=780,
                    minimum=700,
                    maximum=900,
                ),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(comparison.absolute_delta_ns, -200)
        self.assertAlmostEqual(
            comparison.percentage_change,
            -20.0,
        )

    def test_zero_baseline_produces_none_percentage(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation(
                    mean=0,
                    median=0,
                    minimum=0,
                    maximum=0,
                ),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation(
                    mean=100,
                    median=100,
                    minimum=100,
                    maximum=100,
                ),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertIsNone(comparison.percentage_change)
        self.assertEqual(
            comparison.absolute_delta_ns,
            100,
        )

        self.assertIn(
            PQCBenchmarkWarningType.BASELINE_ZERO_TIME,
            [warning.warning_type for warning in result.warnings],
        )

    def test_environment_mismatch_creates_warning(self):
        different_environment = PQCBenchmarkEnvironment(
            python_version="3.13.0",
            python_implementation="CPython",
            operating_system="Linux",
            operating_system_version="Linux",
            architecture="x86_64",
            processor="Different CPU",
        )

        baseline = self.create_benchmark()

        candidate = self.create_benchmark(
            environment=different_environment,
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        warning_types = [
            warning.warning_type
            for warning in result.warnings
        ]

        self.assertIn(
            PQCBenchmarkWarningType.ENVIRONMENT_MISMATCH,
            warning_types,
        )

    def test_iteration_mismatch_creates_warning(self):
        baseline = self.create_benchmark(iterations=10)

        candidate = self.create_benchmark(iterations=20)

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        warning_types = [
            warning.warning_type
            for warning in result.warnings
        ]

        self.assertIn(
            PQCBenchmarkWarningType.ITERATIONS_MISMATCH,
            warning_types,
        )

    def test_warmup_mismatch_creates_warning(self):
        baseline = self.create_benchmark(
            warmup_iterations=5,
        )

        candidate = self.create_benchmark(
            warmup_iterations=10,
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        warning_types = [
            warning.warning_type
            for warning in result.warnings
        ]

        self.assertIn(
            PQCBenchmarkWarningType.WARMUP_MISMATCH,
            warning_types,
        )

    def test_missing_baseline_operation_is_reported(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation("Key Generation"),
                self.create_operation("Encapsulation"),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation("Key Generation"),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(
            result.baseline_only_operations,
            ("Encapsulation",),
        )
        self.assertEqual(
            result.candidate_only_operations,
            (),
        )

    def test_missing_candidate_operation_is_reported(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation("Key Generation"),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation("Key Generation"),
                self.create_operation("Encapsulation"),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(
            result.baseline_only_operations,
            (),
        )
        self.assertEqual(
            result.candidate_only_operations,
            ("Encapsulation",),
        )

    def test_operations_are_matched_by_name(self):
        baseline = self.create_benchmark(
            operations=(
                self.create_operation("Key Generation"),
                self.create_operation(
                    "Encapsulation",
                    mean=500,
                    median=480,
                    minimum=400,
                    maximum=600,
                ),
            )
        )

        candidate = self.create_benchmark(
            operations=(
                self.create_operation(
                    "Encapsulation",
                    mean=400,
                    median=390,
                    minimum=350,
                    maximum=450,
                ),
                self.create_operation(
                    "Key Generation",
                    mean=1200,
                    median=1150,
                    minimum=1000,
                    maximum=1400,
                ),
            )
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(
            [
                item.operation_name
                for item in result.operation_comparisons
            ],
            ["Key Generation", "Encapsulation"],
        )

    def test_different_purposes_are_rejected(self):
        baseline = self.create_benchmark()

        candidate = self.create_benchmark(
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        with self.assertRaises(ValueError):
            self.comparator.compare(
                baseline,
                candidate,
            )

    def test_invalid_baseline_type_is_rejected(self):
        candidate = self.create_benchmark()

        with self.assertRaises(TypeError):
            self.comparator.compare(
                "invalid",
                candidate,
            )

    def test_invalid_candidate_type_is_rejected(self):
        baseline = self.create_benchmark()

        with self.assertRaises(TypeError):
            self.comparator.compare(
                baseline,
                "invalid",
            )

    def test_identical_benchmarks_have_no_warnings(self):
        baseline = self.create_benchmark()
        candidate = self.create_benchmark()

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(result.warnings, ())

    def test_convenience_function(self):
        baseline = self.create_benchmark()
        candidate = self.create_benchmark()

        result = compare_pqc_benchmarks(
            baseline,
            candidate,
        )

        self.assertEqual(
            len(result.operation_comparisons),
            2,
        )


if __name__ == "__main__":
    unittest.main()
