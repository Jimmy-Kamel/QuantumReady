
import math
import unittest
from dataclasses import replace

from quantumready.pqc.benchmark_environment import (
    PQCBenchmarkEnvironment,
)
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
)
from quantumready.pqc.classical_benchmark_models import (
    ClassicalBenchmarkOperationResult,
    ClassicalBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.hybrid_benchmark_models import (
    HybridBenchmarkComparisonResult,
    HybridBenchmarkOperationComparison,
    HybridBenchmarkWarning,
    HybridBenchmarkWarningType,
)
from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
)
from quantumready.pqc.resolution_models import (
    PQCResolution,
)


class TestHybridBenchmarkOperationComparison(unittest.TestCase):

    def setUp(self):
        self.comparison = HybridBenchmarkOperationComparison(
            operation_name="Signing",
            baseline_mean_time_ns=1_000_000,
            candidate_mean_time_ns=2_000_000,
            absolute_delta_ns=1_000_000,
            percentage_change=100.0,
            baseline_median_time_ns=950_000,
            candidate_median_time_ns=1_950_000,
            baseline_standard_deviation_ns=10_000.0,
            candidate_standard_deviation_ns=20_000.0,
        )

    def test_creates_valid_comparison(self):
        self.assertEqual(self.comparison.operation_name, "Signing")
        self.assertEqual(self.comparison.absolute_delta_ns, 1_000_000)
        self.assertEqual(self.comparison.percentage_change, 100.0)

    def test_rejects_non_string_operation_name(self):
        with self.assertRaises(TypeError):
            replace(self.comparison, operation_name=123)

    def test_rejects_empty_operation_name(self):
        with self.assertRaises(ValueError):
            replace(self.comparison, operation_name=" ")

    def test_rejects_boolean_integer_fields(self):
        with self.assertRaises(TypeError):
            replace(self.comparison, baseline_mean_time_ns=True)

    def test_rejects_non_integer_timing_fields(self):
        with self.assertRaises(TypeError):
            replace(self.comparison, candidate_mean_time_ns=1.5)

    def test_rejects_negative_mean_time(self):
        with self.assertRaises(ValueError):
            replace(self.comparison, baseline_mean_time_ns=-1)

    def test_rejects_negative_median_time(self):
        with self.assertRaises(ValueError):
            replace(self.comparison, candidate_median_time_ns=-1)

    def test_rejects_incorrect_absolute_delta(self):
        with self.assertRaises(ValueError):
            replace(self.comparison, absolute_delta_ns=500)

    def test_accepts_negative_absolute_delta(self):
        comparison = HybridBenchmarkOperationComparison(
            operation_name="Signing",
            baseline_mean_time_ns=2_000_000,
            candidate_mean_time_ns=1_000_000,
            absolute_delta_ns=-1_000_000,
            percentage_change=-50.0,
            baseline_median_time_ns=2_000_000,
            candidate_median_time_ns=1_000_000,
            baseline_standard_deviation_ns=10_000.0,
            candidate_standard_deviation_ns=10_000.0,
        )

        self.assertEqual(comparison.absolute_delta_ns, -1_000_000)
        self.assertEqual(comparison.percentage_change, -50.0)

    def test_accepts_none_percentage_when_baseline_is_zero(self):
        comparison = HybridBenchmarkOperationComparison(
            operation_name="Verification",
            baseline_mean_time_ns=0,
            candidate_mean_time_ns=100,
            absolute_delta_ns=100,
            percentage_change=None,
            baseline_median_time_ns=0,
            candidate_median_time_ns=100,
            baseline_standard_deviation_ns=0.0,
            candidate_standard_deviation_ns=0.0,
        )

        self.assertIsNone(comparison.percentage_change)

    def test_rejects_percentage_when_baseline_is_zero(self):
        with self.assertRaises(ValueError):
            replace(
                self.comparison,
                baseline_mean_time_ns=0,
                absolute_delta_ns=2_000_000,
                percentage_change=100.0,
            )

    def test_rejects_incorrect_percentage(self):
        with self.assertRaises(ValueError):
            replace(self.comparison, percentage_change=50.0)

    def test_rejects_non_finite_percentage(self):
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    replace(self.comparison, percentage_change=value)

    def test_rejects_non_numeric_standard_deviation(self):
        with self.assertRaises(TypeError):
            replace(
                self.comparison,
                baseline_standard_deviation_ns="invalid",
            )

    def test_rejects_negative_standard_deviation(self):
        with self.assertRaises(ValueError):
            replace(
                self.comparison,
                candidate_standard_deviation_ns=-1.0,
            )

    def test_rejects_non_finite_standard_deviation(self):
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    replace(
                        self.comparison,
                        baseline_standard_deviation_ns=value,
                    )


class TestHybridBenchmarkWarning(unittest.TestCase):

    def test_creates_valid_warning(self):
        warning = HybridBenchmarkWarning(
            warning_type=HybridBenchmarkWarningType.ENVIRONMENT_MISMATCH,
            message="Benchmark environments differ.",
        )

        self.assertEqual(
            warning.warning_type,
            HybridBenchmarkWarningType.ENVIRONMENT_MISMATCH,
        )

    def test_rejects_invalid_warning_type(self):
        with self.assertRaises(TypeError):
            HybridBenchmarkWarning(
                warning_type="environment_mismatch",
                message="Environment mismatch.",
            )

    def test_rejects_non_string_message(self):
        with self.assertRaises(TypeError):
            HybridBenchmarkWarning(
                warning_type=HybridBenchmarkWarningType.ITERATIONS_MISMATCH,
                message=123,
            )

    def test_rejects_empty_message(self):
        with self.assertRaises(ValueError):
            HybridBenchmarkWarning(
                warning_type=HybridBenchmarkWarningType.WARMUP_MISMATCH,
                message=" ",
            )


class TestHybridBenchmarkComparisonResult(unittest.TestCase):

    def setUp(self):
        self.configuration = PQCMigrationConfiguration(
            classical_algorithm="ECDSA-P256",
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
            pqc_algorithm="ML-DSA",
            parameter_set="ML-DSA-65",
            resolution=PQCResolution(
                algorithm_name="ML-DSA",
                parameter_set_name="ML-DSA-65",
                oqs_mechanism_name="ML-DSA-65",
                security_category=3,
            ),
        )

        self.environment = PQCBenchmarkEnvironment(
            python_version="3.14.3",
            python_implementation="CPython",
            operating_system="Windows",
            operating_system_version="Windows 11",
            architecture="AMD64",
            processor="Test CPU",
            liboqs_version="0.15.0",
            liboqs_python_version="0.16.0",
        )

        self.baseline = ClassicalBenchmarkResult(
            algorithm_name="ECDSA-P256",
            operations=(
                ClassicalBenchmarkOperationResult(
                    operation_name="Key Generation",
                    iterations=10,
                    mean_time_ms=0.5,
                    median_time_ms=0.5,
                    min_time_ms=0.4,
                    max_time_ms=0.6,
                    stddev_time_ms=0.05,
                ),
                ClassicalBenchmarkOperationResult(
                    operation_name="Signing",
                    iterations=10,
                    mean_time_ms=0.8,
                    median_time_ms=0.8,
                    min_time_ms=0.7,
                    max_time_ms=0.9,
                    stddev_time_ms=0.05,
                ),
                ClassicalBenchmarkOperationResult(
                    operation_name="Verification",
                    iterations=10,
                    mean_time_ms=0.6,
                    median_time_ms=0.6,
                    min_time_ms=0.5,
                    max_time_ms=0.7,
                    stddev_time_ms=0.04,
                ),
            ),
            public_key_size_bytes=91,
            private_key_size_bytes=138,
            signature_size_bytes=72,
            iterations=10,
            warmup_iterations=2,
            python_version="3.14.3",
            python_implementation="CPython",
            operating_system="Windows",
            operating_system_version="Windows 11",
            architecture="AMD64",
            processor="Test CPU",
            cryptography_version="51.0.1",
            cryptography_backend_version="OpenSSL 4.1.1",
        )

        self.candidate = PQCBenchmarkResult(
            configuration=self.configuration,
            operations=(
                PQCBenchmarkOperationResult(
                    operation_name="Key Generation",
                    iterations=10,
                    mean_time_ns=700_000,
                    median_time_ns=700_000,
                    min_time_ns=600_000,
                    max_time_ns=800_000,
                    standard_deviation_ns=50_000.0,
                ),
                PQCBenchmarkOperationResult(
                    operation_name="Signing",
                    iterations=10,
                    mean_time_ns=1_200_000,
                    median_time_ns=1_200_000,
                    min_time_ns=1_100_000,
                    max_time_ns=1_300_000,
                    standard_deviation_ns=50_000.0,
                ),
                PQCBenchmarkOperationResult(
                    operation_name="Verification",
                    iterations=10,
                    mean_time_ns=900_000,
                    median_time_ns=900_000,
                    min_time_ns=800_000,
                    max_time_ns=1_000_000,
                    standard_deviation_ns=50_000.0,
                ),
            ),
            environment=self.environment,
            iterations=10,
            warmup_iterations=2,
        )

        self.operation_comparison = HybridBenchmarkOperationComparison(
            operation_name="Signing",
            baseline_mean_time_ns=800_000,
            candidate_mean_time_ns=1_200_000,
            absolute_delta_ns=400_000,
            percentage_change=50.0,
            baseline_median_time_ns=800_000,
            candidate_median_time_ns=1_200_000,
            baseline_standard_deviation_ns=50_000.0,
            candidate_standard_deviation_ns=50_000.0,
        )

        self.result = HybridBenchmarkComparisonResult(
            configuration=self.configuration,
            baseline=self.baseline,
            candidate=self.candidate,
            operation_comparisons=(self.operation_comparison,),
        )

    def test_creates_valid_comparison_result(self):
        self.assertIs(self.result.configuration, self.configuration)
        self.assertIs(self.result.baseline, self.baseline)
        self.assertIs(self.result.candidate, self.candidate)

    def test_accepts_empty_optional_tuples(self):
        self.assertEqual(self.result.baseline_only_operations, ())
        self.assertEqual(self.result.candidate_only_operations, ())
        self.assertEqual(self.result.warnings, ())

    def test_accepts_valid_warnings(self):
        warning = HybridBenchmarkWarning(
            warning_type=HybridBenchmarkWarningType.ITERATIONS_MISMATCH,
            message="Iteration counts differ.",
        )

        result = replace(self.result, warnings=(warning,))

        self.assertEqual(result.warnings, (warning,))

    def test_rejects_invalid_configuration(self):
        with self.assertRaises(TypeError):
            replace(self.result, configuration="invalid")

    def test_rejects_invalid_baseline(self):
        with self.assertRaises(TypeError):
            replace(self.result, baseline="invalid")

    def test_rejects_invalid_candidate(self):
        with self.assertRaises(TypeError):
            replace(self.result, candidate="invalid")

    def test_rejects_non_digital_signature_purpose(self):
        configuration = replace(
            self.configuration,
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        with self.assertRaises(ValueError):
            replace(self.result, configuration=configuration)

    def test_rejects_non_tuple_operation_comparisons(self):
        with self.assertRaises(TypeError):
            replace(
                self.result,
                operation_comparisons=[self.operation_comparison],
            )

    def test_rejects_invalid_operation_comparison(self):
        with self.assertRaises(TypeError):
            replace(self.result, operation_comparisons=("invalid",))

    def test_rejects_duplicate_operation_comparisons(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                operation_comparisons=(
                    self.operation_comparison,
                    self.operation_comparison,
                ),
            )

    def test_rejects_non_tuple_baseline_only_operations(self):
        with self.assertRaises(TypeError):
            replace(self.result, baseline_only_operations=["Signing"])

    def test_rejects_non_string_baseline_only_operation(self):
        with self.assertRaises(TypeError):
            replace(self.result, baseline_only_operations=(123,))

    def test_rejects_empty_baseline_only_operation(self):
        with self.assertRaises(ValueError):
            replace(self.result, baseline_only_operations=(" ",))

    def test_rejects_duplicate_baseline_only_operations(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                baseline_only_operations=("Key Generation", "Key Generation"),
            )

    def test_rejects_non_tuple_candidate_only_operations(self):
        with self.assertRaises(TypeError):
            replace(self.result, candidate_only_operations=["Signing"])

    def test_rejects_duplicate_candidate_only_operations(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                candidate_only_operations=("Signing", "Signing"),
            )

    def test_rejects_operation_in_both_exclusive_groups(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                baseline_only_operations=("Key Generation",),
                candidate_only_operations=("Key Generation",),
            )

    def test_rejects_baseline_only_operation_also_compared(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                baseline_only_operations=("Signing",),
            )

    def test_rejects_candidate_only_operation_also_compared(self):
        with self.assertRaises(ValueError):
            replace(
                self.result,
                candidate_only_operations=("Signing",),
            )

    def test_rejects_non_tuple_warnings(self):
        with self.assertRaises(TypeError):
            replace(self.result, warnings=["invalid"])

    def test_rejects_invalid_warning(self):
        with self.assertRaises(TypeError):
            replace(self.result, warnings=("invalid",))


if __name__ == "__main__":
    unittest.main()
