import unittest

from quantumready.pqc.benchmark_comparison_models import (
    PQCBenchmarkComparisonResult,
    PQCBenchmarkOperationComparison,
    PQCBenchmarkWarning,
    PQCBenchmarkWarningType,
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


class TestPQCBenchmarkOperationComparison(unittest.TestCase):

    def create_comparison(self, **overrides):
        values = {
            "operation_name": "Encapsulation",
            "baseline_mean_time_ns": 10000,
            "candidate_mean_time_ns": 12000,
            "absolute_delta_ns": 2000,
            "percentage_change": 20.0,
            "baseline_median_time_ns": 9500,
            "candidate_median_time_ns": 11500,
            "baseline_standard_deviation_ns": 500.0,
            "candidate_standard_deviation_ns": 600.0,
        }

        values.update(overrides)

        return PQCBenchmarkOperationComparison(**values)

    def test_creates_valid_operation_comparison(self):
        comparison = self.create_comparison()

        self.assertEqual(
            comparison.operation_name,
            "Encapsulation",
        )
        self.assertEqual(comparison.absolute_delta_ns, 2000)
        self.assertEqual(comparison.percentage_change, 20.0)

    def test_accepts_negative_percentage_change(self):
        comparison = self.create_comparison(
            candidate_mean_time_ns=8000,
            absolute_delta_ns=-2000,
            percentage_change=-20.0,
        )

        self.assertEqual(comparison.percentage_change, -20.0)

    def test_accepts_zero_baseline_with_none_percentage(self):
        comparison = self.create_comparison(
            baseline_mean_time_ns=0,
            candidate_mean_time_ns=1000,
            absolute_delta_ns=1000,
            percentage_change=None,
        )

        self.assertIsNone(comparison.percentage_change)

    def test_rejects_empty_operation_name(self):
        with self.assertRaises(ValueError):
            self.create_comparison(operation_name=" ")

    def test_rejects_invalid_operation_name_type(self):
        with self.assertRaises(TypeError):
            self.create_comparison(operation_name=123)

    def test_rejects_boolean_mean_time(self):
        with self.assertRaises(TypeError):
            self.create_comparison(
                baseline_mean_time_ns=True,
            )

    def test_rejects_negative_mean_time(self):
        with self.assertRaises(ValueError):
            self.create_comparison(
                baseline_mean_time_ns=-1,
            )

    def test_rejects_incorrect_absolute_delta(self):
        with self.assertRaisesRegex(
            ValueError,
            "Absolute delta",
        ):
            self.create_comparison(absolute_delta_ns=500)

    def test_rejects_incorrect_percentage_change(self):
        with self.assertRaisesRegex(
            ValueError,
            "Percentage change does not match",
        ):
            self.create_comparison(percentage_change=10.0)

    def test_rejects_percentage_change_for_zero_baseline(self):
        with self.assertRaisesRegex(
            ValueError,
            "must be None",
        ):
            self.create_comparison(
                baseline_mean_time_ns=0,
                candidate_mean_time_ns=1000,
                absolute_delta_ns=1000,
                percentage_change=100.0,
            )

    def test_rejects_non_finite_percentage_change(self):
        with self.assertRaises(ValueError):
            self.create_comparison(
                percentage_change=float("inf"),
            )

    def test_rejects_negative_standard_deviation(self):
        with self.assertRaises(ValueError):
            self.create_comparison(
                baseline_standard_deviation_ns=-1.0,
            )


class TestPQCBenchmarkWarning(unittest.TestCase):

    def test_creates_valid_warning(self):
        warning = PQCBenchmarkWarning(
            warning_type=(
                PQCBenchmarkWarningType.ENVIRONMENT_MISMATCH
            ),
            message="Benchmark environments are different.",
        )

        self.assertEqual(
            warning.warning_type,
            PQCBenchmarkWarningType.ENVIRONMENT_MISMATCH,
        )

    def test_rejects_invalid_warning_type(self):
        with self.assertRaises(TypeError):
            PQCBenchmarkWarning(
                warning_type="environment_mismatch",
                message="Environment mismatch.",
            )

    def test_rejects_empty_message(self):
        with self.assertRaises(ValueError):
            PQCBenchmarkWarning(
                warning_type=(
                    PQCBenchmarkWarningType.ITERATIONS_MISMATCH
                ),
                message=" ",
            )


class TestPQCBenchmarkComparisonResult(unittest.TestCase):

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

    def create_benchmark(self, purpose):
        configuration = self.create_configuration(purpose)

        operations = (
            PQCBenchmarkOperationResult(
                operation_name="Key Generation",
                iterations=10,
                mean_time_ns=10000,
                median_time_ns=9500,
                min_time_ns=8000,
                max_time_ns=12000,
                standard_deviation_ns=1000.0,
            ),
            PQCBenchmarkOperationResult(
                operation_name=(
                    "Encapsulation"
                    if purpose == CryptographicPurpose.KEY_ESTABLISHMENT
                    else "Signing"
                ),
                iterations=10,
                mean_time_ns=8000,
                median_time_ns=7500,
                min_time_ns=6000,
                max_time_ns=10000,
                standard_deviation_ns=900.0,
            ),
        )

        return PQCBenchmarkResult(
            configuration=configuration,
            operations=operations,
            iterations=10,
            warmup_iterations=2,
        )

    def create_comparison(self):
        purpose = CryptographicPurpose.KEY_ESTABLISHMENT

        baseline = self.create_benchmark(purpose)
        candidate = self.create_benchmark(purpose)

        operation_comparison = PQCBenchmarkOperationComparison(
            operation_name="Key Generation",
            baseline_mean_time_ns=10000,
            candidate_mean_time_ns=12000,
            absolute_delta_ns=2000,
            percentage_change=20.0,
            baseline_median_time_ns=9500,
            candidate_median_time_ns=11500,
            baseline_standard_deviation_ns=1000.0,
            candidate_standard_deviation_ns=1100.0,
        )

        return PQCBenchmarkComparisonResult(
            baseline=baseline,
            candidate=candidate,
            purpose=purpose,
            operation_comparisons=(operation_comparison,),
        )

    def test_creates_valid_comparison_result(self):
        result = self.create_comparison()

        self.assertEqual(
            result.purpose,
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(
            len(result.operation_comparisons),
            1,
        )

    def test_accepts_missing_operations(self):
        result = PQCBenchmarkComparisonResult(
            baseline=self.create_benchmark(
                CryptographicPurpose.KEY_ESTABLISHMENT
            ),
            candidate=self.create_benchmark(
                CryptographicPurpose.KEY_ESTABLISHMENT
            ),
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            operation_comparisons=(),
            baseline_only_operations=("Decapsulation",),
            candidate_only_operations=("Verification",),
        )

        self.assertEqual(
            result.baseline_only_operations,
            ("Decapsulation",),
        )

        self.assertEqual(
            result.candidate_only_operations,
            ("Verification",),
        )

    def test_accepts_warnings(self):
        result = self.create_comparison()

        warning = PQCBenchmarkWarning(
            warning_type=(
                PQCBenchmarkWarningType.ENVIRONMENT_MISMATCH
            ),
            message="Benchmark environments are different.",
        )

        result_with_warning = PQCBenchmarkComparisonResult(
            baseline=result.baseline,
            candidate=result.candidate,
            purpose=result.purpose,
            operation_comparisons=result.operation_comparisons,
            warnings=(warning,),
        )

        self.assertEqual(len(result_with_warning.warnings), 1)

    def test_rejects_invalid_baseline(self):
        with self.assertRaises(TypeError):
            PQCBenchmarkComparisonResult(
                baseline="invalid",
                candidate=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                operation_comparisons=(),
            )

    def test_rejects_different_purposes(self):
        with self.assertRaisesRegex(
            ValueError,
            "purposes must match",
        ):
            PQCBenchmarkComparisonResult(
                baseline=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                candidate=self.create_benchmark(
                    CryptographicPurpose.DIGITAL_SIGNATURE
                ),
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                operation_comparisons=(),
            )

    def test_rejects_incorrect_comparison_purpose(self):
        with self.assertRaisesRegex(
            ValueError,
            "Comparison purpose",
        ):
            PQCBenchmarkComparisonResult(
                baseline=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                candidate=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                operation_comparisons=(),
            )

    def test_rejects_duplicate_operation_comparisons(self):
        result = self.create_comparison()
        comparison = result.operation_comparisons[0]

        with self.assertRaisesRegex(
            ValueError,
            "must be unique",
        ):
            PQCBenchmarkComparisonResult(
                baseline=result.baseline,
                candidate=result.candidate,
                purpose=result.purpose,
                operation_comparisons=(
                    comparison,
                    comparison,
                ),
            )

    def test_rejects_operation_in_both_missing_lists(self):
        with self.assertRaisesRegex(
            ValueError,
            "both benchmarks",
        ):
            PQCBenchmarkComparisonResult(
                baseline=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                candidate=self.create_benchmark(
                    CryptographicPurpose.KEY_ESTABLISHMENT
                ),
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                operation_comparisons=(),
                baseline_only_operations=("Encapsulation",),
                candidate_only_operations=("Encapsulation",),
            )

    def test_rejects_operation_that_is_both_compared_and_missing(self):
        result = self.create_comparison()
        comparison = result.operation_comparisons[0]

        with self.assertRaisesRegex(
            ValueError,
            "cannot also be compared",
        ):
            PQCBenchmarkComparisonResult(
                baseline=result.baseline,
                candidate=result.candidate,
                purpose=result.purpose,
                operation_comparisons=(comparison,),
                baseline_only_operations=("Key Generation",),
            )

    def test_rejects_invalid_warning_collection(self):
        result = self.create_comparison()

        with self.assertRaises(TypeError):
            PQCBenchmarkComparisonResult(
                baseline=result.baseline,
                candidate=result.candidate,
                purpose=result.purpose,
                operation_comparisons=(),
                warnings=["invalid"],
            )


if __name__ == "__main__":
    unittest.main()