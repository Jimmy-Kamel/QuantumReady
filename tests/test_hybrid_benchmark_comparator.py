
import unittest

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
from quantumready.pqc.hybrid_benchmark_comparator import (
    HybridBenchmarkComparator,
)
from quantumready.pqc.hybrid_benchmark_models import (
    HybridBenchmarkComparisonResult,
    HybridBenchmarkWarningType,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


class TestHybridBenchmarkComparator(unittest.TestCase):

    def setUp(self):
        self.comparator = HybridBenchmarkComparator()

        self.environment = PQCBenchmarkEnvironment(
            python_version="3.14.3",
            python_implementation="CPython",
            operating_system="Windows",
            operating_system_version="Test OS Version",
            architecture="AMD64",
            processor="Test CPU",
            liboqs_version="0.15.0",
            liboqs_python_version="0.16.0.2",
        )

        self.configuration = self.create_configuration()

        self.baseline = self.create_classical_result()
        self.candidate = self.create_pqc_result()

    @staticmethod
    def create_configuration(
        classical_algorithm="ECDSA-P256",
        purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
    ):
        resolution = PQCResolution(
            algorithm_name="ML-DSA",
            parameter_set_name="ML-DSA-65",
            oqs_mechanism_name="ML-DSA-65",
            security_category=3,
        )

        return PQCMigrationConfiguration(
            classical_algorithm=classical_algorithm,
            purpose=purpose,
            pqc_algorithm="ML-DSA",
            parameter_set="ML-DSA-65",
            resolution=resolution,
        )

    @staticmethod
    def create_classical_operation(
        name,
        mean=1.0,
        median=0.9,
        minimum=0.8,
        maximum=1.2,
        stddev=0.1,
        iterations=10,
    ):
        return ClassicalBenchmarkOperationResult(
            operation_name=name,
            iterations=iterations,
            mean_time_ms=mean,
            median_time_ms=median,
            min_time_ms=minimum,
            max_time_ms=maximum,
            stddev_time_ms=stddev,
        )

    def create_classical_result(
        self,
        operations=None,
        algorithm_name="ECDSA-P256",
        iterations=10,
        warmup_iterations=2,
    ):
        if operations is None:
            operations = (
                self.create_classical_operation(
                    "Key Generation",
                    iterations=iterations,
                ),
                self.create_classical_operation(
                    "Signing",
                    iterations=iterations,
                ),
                self.create_classical_operation(
                    "Verification",
                    iterations=iterations,
                ),
            )

        return ClassicalBenchmarkResult(
            algorithm_name=algorithm_name,
            operations=operations,
            public_key_size_bytes=91,
            private_key_size_bytes=138,
            signature_size_bytes=72,
            iterations=iterations,
            warmup_iterations=warmup_iterations,
            python_version="3.14.3",
            python_implementation="CPython",
            operating_system="Windows",
            operating_system_version="Test OS Version",
            architecture="AMD64",
            processor="Test CPU",
            cryptography_version="51.0.1",
            cryptography_backend_version="OpenSSL 4.1.1",
        )

    @staticmethod
    def create_pqc_operation(
        name,
        mean=2_000_000,
        median=1_900_000,
        minimum=1_800_000,
        maximum=2_200_000,
        stddev=100_000,
        iterations=10,
    ):
        return PQCBenchmarkOperationResult(
            operation_name=name,
            iterations=iterations,
            mean_time_ns=mean,
            median_time_ns=median,
            min_time_ns=minimum,
            max_time_ns=maximum,
            standard_deviation_ns=stddev,
        )

    def create_pqc_result(
        self,
        operations=None,
        configuration=None,
        iterations=10,
        warmup_iterations=2,
        environment=None,
    ):
        if operations is None:
            operations = (
                self.create_pqc_operation(
                    "Key Generation",
                    iterations=iterations,
                ),
                self.create_pqc_operation(
                    "Signing",
                    iterations=iterations,
                ),
                self.create_pqc_operation(
                    "Verification",
                    iterations=iterations,
                ),
            )

        return PQCBenchmarkResult(
            configuration=configuration or self.configuration,
            operations=operations,
            environment=environment or self.environment,
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

    def test_returns_hybrid_comparison_result(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        self.assertIsInstance(
            result,
            HybridBenchmarkComparisonResult,
        )

    def test_preserves_original_benchmarks_and_configuration(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        self.assertIs(result.baseline, self.baseline)
        self.assertIs(result.candidate, self.candidate)
        self.assertIs(result.configuration, self.configuration)

    def test_compares_operations_in_baseline_order(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        names = tuple(
            comparison.operation_name
            for comparison in result.operation_comparisons
        )

        self.assertEqual(
            names,
            (
                "Key Generation",
                "Signing",
                "Verification",
            ),
        )

    def test_converts_classical_mean_time_from_ms_to_ns(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(
            comparison.baseline_mean_time_ns,
            1_000_000,
        )

    def test_converts_classical_median_time_from_ms_to_ns(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(
            comparison.baseline_median_time_ns,
            900_000,
        )

    def test_converts_classical_standard_deviation_to_ns(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertAlmostEqual(
            comparison.baseline_standard_deviation_ns,
            100_000,
        )

    def test_preserves_candidate_pqc_times_in_ns(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(
            comparison.candidate_mean_time_ns,
            2_000_000,
        )

        self.assertEqual(
            comparison.candidate_median_time_ns,
            1_900_000,
        )

        self.assertEqual(
            comparison.candidate_standard_deviation_ns,
            100_000,
        )

    def test_calculates_absolute_delta_correctly(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(
            comparison.absolute_delta_ns,
            1_000_000,
        )

    def test_calculates_percentage_change_correctly(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertAlmostEqual(
            comparison.percentage_change,
            100.0,
        )

    def test_negative_delta_when_candidate_is_faster(self):
        candidate_operations = (
            self.create_pqc_operation(
                "Key Generation",
                mean=500_000,
                median=450_000,
                minimum=400_000,
                maximum=600_000,
                stddev=50_000,
            ),
        )

        baseline_operations = (
            self.create_classical_operation(
                "Key Generation",
                mean=1.0,
                median=0.9,
            ),
        )

        baseline = self.create_classical_result(
            operations=baseline_operations,
        )

        candidate = self.create_pqc_result(
            operations=candidate_operations,
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertEqual(
            comparison.absolute_delta_ns,
            -500_000,
        )

        self.assertAlmostEqual(
            comparison.percentage_change,
            -50.0,
        )

    def test_zero_baseline_time_returns_none_percentage(self):
        baseline_operations = (
            self.create_classical_operation(
                "Key Generation",
                mean=0.0,
                median=0.0,
                minimum=0.0,
                maximum=0.0,
                stddev=0.0,
            ),
        )

        baseline = self.create_classical_result(
            operations=baseline_operations,
        )

        candidate_operations = (
            self.create_pqc_operation(
                "Key Generation",
            ),
        )

        candidate = self.create_pqc_result(
            operations=candidate_operations,
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        comparison = result.operation_comparisons[0]

        self.assertIsNone(
            comparison.percentage_change,
        )

        warning_types = tuple(
            warning.warning_type
            for warning in result.warnings
        )

        self.assertIn(
            HybridBenchmarkWarningType.BASELINE_ZERO_TIME,
            warning_types,
        )

    def test_identifies_baseline_only_operations(self):
        baseline_operations = (
            self.create_classical_operation("Key Generation"),
            self.create_classical_operation("Signing"),
            self.create_classical_operation("Verification"),
            self.create_classical_operation("Extra Classical"),
        )

        baseline = self.create_classical_result(
            operations=baseline_operations,
        )

        result = self.comparator.compare(
            baseline,
            self.candidate,
        )

        self.assertEqual(
            result.baseline_only_operations,
            ("Extra Classical",),
        )

    def test_identifies_candidate_only_operations(self):
        candidate_operations = (
            self.create_pqc_operation("Key Generation"),
            self.create_pqc_operation("Signing"),
            self.create_pqc_operation("Verification"),
            self.create_pqc_operation("Extra PQC"),
        )

        candidate = self.create_pqc_result(
            operations=candidate_operations,
        )

        result = self.comparator.compare(
            self.baseline,
            candidate,
        )

        self.assertEqual(
            result.candidate_only_operations,
            ("Extra PQC",),
        )

    def test_handles_no_common_operations(self):
        baseline_operations = (
            self.create_classical_operation(
                "Classical Operation",
            ),
        )

        candidate_operations = (
            self.create_pqc_operation(
                "PQC Operation",
            ),
        )

        baseline = self.create_classical_result(
            operations=baseline_operations,
        )

        candidate = self.create_pqc_result(
            operations=candidate_operations,
        )

        result = self.comparator.compare(
            baseline,
            candidate,
        )

        self.assertEqual(
            result.operation_comparisons,
            (),
        )

        self.assertEqual(
            result.baseline_only_operations,
            ("Classical Operation",),
        )

        self.assertEqual(
            result.candidate_only_operations,
            ("PQC Operation",),
        )

    def test_matching_environments_do_not_generate_warning(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        warning_types = tuple(
            warning.warning_type
            for warning in result.warnings
        )

        self.assertNotIn(
            HybridBenchmarkWarningType.ENVIRONMENT_MISMATCH,
            warning_types,
        )

    def test_different_environments_generate_warning(self):
        different_environment = PQCBenchmarkEnvironment(
            python_version="3.13.0",
            python_implementation="CPython",
            operating_system="Linux",
            operating_system_version="Test Linux",
            architecture="x86_64",
            processor="Different CPU",
            liboqs_version="0.15.0",
            liboqs_python_version="0.16.0.2",
        )

        candidate = self.create_pqc_result(
            environment=different_environment,
        )

        result = self.comparator.compare(
            self.baseline,
            candidate,
        )

        warning_types = tuple(
            warning.warning_type
            for warning in result.warnings
        )

        self.assertIn(
            HybridBenchmarkWarningType.ENVIRONMENT_MISMATCH,
            warning_types,
        )

    def test_different_iteration_counts_generate_warning(self):
        candidate_operations = (
            self.create_pqc_operation(
                "Key Generation",
                iterations=20,
            ),
            self.create_pqc_operation(
                "Signing",
                iterations=20,
            ),
            self.create_pqc_operation(
                "Verification",
                iterations=20,
            ),
        )

        candidate = self.create_pqc_result(
            operations=candidate_operations,
            iterations=20,
        )

        result = self.comparator.compare(
            self.baseline,
            candidate,
        )

        warning_types = tuple(
            warning.warning_type
            for warning in result.warnings
        )

        self.assertIn(
            HybridBenchmarkWarningType.ITERATIONS_MISMATCH,
            warning_types,
        )

    def test_different_warmup_counts_generate_warning(self):
        candidate = self.create_pqc_result(
            warmup_iterations=5,
        )

        result = self.comparator.compare(
            self.baseline,
            candidate,
        )

        warning_types = tuple(
            warning.warning_type
            for warning in result.warnings
        )

        self.assertIn(
            HybridBenchmarkWarningType.WARMUP_MISMATCH,
            warning_types,
        )

    def test_rejects_invalid_baseline_type(self):
        with self.assertRaises(TypeError):
            self.comparator.compare(
                object(),
                self.candidate,
            )

    def test_rejects_invalid_candidate_type(self):
        with self.assertRaises(TypeError):
            self.comparator.compare(
                self.baseline,
                object(),
            )

    def test_rejects_mismatched_classical_algorithm(self):
        configuration = self.create_configuration(
            classical_algorithm="RSA",
        )

        candidate = self.create_pqc_result(
            configuration=configuration,
        )

        with self.assertRaises(ValueError):
            self.comparator.compare(
                self.baseline,
                candidate,
            )

    def test_rejects_non_digital_signature_purpose(self):
        configuration = self.create_configuration(
            purpose=CryptographicPurpose.HASHING,
        )

        candidate = self.create_pqc_result(
            configuration=configuration,
        )

        with self.assertRaises(ValueError):
            self.comparator.compare(
                self.baseline,
                candidate,
            )

    def test_classical_key_sizes_remain_accessible(self):
        result = self.comparator.compare(
            self.baseline,
            self.candidate,
        )

        self.assertEqual(
            result.baseline.public_key_size_bytes,
            91,
        )

        self.assertEqual(
            result.baseline.private_key_size_bytes,
            138,
        )

        self.assertEqual(
            result.baseline.signature_size_bytes,
            72,
        )


if __name__ == "__main__":
    unittest.main()
