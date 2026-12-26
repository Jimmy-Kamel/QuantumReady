
from quantumready.pqc.classical_benchmark_models import (
    ClassicalBenchmarkResult,
)
from quantumready.pqc.benchmark_models import PQCBenchmarkResult
from quantumready.pqc.hybrid_benchmark_models import (
    HybridBenchmarkComparisonResult,
    HybridBenchmarkOperationComparison,
    HybridBenchmarkWarning,
    HybridBenchmarkWarningType,
)
from quantumready.pqc.mapping_models import CryptographicPurpose


class HybridBenchmarkComparator:
    """Compare classical and post-quantum digital signature benchmarks."""

    NANOSECONDS_PER_MILLISECOND = 1_000_000

    def compare(
        self,
        baseline: ClassicalBenchmarkResult,
        candidate: PQCBenchmarkResult,
    ) -> HybridBenchmarkComparisonResult:
        """Compare a classical benchmark against a PQC benchmark."""

        self._validate_benchmarks(baseline, candidate)

        configuration = candidate.configuration

        if configuration.purpose != CryptographicPurpose.DIGITAL_SIGNATURE:
            raise ValueError(
                "Hybrid benchmark comparison only supports "
                "digital signature algorithms."
            )

        if configuration.classical_algorithm != baseline.algorithm_name:
            raise ValueError(
                "The classical benchmark algorithm must match "
                "the configured classical algorithm."
            )

        baseline_operations = {
            operation.operation_name: operation
            for operation in baseline.operations
        }

        candidate_operations = {
            operation.operation_name: operation
            for operation in candidate.operations
        }

        baseline_names = set(baseline_operations)
        candidate_names = set(candidate_operations)

        common_names = [
            operation.operation_name
            for operation in baseline.operations
            if operation.operation_name in candidate_names
        ]

        baseline_only = tuple(
            operation.operation_name
            for operation in baseline.operations
            if operation.operation_name not in candidate_names
        )

        candidate_only = tuple(
            operation.operation_name
            for operation in candidate.operations
            if operation.operation_name not in baseline_names
        )

        operation_comparisons = tuple(
            self._compare_operation(
                baseline_operations[name],
                candidate_operations[name],
            )
            for name in common_names
        )

        warnings = self._build_warnings(
            baseline,
            candidate,
            operation_comparisons,
        )

        return HybridBenchmarkComparisonResult(
            configuration=configuration,
            baseline=baseline,
            candidate=candidate,
            operation_comparisons=operation_comparisons,
            baseline_only_operations=baseline_only,
            candidate_only_operations=candidate_only,
            warnings=warnings,
        )

    @staticmethod
    def _validate_benchmarks(baseline, candidate):
        """Validate benchmark input types."""

        if not isinstance(baseline, ClassicalBenchmarkResult):
            raise TypeError(
                "Baseline must be a ClassicalBenchmarkResult."
            )

        if not isinstance(candidate, PQCBenchmarkResult):
            raise TypeError(
                "Candidate must be a PQCBenchmarkResult."
            )

    @classmethod
    def _milliseconds_to_nanoseconds(cls, value):
        """Convert milliseconds to integer nanoseconds."""

        return round(
            value * cls.NANOSECONDS_PER_MILLISECOND
        )

    @classmethod
    def _compare_operation(cls, baseline, candidate):
        """Calculate performance differences for one operation."""

        baseline_mean_ns = cls._milliseconds_to_nanoseconds(
            baseline.mean_time_ms
        )

        candidate_mean_ns = candidate.mean_time_ns

        baseline_median_ns = cls._milliseconds_to_nanoseconds(
            baseline.median_time_ms
        )

        baseline_stddev_ns = (
            baseline.stddev_time_ms
            * cls.NANOSECONDS_PER_MILLISECOND
        )

        absolute_delta = (
            candidate_mean_ns - baseline_mean_ns
        )

        if baseline_mean_ns == 0:
            percentage_change = None
        else:
            percentage_change = (
                absolute_delta / baseline_mean_ns
            ) * 100

        return HybridBenchmarkOperationComparison(
            operation_name=baseline.operation_name,
            baseline_mean_time_ns=baseline_mean_ns,
            candidate_mean_time_ns=candidate_mean_ns,
            absolute_delta_ns=absolute_delta,
            percentage_change=percentage_change,
            baseline_median_time_ns=baseline_median_ns,
            candidate_median_time_ns=candidate.median_time_ns,
            baseline_standard_deviation_ns=baseline_stddev_ns,
            candidate_standard_deviation_ns=(
                candidate.standard_deviation_ns
            ),
        )

    @staticmethod
    def _environments_match(baseline, candidate):
        """Compare environment fields shared by both benchmarks."""

        shared_fields = (
            "python_version",
            "python_implementation",
            "operating_system",
            "operating_system_version",
            "architecture",
            "processor",
        )

        return all(
            getattr(baseline, field_name)
            == getattr(candidate, field_name)
            for field_name in shared_fields
        )

    @classmethod
    def _build_warnings(
        cls,
        baseline,
        candidate,
        operation_comparisons,
    ):
        """Build warnings for differences in benchmark conditions."""

        warnings = []

        if not cls._environments_match(
            baseline,
            candidate.environment,
        ):
            warnings.append(
                HybridBenchmarkWarning(
                    warning_type=(
                        HybridBenchmarkWarningType.ENVIRONMENT_MISMATCH
                    ),
                    message=(
                        "Baseline and candidate benchmarks were "
                        "collected in different environments. "
                        "Performance comparisons may not be "
                        "directly representative."
                    ),
                )
            )

        if baseline.iterations != candidate.iterations:
            warnings.append(
                HybridBenchmarkWarning(
                    warning_type=(
                        HybridBenchmarkWarningType.ITERATIONS_MISMATCH
                    ),
                    message=(
                        "Baseline and candidate benchmarks use "
                        "different iteration counts."
                    ),
                )
            )

        if (
            baseline.warmup_iterations
            != candidate.warmup_iterations
        ):
            warnings.append(
                HybridBenchmarkWarning(
                    warning_type=(
                        HybridBenchmarkWarningType.WARMUP_MISMATCH
                    ),
                    message=(
                        "Baseline and candidate benchmarks use "
                        "different warm-up iteration counts."
                    ),
                )
            )

        for comparison in operation_comparisons:
            if comparison.baseline_mean_time_ns == 0:
                warnings.append(
                    HybridBenchmarkWarning(
                        warning_type=(
                            HybridBenchmarkWarningType.BASELINE_ZERO_TIME
                        ),
                        message=(
                            f"Baseline mean time for operation "
                            f"'{comparison.operation_name}' is zero. "
                            "Percentage change cannot be calculated."
                        ),
                    )
                )

        return tuple(warnings)


def compare_hybrid_benchmarks(
    baseline: ClassicalBenchmarkResult,
    candidate: PQCBenchmarkResult,
) -> HybridBenchmarkComparisonResult:
    """Convenience function for comparing classical and PQC benchmarks."""

    return HybridBenchmarkComparator().compare(
        baseline=baseline,
        candidate=candidate,
    )
