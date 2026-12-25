
from quantumready.pqc.benchmark_comparison_models import (
    PQCBenchmarkOperationComparison,
    PQCBenchmarkComparisonResult,
    PQCBenchmarkWarning,
    PQCBenchmarkWarningType,
)
from quantumready.pqc.benchmark_models import PQCBenchmarkResult


class PQCBenchmarkComparator:
    """Compare the performance of two PQC benchmark results."""

    def compare(
        self,
        baseline: PQCBenchmarkResult,
        candidate: PQCBenchmarkResult,
    ) -> PQCBenchmarkComparisonResult:
        """Compare a candidate benchmark against a baseline."""

        self._validate_benchmarks(baseline, candidate)

        if (
            baseline.configuration.purpose
            != candidate.configuration.purpose
        ):
            raise ValueError(
                "Benchmark results must have the same "
                "cryptographic purpose."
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

        return PQCBenchmarkComparisonResult(
            baseline=baseline,
            candidate=candidate,
            purpose=baseline.configuration.purpose,
            operation_comparisons=operation_comparisons,
            baseline_only_operations=baseline_only,
            candidate_only_operations=candidate_only,
            warnings=warnings,
        )

    @staticmethod
    def _validate_benchmarks(baseline, candidate):
        """Validate benchmark input types."""

        if not isinstance(baseline, PQCBenchmarkResult):
            raise TypeError(
                "Baseline must be a PQCBenchmarkResult."
            )

        if not isinstance(candidate, PQCBenchmarkResult):
            raise TypeError(
                "Candidate must be a PQCBenchmarkResult."
            )

    @staticmethod
    def _compare_operation(baseline, candidate):
        """Calculate performance differences for one operation."""

        absolute_delta = (
            candidate.mean_time_ns - baseline.mean_time_ns
        )

        if baseline.mean_time_ns == 0:
            percentage_change = None
        else:
            percentage_change = (
                absolute_delta / baseline.mean_time_ns
            ) * 100

        return PQCBenchmarkOperationComparison(
            operation_name=baseline.operation_name,
            baseline_mean_time_ns=baseline.mean_time_ns,
            candidate_mean_time_ns=candidate.mean_time_ns,
            absolute_delta_ns=absolute_delta,
            percentage_change=percentage_change,
            baseline_median_time_ns=baseline.median_time_ns,
            candidate_median_time_ns=candidate.median_time_ns,
            baseline_standard_deviation_ns=(
                baseline.standard_deviation_ns
            ),
            candidate_standard_deviation_ns=(
                candidate.standard_deviation_ns
            ),
        )

    @staticmethod
    def _build_warnings(
        baseline,
        candidate,
        operation_comparisons,
    ):
        """Build warnings for differences in benchmark conditions."""

        warnings = []

        if baseline.environment != candidate.environment:
            warnings.append(
                PQCBenchmarkWarning(
                    warning_type=(
                        PQCBenchmarkWarningType.ENVIRONMENT_MISMATCH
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
                PQCBenchmarkWarning(
                    warning_type=(
                        PQCBenchmarkWarningType.ITERATIONS_MISMATCH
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
                PQCBenchmarkWarning(
                    warning_type=(
                        PQCBenchmarkWarningType.WARMUP_MISMATCH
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
                    PQCBenchmarkWarning(
                        warning_type=(
                            PQCBenchmarkWarningType.BASELINE_ZERO_TIME
                        ),
                        message=(
                            f"Baseline mean time for operation "
                            f"'{comparison.operation_name}' is zero. "
                            "Percentage change cannot be calculated."
                        ),
                    )
                )

        return tuple(warnings)


def compare_pqc_benchmarks(
    baseline: PQCBenchmarkResult,
    candidate: PQCBenchmarkResult,
) -> PQCBenchmarkComparisonResult:
    """Convenience function for comparing two PQC benchmarks."""

    return PQCBenchmarkComparator().compare(
        baseline=baseline,
        candidate=candidate,
    )
