
from dataclasses import dataclass
from enum import Enum
import math

from quantumready.pqc.classical_benchmark_models import (
    ClassicalBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.benchmark_models import PQCBenchmarkResult


class HybridBenchmarkWarningType(Enum):
    """Represent warnings produced during hybrid benchmark comparison."""

    ENVIRONMENT_MISMATCH = "environment_mismatch"
    ITERATIONS_MISMATCH = "iterations_mismatch"
    WARMUP_MISMATCH = "warmup_mismatch"
    BASELINE_ZERO_TIME = "baseline_zero_time"


@dataclass(frozen=True)
class HybridBenchmarkOperationComparison:
    """Store the comparison of one classical and one PQC operation."""

    operation_name: str
    baseline_mean_time_ns: int
    candidate_mean_time_ns: int
    absolute_delta_ns: int
    percentage_change: float | None
    baseline_median_time_ns: int
    candidate_median_time_ns: int
    baseline_standard_deviation_ns: float
    candidate_standard_deviation_ns: float

    def __post_init__(self):
        if not isinstance(self.operation_name, str):
            raise TypeError("Operation name must be a string.")

        if not self.operation_name.strip():
            raise ValueError("Operation name cannot be empty.")

        integer_fields = (
            "baseline_mean_time_ns",
            "candidate_mean_time_ns",
            "absolute_delta_ns",
            "baseline_median_time_ns",
            "candidate_median_time_ns",
        )

        for field_name in integer_fields:
            value = getattr(self, field_name)

            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(
                    f"{field_name} must be an integer."
                )

            if field_name != "absolute_delta_ns" and value < 0:
                raise ValueError(
                    f"{field_name} cannot be negative."
                )

        expected_delta = (
            self.candidate_mean_time_ns
            - self.baseline_mean_time_ns
        )

        if self.absolute_delta_ns != expected_delta:
            raise ValueError(
                "Absolute delta must equal candidate mean time "
                "minus baseline mean time."
            )

        if self.percentage_change is not None:
            if isinstance(self.percentage_change, bool) or not isinstance(
                self.percentage_change, (int, float)
            ):
                raise TypeError(
                    "Percentage change must be numeric or None."
                )

            if not math.isfinite(self.percentage_change):
                raise ValueError(
                    "Percentage change must be finite."
                )

            if self.baseline_mean_time_ns == 0:
                raise ValueError(
                    "Percentage change cannot be calculated "
                    "when baseline mean time is zero."
                )

            expected_percentage = (
                expected_delta
                / self.baseline_mean_time_ns
            ) * 100

            if not math.isclose(
                self.percentage_change,
                expected_percentage,
                rel_tol=1e-9,
                abs_tol=1e-9,
            ):
                raise ValueError(
                    "Percentage change does not match the "
                    "provided timing values."
                )

        for field_name in (
            "baseline_standard_deviation_ns",
            "candidate_standard_deviation_ns",
        ):
            value = getattr(self, field_name)

            if isinstance(value, bool) or not isinstance(
                value, (int, float)
            ):
                raise TypeError(
                    f"{field_name} must be numeric."
                )

            if not math.isfinite(value):
                raise ValueError(
                    f"{field_name} must be finite."
                )

            if value < 0:
                raise ValueError(
                    f"{field_name} cannot be negative."
                )


@dataclass(frozen=True)
class HybridBenchmarkWarning:
    """Represent a warning associated with a hybrid comparison."""

    warning_type: HybridBenchmarkWarningType
    message: str

    def __post_init__(self):
        if not isinstance(
            self.warning_type,
            HybridBenchmarkWarningType,
        ):
            raise TypeError(
                "Warning type must be a HybridBenchmarkWarningType."
            )

        if not isinstance(self.message, str):
            raise TypeError("Warning message must be a string.")

        if not self.message.strip():
            raise ValueError("Warning message cannot be empty.")


@dataclass(frozen=True)
class HybridBenchmarkComparisonResult:
    """Store the result of a classical-to-PQC benchmark comparison."""

    configuration: PQCMigrationConfiguration
    baseline: ClassicalBenchmarkResult
    candidate: PQCBenchmarkResult
    operation_comparisons: tuple[
        HybridBenchmarkOperationComparison, ...
    ]
    baseline_only_operations: tuple[str, ...] = ()
    candidate_only_operations: tuple[str, ...] = ()
    warnings: tuple[HybridBenchmarkWarning, ...] = ()

    def __post_init__(self):
        if not isinstance(
            self.configuration,
            PQCMigrationConfiguration,
        ):
            raise TypeError(
                "Configuration must be a PQCMigrationConfiguration."
            )

        if not isinstance(
            self.baseline,
            ClassicalBenchmarkResult,
        ):
            raise TypeError(
                "Baseline must be a ClassicalBenchmarkResult."
            )

        if not isinstance(
            self.candidate,
            PQCBenchmarkResult,
        ):
            raise TypeError(
                "Candidate must be a PQCBenchmarkResult."
            )

        if (
            self.configuration.purpose
            != CryptographicPurpose.DIGITAL_SIGNATURE
        ):
            raise ValueError(
                "Hybrid benchmark comparison only supports "
                "digital signature algorithms."
            )

        if not isinstance(self.operation_comparisons, tuple):
            raise TypeError(
                "Operation comparisons must be a tuple."
            )

        for comparison in self.operation_comparisons:
            if not isinstance(
                comparison,
                HybridBenchmarkOperationComparison,
            ):
                raise TypeError(
                    "Each operation comparison must be a "
                    "HybridBenchmarkOperationComparison."
                )

        operation_names = tuple(
            comparison.operation_name
            for comparison in self.operation_comparisons
        )

        if len(operation_names) != len(set(operation_names)):
            raise ValueError(
                "Operation comparison names must be unique."
            )

        for field_name in (
            "baseline_only_operations",
            "candidate_only_operations",
        ):
            operations = getattr(self, field_name)

            if not isinstance(operations, tuple):
                raise TypeError(
                    f"{field_name} must be a tuple."
                )

            for operation_name in operations:
                if not isinstance(operation_name, str):
                    raise TypeError(
                        f"Values in {field_name} must be strings."
                    )

                if not operation_name.strip():
                    raise ValueError(
                        f"Values in {field_name} cannot be empty."
                    )

            if len(operations) != len(set(operations)):
                raise ValueError(
                    f"Values in {field_name} must be unique."
                )

        if not isinstance(self.warnings, tuple):
            raise TypeError("Warnings must be a tuple.")

        for warning in self.warnings:
            if not isinstance(warning, HybridBenchmarkWarning):
                raise TypeError(
                    "Each warning must be a HybridBenchmarkWarning."
                )

        comparison_names = set(operation_names)
        baseline_only = set(self.baseline_only_operations)
        candidate_only = set(self.candidate_only_operations)

        if comparison_names & baseline_only:
            raise ValueError(
                "Compared operations cannot also be baseline-only."
            )

        if comparison_names & candidate_only:
            raise ValueError(
                "Compared operations cannot also be candidate-only."
            )

        if baseline_only & candidate_only:
            raise ValueError(
                "An operation cannot be exclusive to both benchmarks."
            )
