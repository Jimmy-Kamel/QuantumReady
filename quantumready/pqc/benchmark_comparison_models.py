from dataclasses import dataclass
from enum import Enum
import math

from quantumready.pqc.benchmark_models import (
    PQCBenchmarkResult,
)
from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
)


class PQCBenchmarkWarningType(Enum):
    """Define warning types for PQC benchmark comparisons."""

    ENVIRONMENT_MISMATCH = "environment_mismatch"
    ITERATIONS_MISMATCH = "iterations_mismatch"
    WARMUP_MISMATCH = "warmup_mismatch"
    BASELINE_ZERO_TIME = "baseline_zero_time"


@dataclass(frozen=True)
class PQCBenchmarkOperationComparison:
    """Represent the comparison of one benchmark operation."""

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

        integer_fields = {
            "Baseline mean time": self.baseline_mean_time_ns,
            "Candidate mean time": self.candidate_mean_time_ns,
            "Absolute delta": self.absolute_delta_ns,
            "Baseline median time": self.baseline_median_time_ns,
            "Candidate median time": self.candidate_median_time_ns,
        }

        for name, value in integer_fields.items():
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be an integer.")

        non_negative_fields = {
            "Baseline mean time": self.baseline_mean_time_ns,
            "Candidate mean time": self.candidate_mean_time_ns,
            "Baseline median time": self.baseline_median_time_ns,
            "Candidate median time": self.candidate_median_time_ns,
        }

        for name, value in non_negative_fields.items():
            if value < 0:
                raise ValueError(f"{name} cannot be negative.")

        expected_delta = (
            self.candidate_mean_time_ns
            - self.baseline_mean_time_ns
        )

        if self.absolute_delta_ns != expected_delta:
            raise ValueError(
                "Absolute delta must equal candidate mean time "
                "minus baseline mean time."
            )

        if self.baseline_mean_time_ns == 0:
            if self.percentage_change is not None:
                raise ValueError(
                    "Percentage change must be None when "
                    "baseline mean time is zero."
                )
        else:
            if (
                not isinstance(self.percentage_change, (int, float))
                or isinstance(self.percentage_change, bool)
            ):
                raise TypeError(
                    "Percentage change must be a number or None."
                )

            if not math.isfinite(self.percentage_change):
                raise ValueError(
                    "Percentage change must be finite."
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
                    "Percentage change does not match "
                    "the benchmark time values."
                )

        deviation_fields = {
            "Baseline standard deviation":
                self.baseline_standard_deviation_ns,
            "Candidate standard deviation":
                self.candidate_standard_deviation_ns,
        }

        for name, value in deviation_fields.items():
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
            ):
                raise TypeError(f"{name} must be a number.")

            if not math.isfinite(value):
                raise ValueError(f"{name} must be finite.")

            if value < 0:
                raise ValueError(f"{name} cannot be negative.")


@dataclass(frozen=True)
class PQCBenchmarkWarning:
    """Represent a warning generated during benchmark comparison."""

    warning_type: PQCBenchmarkWarningType
    message: str

    def __post_init__(self):
        if not isinstance(
            self.warning_type,
            PQCBenchmarkWarningType,
        ):
            raise TypeError(
                "Warning type must be a PQCBenchmarkWarningType."
            )

        if not isinstance(self.message, str):
            raise TypeError("Warning message must be a string.")

        if not self.message.strip():
            raise ValueError("Warning message cannot be empty.")


@dataclass(frozen=True)
class PQCBenchmarkComparisonResult:
    """Represent the complete comparison of two PQC benchmarks."""

    baseline: PQCBenchmarkResult
    candidate: PQCBenchmarkResult
    purpose: CryptographicPurpose
    operation_comparisons: tuple[
        PQCBenchmarkOperationComparison, ...
    ]
    baseline_only_operations: tuple[str, ...] = ()
    candidate_only_operations: tuple[str, ...] = ()
    warnings: tuple[PQCBenchmarkWarning, ...] = ()

    def __post_init__(self):
        if not isinstance(self.baseline, PQCBenchmarkResult):
            raise TypeError(
                "Baseline must be a PQCBenchmarkResult."
            )

        if not isinstance(self.candidate, PQCBenchmarkResult):
            raise TypeError(
                "Candidate must be a PQCBenchmarkResult."
            )

        if not isinstance(self.purpose, CryptographicPurpose):
            raise TypeError(
                "Purpose must be a CryptographicPurpose."
            )

        baseline_purpose = self.baseline.configuration.purpose
        candidate_purpose = self.candidate.configuration.purpose

        if baseline_purpose != candidate_purpose:
            raise ValueError(
                "Baseline and candidate purposes must match."
            )

        if self.purpose != baseline_purpose:
            raise ValueError(
                "Comparison purpose must match benchmark purposes."
            )

        if not isinstance(self.operation_comparisons, tuple):
            raise TypeError(
                "Operation comparisons must be a tuple."
            )

        for comparison in self.operation_comparisons:
            if not isinstance(
                comparison,
                PQCBenchmarkOperationComparison,
            ):
                raise TypeError(
                    "Every operation comparison must be a "
                    "PQCBenchmarkOperationComparison."
                )

        comparison_names = [
            comparison.operation_name
            for comparison in self.operation_comparisons
        ]

        if len(comparison_names) != len(set(comparison_names)):
            raise ValueError(
                "Operation comparison names must be unique."
            )

        self._validate_operation_names(
            self.baseline_only_operations,
            "Baseline-only operations",
        )

        self._validate_operation_names(
            self.candidate_only_operations,
            "Candidate-only operations",
        )

        baseline_only = set(self.baseline_only_operations)
        candidate_only = set(self.candidate_only_operations)
        compared = set(comparison_names)

        if baseline_only & candidate_only:
            raise ValueError(
                "An operation cannot exist only in both benchmarks."
            )

        if baseline_only & compared:
            raise ValueError(
                "A baseline-only operation cannot also be compared."
            )

        if candidate_only & compared:
            raise ValueError(
                "A candidate-only operation cannot also be compared."
            )

        if not isinstance(self.warnings, tuple):
            raise TypeError("Warnings must be a tuple.")

        for warning in self.warnings:
            if not isinstance(warning, PQCBenchmarkWarning):
                raise TypeError(
                    "Every warning must be a PQCBenchmarkWarning."
                )

    @staticmethod
    def _validate_operation_names(names, field_name):
        if not isinstance(names, tuple):
            raise TypeError(f"{field_name} must be a tuple.")

        for name in names:
            if not isinstance(name, str):
                raise TypeError(
                    f"Every item in {field_name} must be a string."
                )

            if not name.strip():
                raise ValueError(
                    f"{field_name} cannot contain empty names."
                )

        if len(names) != len(set(names)):
            raise ValueError(
                f"{field_name} cannot contain duplicate names."
            )