
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class ClassicalBenchmarkOperationResult:
    """Performance statistics for one classical cryptographic operation."""

    operation_name: str
    iterations: int
    mean_time_ms: float
    median_time_ms: float
    min_time_ms: float
    max_time_ms: float
    stddev_time_ms: float

    def __post_init__(self):
        if not isinstance(self.operation_name, str):
            raise TypeError("Operation name must be a string.")

        if not self.operation_name.strip():
            raise ValueError("Operation name cannot be empty.")

        if (
            isinstance(self.iterations, bool)
            or not isinstance(self.iterations, int)
        ):
            raise TypeError("Iterations must be an integer.")

        if self.iterations <= 0:
            raise ValueError("Iterations must be greater than zero.")

        timing_fields = (
            "mean_time_ms",
            "median_time_ms",
            "min_time_ms",
            "max_time_ms",
            "stddev_time_ms",
        )

        for field_name in timing_fields:
            value = getattr(self, field_name)

            if isinstance(value, bool) or not isinstance(
                value,
                (int, float),
            ):
                raise TypeError(
                    f"{field_name} must be a number."
                )

            if not math.isfinite(value):
                raise ValueError(
                    f"{field_name} must be finite."
                )

            if value < 0:
                raise ValueError(
                    f"{field_name} cannot be negative."
                )

        if self.min_time_ms > self.median_time_ms:
            raise ValueError(
                "Minimum time cannot exceed median time."
            )

        if self.median_time_ms > self.max_time_ms:
            raise ValueError(
                "Median time cannot exceed maximum time."
            )

        if not (
            self.min_time_ms
            <= self.mean_time_ms
            <= self.max_time_ms
        ):
            raise ValueError(
                "Mean time must be between minimum and maximum."
            )


@dataclass(frozen=True)
class ClassicalBenchmarkResult:
    """Complete benchmark result for a classical signature algorithm."""

    algorithm_name: str
    operations: tuple

    public_key_size_bytes: int
    private_key_size_bytes: int
    signature_size_bytes: int

    iterations: int
    warmup_iterations: int

    python_version: str
    python_implementation: str
    operating_system: str
    operating_system_version: str
    architecture: str
    processor: str

    cryptography_version: str
    cryptography_backend_version: str

    def __post_init__(self):
        if not isinstance(self.algorithm_name, str):
            raise TypeError("Algorithm name must be a string.")

        if not self.algorithm_name.strip():
            raise ValueError("Algorithm name cannot be empty.")

        if not isinstance(self.operations, tuple):
            raise TypeError("Operations must be a tuple.")

        if not self.operations:
            raise ValueError("At least one operation is required.")

        for operation in self.operations:
            if not isinstance(
                operation,
                ClassicalBenchmarkOperationResult,
            ):
                raise TypeError(
                    "Every operation must be a "
                    "ClassicalBenchmarkOperationResult."
                )

        operation_names = [
            operation.operation_name
            for operation in self.operations
        ]

        if len(operation_names) != len(set(operation_names)):
            raise ValueError(
                "Operation names must be unique."
            )

        if any(
            operation.iterations != self.iterations
            for operation in self.operations
        ):
            raise ValueError(
                "All operations must use the same iteration count."
            )

        integer_fields = (
            "public_key_size_bytes",
            "private_key_size_bytes",
            "signature_size_bytes",
            "iterations",
            "warmup_iterations",
        )

        for field_name in integer_fields:
            value = getattr(self, field_name)

            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(
                    f"{field_name} must be an integer."
                )

        size_fields = (
            "public_key_size_bytes",
            "private_key_size_bytes",
            "signature_size_bytes",
        )

        for field_name in size_fields:
            if getattr(self, field_name) <= 0:
                raise ValueError(
                    f"{field_name} must be greater than zero."
                )

        if self.iterations <= 0:
            raise ValueError(
                "Iterations must be greater than zero."
            )

        if self.warmup_iterations < 0:
            raise ValueError(
                "Warmup iterations cannot be negative."
            )

        string_fields = (
            "python_version",
            "python_implementation",
            "operating_system",
            "operating_system_version",
            "architecture",
            "processor",
            "cryptography_version",
            "cryptography_backend_version",
        )

        for field_name in string_fields:
            value = getattr(self, field_name)

            if not isinstance(value, str):
                raise TypeError(
                    f"{field_name} must be a string."
                )

            if not value.strip():
                raise ValueError(
                    f"{field_name} cannot be empty."
                )
