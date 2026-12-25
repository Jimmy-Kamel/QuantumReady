
from dataclasses import dataclass, field

from quantumready.pqc.benchmark_environment import (
    PQCBenchmarkEnvironment,
    collect_benchmark_environment,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)


@dataclass(frozen=True)
class PQCBenchmarkOperationResult:
    """Represent the performance results of one PQC operation."""

    operation_name: str
    iterations: int
    mean_time_ns: int
    median_time_ns: int
    min_time_ns: int
    max_time_ns: int
    standard_deviation_ns: float

    def __post_init__(self):
        if not isinstance(self.operation_name, str):
            raise TypeError("Operation name must be a string.")

        if not self.operation_name.strip():
            raise ValueError("Operation name cannot be empty.")

        if (
            not isinstance(self.iterations, int)
            or isinstance(self.iterations, bool)
        ):
            raise TypeError("Iterations must be an integer.")

        if self.iterations <= 0:
            raise ValueError("Iterations must be greater than zero.")

        time_values = {
            "Mean time": self.mean_time_ns,
            "Median time": self.median_time_ns,
            "Minimum time": self.min_time_ns,
            "Maximum time": self.max_time_ns,
        }

        for name, value in time_values.items():
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError(f"{name} must be an integer.")

            if value < 0:
                raise ValueError(f"{name} cannot be negative.")

        if self.min_time_ns > self.max_time_ns:
            raise ValueError(
                "Minimum time cannot exceed maximum time."
            )

        if not (
            self.min_time_ns
            <= self.median_time_ns
            <= self.max_time_ns
        ):
            raise ValueError(
                "Median time must be between minimum and maximum."
            )

        if not (
            self.min_time_ns
            <= self.mean_time_ns
            <= self.max_time_ns
        ):
            raise ValueError(
                "Mean time must be between minimum and maximum."
            )

        if (
            not isinstance(
                self.standard_deviation_ns,
                (int, float),
            )
            or isinstance(self.standard_deviation_ns, bool)
        ):
            raise TypeError(
                "Standard deviation must be a number."
            )

        if self.standard_deviation_ns < 0:
            raise ValueError(
                "Standard deviation cannot be negative."
            )


@dataclass(frozen=True)
class PQCBenchmarkResult:
    """Represent the complete performance benchmark result."""

    configuration: PQCMigrationConfiguration
    operations: tuple[PQCBenchmarkOperationResult, ...]
    environment: PQCBenchmarkEnvironment = field(
        default_factory=collect_benchmark_environment
    )
    iterations: int | None = None
    warmup_iterations: int | None = None

    def __post_init__(self):
        if not isinstance(
            self.configuration,
            PQCMigrationConfiguration,
        ):
            raise TypeError(
                "Configuration must be a PQCMigrationConfiguration."
            )

        if not isinstance(self.operations, tuple):
            raise TypeError("Operations must be a tuple.")

        if not self.operations:
            raise ValueError(
                "At least one benchmark operation is required."
            )

        for operation in self.operations:
            if not isinstance(
                operation,
                PQCBenchmarkOperationResult,
            ):
                raise TypeError(
                    "Every operation must be a "
                    "PQCBenchmarkOperationResult."
                )

        operation_names = [
            operation.operation_name
            for operation in self.operations
        ]

        if len(operation_names) != len(set(operation_names)):
            raise ValueError(
                "Benchmark operation names must be unique."
            )

        operation_iterations = {
            operation.iterations
            for operation in self.operations
        }

        if len(operation_iterations) != 1:
            raise ValueError(
                "All benchmark operations must use the same "
                "number of iterations."
            )

        inferred_iterations = next(iter(operation_iterations))

        if self.iterations is None:
            object.__setattr__(
                self,
                "iterations",
                inferred_iterations,
            )
        else:
            if (
                not isinstance(self.iterations, int)
                or isinstance(self.iterations, bool)
            ):
                raise TypeError("Iterations must be an integer.")

            if self.iterations <= 0:
                raise ValueError(
                    "Iterations must be greater than zero."
                )

            if self.iterations != inferred_iterations:
                raise ValueError(
                    "Benchmark iterations must match the "
                    "operation iterations."
                )

        if self.warmup_iterations is not None:
            if (
                not isinstance(self.warmup_iterations, int)
                or isinstance(self.warmup_iterations, bool)
            ):
                raise TypeError(
                    "Warm-up iterations must be an integer."
                )

            if self.warmup_iterations < 0:
                raise ValueError(
                    "Warm-up iterations cannot be negative."
                )

        if not isinstance(
            self.environment,
            PQCBenchmarkEnvironment,
        ):
            raise TypeError(
                "Environment must be a PQCBenchmarkEnvironment."
            )
