
from dataclasses import dataclass

from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)


@dataclass(frozen=True)
class PQCMigrationCheckResult:
    """Represent the result of an individual migration check."""

    check_name: str
    passed: bool
    message: str

    def __post_init__(self):
        if not isinstance(self.check_name, str):
            raise TypeError("Check name must be a string.")

        if not self.check_name.strip():
            raise ValueError("Check name cannot be empty.")

        if not isinstance(self.passed, bool):
            raise TypeError("Passed must be a boolean.")

        if not isinstance(self.message, str):
            raise TypeError("Message must be a string.")

        if not self.message.strip():
            raise ValueError("Message cannot be empty.")


@dataclass(frozen=True)
class PQCMigrationTestResult:
    """Represent the complete result of a PQC migration test."""

    configuration: PQCMigrationConfiguration
    checks: tuple[PQCMigrationCheckResult, ...]

    def __post_init__(self):
        if not isinstance(
            self.configuration,
            PQCMigrationConfiguration,
        ):
            raise TypeError(
                "Configuration must be a PQCMigrationConfiguration."
            )

        if not isinstance(self.checks, tuple):
            raise TypeError("Checks must be a tuple.")

        if not self.checks:
            raise ValueError(
                "At least one migration check result is required."
            )

        for check in self.checks:
            if not isinstance(check, PQCMigrationCheckResult):
                raise TypeError(
                    "Every check must be a PQCMigrationCheckResult."
                )

        check_names = [check.check_name for check in self.checks]

        if len(check_names) != len(set(check_names)):
            raise ValueError(
                "Migration check names must be unique."
            )

    @property
    def passed(self):
        """Return whether all migration checks passed."""
        return all(check.passed for check in self.checks)
