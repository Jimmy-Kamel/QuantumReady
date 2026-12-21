
from dataclasses import dataclass
from enum import Enum

from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
)


class EquivalenceStatus(Enum):
    """Represent the overall migration compatibility status."""

    COMPATIBLE = "compatible"
    PARTIALLY_COMPATIBLE = "partially_compatible"
    INCOMPATIBLE = "incompatible"
    CONTEXT_REQUIRED = "context_required"


class EquivalenceCheckStatus(Enum):
    """Represent the result of an individual compatibility check."""

    PASSED = "passed"
    FAILED = "failed"
    CONTEXT_REQUIRED = "context_required"


@dataclass(frozen=True)
class EquivalenceCheckResult:
    """Represent an individual cryptographic compatibility check."""

    check_name: str
    status: EquivalenceCheckStatus
    message: str

    def __post_init__(self):
        if not isinstance(self.check_name, str):
            raise TypeError("Check name must be a string.")

        if not self.check_name.strip():
            raise ValueError("Check name cannot be empty.")

        if not isinstance(self.status, EquivalenceCheckStatus):
            raise TypeError(
                "Status must be an EquivalenceCheckStatus."
            )

        if not isinstance(self.message, str):
            raise TypeError("Message must be a string.")

        if not self.message.strip():
            raise ValueError("Message cannot be empty.")


@dataclass(frozen=True)
class CryptographicEquivalenceResult:
    """Represent the compatibility assessment of a PQC migration."""

    classical_algorithm: str
    pqc_algorithm: str
    purpose: CryptographicPurpose
    status: EquivalenceStatus
    checks: tuple[EquivalenceCheckResult, ...]
    limitations: tuple[str, ...]

    def __post_init__(self):
        if not isinstance(self.classical_algorithm, str):
            raise TypeError(
                "Classical algorithm must be a string."
            )

        if not self.classical_algorithm.strip():
            raise ValueError(
                "Classical algorithm cannot be empty."
            )

        if not isinstance(self.pqc_algorithm, str):
            raise TypeError("PQC algorithm must be a string.")

        if not self.pqc_algorithm.strip():
            raise ValueError("PQC algorithm cannot be empty.")

        if not isinstance(self.purpose, CryptographicPurpose):
            raise TypeError(
                "Purpose must be a CryptographicPurpose."
            )

        if not isinstance(self.status, EquivalenceStatus):
            raise TypeError(
                "Status must be an EquivalenceStatus."
            )

        if not isinstance(self.checks, tuple):
            raise TypeError("Checks must be a tuple.")

        if not self.checks:
            raise ValueError(
                "At least one equivalence check is required."
            )

        for check in self.checks:
            if not isinstance(check, EquivalenceCheckResult):
                raise TypeError(
                    "Every check must be an EquivalenceCheckResult."
                )

        check_names = [
            check.check_name for check in self.checks
        ]

        if len(check_names) != len(set(check_names)):
            raise ValueError(
                "Equivalence check names must be unique."
            )

        if not isinstance(self.limitations, tuple):
            raise TypeError("Limitations must be a tuple.")

        for limitation in self.limitations:
            if not isinstance(limitation, str):
                raise TypeError(
                    "Every limitation must be a string."
                )

            if not limitation.strip():
                raise ValueError(
                    "Limitations cannot contain empty strings."
                )
