
from dataclasses import dataclass
from enum import Enum


class CryptographicPurpose(Enum):
    """Represent the purpose of a classical cryptographic algorithm."""

    KEY_ESTABLISHMENT = "key_establishment"
    DIGITAL_SIGNATURE = "digital_signature"
    SYMMETRIC_ENCRYPTION = "symmetric_encryption"
    HASHING = "hashing"
    UNKNOWN = "unknown"


class MappingStatus(Enum):
    """Represent the result of a classical-to-PQC mapping."""

    MAPPED = "mapped"
    CONTEXT_REQUIRED = "context_required"
    NO_DIRECT_EQUIVALENT = "no_direct_equivalent"


@dataclass(frozen=True)
class PQCMapping:
    """Represent a mapping result from a classical algorithm to PQC."""

    classical_algorithm: str
    purpose: CryptographicPurpose
    status: MappingStatus
    recommended_algorithms: tuple[str, ...]
    rationale: str

    def __post_init__(self):
        if not isinstance(self.classical_algorithm, str):
            raise TypeError("Classical algorithm must be a string.")

        if not self.classical_algorithm.strip():
            raise ValueError("Classical algorithm cannot be empty.")

        if not isinstance(self.purpose, CryptographicPurpose):
            raise TypeError("Purpose must be a CryptographicPurpose.")

        if not isinstance(self.status, MappingStatus):
            raise TypeError("Status must be a MappingStatus.")

        if not isinstance(self.recommended_algorithms, tuple):
            raise TypeError("Recommended algorithms must be a tuple.")

        if not isinstance(self.rationale, str):
            raise TypeError("Rationale must be a string.")

        if not self.rationale.strip():
            raise ValueError("Rationale cannot be empty.")

        for algorithm in self.recommended_algorithms:
            if not isinstance(algorithm, str):
                raise TypeError(
                    "Recommended algorithm names must be strings."
                )

            if not algorithm.strip():
                raise ValueError(
                    "Recommended algorithm names cannot be empty."
                )

        if len(self.recommended_algorithms) != len(
            set(self.recommended_algorithms)
        ):
            raise ValueError(
                "Recommended algorithm names must be unique."
            )

        if (
            self.status == MappingStatus.MAPPED
            and not self.recommended_algorithms
        ):
            raise ValueError(
                "A mapped result must contain at least one "
                "recommended algorithm."
            )

        if (
            self.status != MappingStatus.MAPPED
            and self.recommended_algorithms
        ):
            raise ValueError(
                "Only mapped results can contain recommended algorithms."
            )
