
from dataclasses import dataclass
from enum import Enum


class AlgorithmFamily(Enum):
    """Mathematical family used by a PQC algorithm."""

    LATTICE_BASED = "lattice_based"
    HASH_BASED = "hash_based"


class CryptographicPrimitive(Enum):
    """Cryptographic operation provided by a PQC algorithm."""

    KEM = "key_encapsulation"
    DIGITAL_SIGNATURE = "digital_signature"


class StandardisationStatus(Enum):
    """Standardisation status of a PQC algorithm."""

    FINAL = "final"
    DRAFT = "draft"
    UNDER_DEVELOPMENT = "under_development"


@dataclass(frozen=True)
class PQCParameterSet:
    """Represent a parameter set belonging to a PQC algorithm."""

    name: str
    security_category: int
    classical_security_strength_bits: int

    def __post_init__(self):
        if not self.name.strip():
            raise ValueError("Parameter set name cannot be empty.")

        if self.security_category not in {1, 2, 3, 4, 5}:
            raise ValueError(
                "Security category must be between 1 and 5."
            )

        if self.classical_security_strength_bits <= 0:
            raise ValueError(
                "Classical security strength must be positive."
            )


@dataclass(frozen=True)
class PQCAlgorithm:
    """Represent a standardised or proposed PQC algorithm."""

    name: str
    standard: str
    family: AlgorithmFamily
    primitive: CryptographicPrimitive
    intended_use: str
    parameter_sets: tuple[PQCParameterSet, ...]
    standardisation_status: StandardisationStatus
    official_reference: str

    def __post_init__(self):
        if not self.name.strip():
            raise ValueError("Algorithm name cannot be empty.")

        if not self.standard.strip():
            raise ValueError("Standard reference cannot be empty.")

        if not self.intended_use.strip():
            raise ValueError("Intended use cannot be empty.")

        if not self.parameter_sets:
            raise ValueError(
                "At least one parameter set must be provided."
            )

        if not self.official_reference.strip():
            raise ValueError(
                "Official reference cannot be empty."
            )

        parameter_names = [
            parameter_set.name
            for parameter_set in self.parameter_sets
        ]

        if len(parameter_names) != len(set(parameter_names)):
            raise ValueError(
                "Parameter set names must be unique."
            )
