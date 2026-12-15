from dataclasses import dataclass

from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution


@dataclass(frozen=True)
class PQCMigrationConfiguration:
    """Represent a proposed classical-to-PQC migration configuration."""

    classical_algorithm: str
    purpose: CryptographicPurpose
    pqc_algorithm: str
    parameter_set: str
    resolution: PQCResolution

    def __post_init__(self):
        if not isinstance(self.classical_algorithm, str):
            raise TypeError("Classical algorithm must be a string.")

        if not self.classical_algorithm.strip():
            raise ValueError("Classical algorithm cannot be empty.")

        if not isinstance(self.purpose, CryptographicPurpose):
            raise TypeError(
                "Purpose must be a CryptographicPurpose."
            )

        if not isinstance(self.pqc_algorithm, str):
            raise TypeError("PQC algorithm must be a string.")

        if not self.pqc_algorithm.strip():
            raise ValueError("PQC algorithm cannot be empty.")

        if not isinstance(self.parameter_set, str):
            raise TypeError("Parameter set must be a string.")

        if not self.parameter_set.strip():
            raise ValueError("Parameter set cannot be empty.")

        if not isinstance(self.resolution, PQCResolution):
            raise TypeError(
                "Resolution must be a PQCResolution."
            )

        if self.resolution.algorithm_name != self.pqc_algorithm:
            raise ValueError(
                "Resolved algorithm does not match the "
                "configured PQC algorithm."
            )

        if self.resolution.parameter_set_name != self.parameter_set:
            raise ValueError(
                "Resolved parameter set does not match the "
                "configured parameter set."
            )