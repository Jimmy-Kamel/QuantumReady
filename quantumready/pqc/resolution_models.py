from dataclasses import dataclass


@dataclass(frozen=True)
class PQCResolution:
    """Represent a resolved PQC parameter set and OQS mechanism."""

    algorithm_name: str
    parameter_set_name: str
    oqs_mechanism_name: str
    security_category: int

    def __post_init__(self):
        if not isinstance(self.algorithm_name, str):
            raise TypeError("Algorithm name must be a string.")

        if not self.algorithm_name.strip():
            raise ValueError("Algorithm name cannot be empty.")

        if not isinstance(self.parameter_set_name, str):
            raise TypeError("Parameter set name must be a string.")

        if not self.parameter_set_name.strip():
            raise ValueError("Parameter set name cannot be empty.")

        if not isinstance(self.oqs_mechanism_name, str):
            raise TypeError("OQS mechanism name must be a string.")

        if not self.oqs_mechanism_name.strip():
            raise ValueError("OQS mechanism name cannot be empty.")

        if (
            not isinstance(self.security_category, int)
            or isinstance(self.security_category, bool)
        ):
            raise TypeError("Security category must be an integer.")

        if self.security_category not in {1, 2, 3, 4, 5}:
            raise ValueError(
                "Security category must be between 1 and 5."
            )