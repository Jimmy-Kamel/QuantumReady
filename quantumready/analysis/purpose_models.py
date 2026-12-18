from dataclasses import dataclass
from enum import Enum

from quantumready.pqc.mapping_models import CryptographicPurpose


class PurposeAnalysisStatus(Enum):
    """Represent the outcome of cryptographic purpose analysis."""

    IDENTIFIED = "identified"
    CONTEXT_REQUIRED = "context_required"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class PurposeAnalysisResult:
    """Store the result of cryptographic purpose identification."""

    algorithm: str
    purpose: CryptographicPurpose
    evidence: tuple[str, ...]
    source_symbol: str | None
    confidence: float
    status: PurposeAnalysisStatus

    def __post_init__(self):
        if not isinstance(self.algorithm, str):
            raise TypeError("Algorithm must be a string.")

        if not self.algorithm.strip():
            raise ValueError("Algorithm cannot be empty.")

        if not isinstance(self.purpose, CryptographicPurpose):
            raise TypeError(
                "Purpose must be a CryptographicPurpose."
            )

        if not isinstance(self.evidence, tuple):
            raise TypeError("Evidence must be a tuple.")

        if not all(
            isinstance(item, str) and item.strip()
            for item in self.evidence
        ):
            raise ValueError(
                "Evidence must contain non-empty strings."
            )

        if (
            self.source_symbol is not None
            and not isinstance(self.source_symbol, str)
        ):
            raise TypeError(
                "Source symbol must be a string or None."
            )

        if (
            self.source_symbol is not None
            and not self.source_symbol.strip()
        ):
            raise ValueError(
                "Source symbol cannot be empty."
            )

        if isinstance(self.confidence, bool) or not isinstance(
            self.confidence, (int, float)
        ):
            raise TypeError("Confidence must be a number.")

        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                "Confidence must be between 0.0 and 1.0."
            )

        if not isinstance(self.status, PurposeAnalysisStatus):
            raise TypeError(
                "Status must be a PurposeAnalysisStatus."
            )

        if (
            self.status == PurposeAnalysisStatus.IDENTIFIED
            and self.purpose == CryptographicPurpose.UNKNOWN
        ):
            raise ValueError(
                "An identified result cannot have UNKNOWN purpose."
            )

        if (
            self.status != PurposeAnalysisStatus.IDENTIFIED
            and self.purpose != CryptographicPurpose.UNKNOWN
        ):
            raise ValueError(
                "An unidentified result must have UNKNOWN purpose."
            )