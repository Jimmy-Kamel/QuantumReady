
import json
from dataclasses import dataclass, field
from pathlib import Path

from quantumready.discovery.source_scanner import FileScanResult


@dataclass(frozen=True)
class CryptographicOccurrence:
    evidence: str
    line: int


@dataclass
class CryptographicAsset:
    file_path: str
    algorithm: str
    family: str
    quantum_risk: str
    occurrences: list[CryptographicOccurrence] = field(
        default_factory=list
    )

    def to_dict(self) -> dict:
        """Convert an asset into a JSON-compatible dictionary."""

        return {
            "file_path": self.file_path,
            "algorithm": self.algorithm,
            "family": self.family,
            "quantum_risk": self.quantum_risk,
            "occurrences": [
                {
                    "evidence": occurrence.evidence,
                    "line": occurrence.line,
                }
                for occurrence in self.occurrences
            ],
        }


def build_inventory(
    scan_results: list[FileScanResult],
) -> list[CryptographicAsset]:
    """Build a cryptographic asset inventory from scan results."""

    assets = {}

    for result in scan_results:

        # Skip files that could not be analysed.
        if result.error:
            continue

        for finding in result.findings:
            key = (result.file_path, finding.algorithm)

            if key not in assets:
                assets[key] = CryptographicAsset(
                    file_path=result.file_path,
                    algorithm=finding.algorithm,
                    family=finding.family,
                    quantum_risk=finding.quantum_risk,
                )

            occurrence = CryptographicOccurrence(
                evidence=finding.evidence,
                line=finding.line,
            )

            if occurrence not in assets[key].occurrences:
                assets[key].occurrences.append(occurrence)

    return sorted(
        assets.values(),
        key=lambda asset: (asset.file_path, asset.algorithm),
    )


def export_inventory(
    inventory: list[CryptographicAsset],
    output_path: str | Path,
) -> None:
    """Export the cryptographic inventory as a JSON file."""

    path = Path(output_path)

    path.parent.mkdir(parents=True, exist_ok=True)

    data = [asset.to_dict() for asset in inventory]

    path.write_text(
        json.dumps(data, indent=4, ensure_ascii=False),
        encoding="utf-8",
    )
