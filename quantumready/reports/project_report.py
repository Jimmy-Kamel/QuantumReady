
import json
from pathlib import Path

from quantumready.analysis.dependency_graph import DependencyGraph
from quantumready.analysis.crypto_dependency_mapper import (
    CryptographicDependency,
)
from quantumready.analysis.quantum_risk_propagation import (
    QuantumRiskPropagation,
)
from quantumready.reports.inventory import CryptographicAsset


def build_project_report(
    inventory: list[CryptographicAsset],
    dependency_graph: DependencyGraph,
    crypto_dependencies: list[CryptographicDependency] | None = None,
    quantum_risk_propagation: list[QuantumRiskPropagation] | None = None,
) -> dict:
    """
    Build a combined project report containing:

    - Cryptographic assets
    - Cryptographic asset-to-code mappings
    - Project dependency analysis
    - Quantum risk propagation results
    """

    return {
        "cryptographic_assets": [
            asset.to_dict()
            for asset in inventory
        ],
        "cryptographic_dependencies": [
            dependency.to_dict()
            for dependency in (crypto_dependencies or [])
        ],
        "quantum_risk_propagation": [
            result.to_dict()
            for result in (quantum_risk_propagation or [])
        ],
        "dependency_analysis": {
            "nodes": dependency_graph.nodes,
            "edges": [
                {
                    "source": edge.source,
                    "target": edge.target,
                    "callee": edge.callee,
                    "line": edge.line,
                }
                for edge in dependency_graph.edges
            ],
            "unresolved_calls": [
                {
                    "caller": call.caller,
                    "callee": call.callee,
                    "line": call.line,
                    "target": call.target,
                    "resolution_status": call.resolution_status,
                }
                for call in dependency_graph.unresolved_calls
            ],
        },
    }


def export_project_report(
    report: dict,
    output_path: str | Path,
) -> None:
    """Export the project report as a JSON file."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(
            report,
            indent=4,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
