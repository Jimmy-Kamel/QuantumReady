
import json
from pathlib import Path

from quantumready.analysis.dependency_graph import (
    DependencyGraph,
)
from quantumready.analysis.dependency_analyzer import (
    FunctionCall,
)
from quantumready.reports.inventory import (
    CryptographicAsset,
)


def build_project_report(
    inventory: list[CryptographicAsset],
    dependency_graph: DependencyGraph,
) -> dict:
    """Build a combined cryptographic and dependency report."""

    return {
        "cryptographic_assets": [
            asset.to_dict()
            for asset in inventory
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
    """Export the combined project report as JSON."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(report, indent=4, ensure_ascii=False),
        encoding="utf-8",
    )
