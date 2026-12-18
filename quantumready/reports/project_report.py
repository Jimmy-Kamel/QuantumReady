
import json
from pathlib import Path

from quantumready.analysis.dependency_graph import DependencyGraph
from quantumready.analysis.crypto_dependency_mapper import (
    CryptographicDependency,
)
from quantumready.analysis.quantum_risk_propagation import (
    QuantumRiskPropagation,
)
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkResult,
)
from quantumready.pqc.migration_test_models import (
    PQCMigrationTestResult,
)
from quantumready.reports.inventory import CryptographicAsset


def _serialize_pqc_migration_result(
    result: PQCMigrationTestResult,
) -> dict:
    """Convert a PQC migration test result into a JSON-compatible dictionary."""

    configuration = result.configuration
    resolution = configuration.resolution

    return {
        "classical_algorithm": configuration.classical_algorithm,
        "purpose": configuration.purpose.value,
        "pqc_algorithm": configuration.pqc_algorithm,
        "parameter_set": configuration.parameter_set,
        "oqs_mechanism_name": resolution.oqs_mechanism_name,
        "security_category": resolution.security_category,
        "passed": result.passed,
        "checks": [
            {
                "check_name": check.check_name,
                "passed": check.passed,
                "message": check.message,
            }
            for check in result.checks
        ],
    }


def _serialize_pqc_benchmark_result(
    result: PQCBenchmarkResult,
) -> dict:
    """Convert a PQC benchmark result into a JSON-compatible dictionary."""

    configuration = result.configuration
    resolution = configuration.resolution

    return {
        "classical_algorithm": configuration.classical_algorithm,
        "purpose": configuration.purpose.value,
        "pqc_algorithm": configuration.pqc_algorithm,
        "parameter_set": configuration.parameter_set,
        "oqs_mechanism_name": resolution.oqs_mechanism_name,
        "security_category": resolution.security_category,
        "operations": [
            {
                "operation_name": operation.operation_name,
                "iterations": operation.iterations,
                "mean_time_ns": operation.mean_time_ns,
                "median_time_ns": operation.median_time_ns,
                "min_time_ns": operation.min_time_ns,
                "max_time_ns": operation.max_time_ns,
                "standard_deviation_ns": (
                    operation.standard_deviation_ns
                ),
            }
            for operation in result.operations
        ],
    }


def build_project_report(
    inventory: list[CryptographicAsset],
    dependency_graph: DependencyGraph,
    crypto_dependencies: list[CryptographicDependency] | None = None,
    quantum_risk_propagation: list[QuantumRiskPropagation] | None = None,
    pqc_migration_results: list[PQCMigrationTestResult] | None = None,
    pqc_benchmark_results: list[PQCBenchmarkResult] | None = None,
) -> dict:
    """
    Build a combined project report containing:

    - Cryptographic assets
    - Cryptographic asset-to-code mappings
    - Project dependency analysis
    - Quantum risk propagation results
    - PQC migration test results
    - PQC performance benchmark results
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
        "pqc_migration": [
            _serialize_pqc_migration_result(result)
            for result in (pqc_migration_results or [])
        ],
        "pqc_benchmark": [
            _serialize_pqc_benchmark_result(result)
            for result in (pqc_benchmark_results or [])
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
