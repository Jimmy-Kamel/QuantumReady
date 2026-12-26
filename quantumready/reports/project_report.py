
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
from quantumready.pqc.benchmark_comparison_models import (
    PQCBenchmarkComparisonResult,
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


def _serialize_pqc_benchmark_context(
    result: PQCBenchmarkResult,
) -> dict:
    """Serialize the configuration and execution context of a benchmark."""

    configuration = result.configuration
    resolution = configuration.resolution
    environment = result.environment

    return {
        "classical_algorithm": configuration.classical_algorithm,
        "purpose": configuration.purpose.value,
        "pqc_algorithm": configuration.pqc_algorithm,
        "parameter_set": configuration.parameter_set,
        "oqs_mechanism_name": resolution.oqs_mechanism_name,
        "security_category": resolution.security_category,
        "iterations": result.iterations,
        "warmup_iterations": result.warmup_iterations,
        "environment": {
            "python_version": environment.python_version,
            "python_implementation": (
                environment.python_implementation
            ),
            "operating_system": environment.operating_system,
            "operating_system_version": (
                environment.operating_system_version
            ),
            "architecture": environment.architecture,
            "processor": environment.processor,
            "liboqs_version": environment.liboqs_version,
            "liboqs_python_version": (
                environment.liboqs_python_version
            ),
        },
    }


def _serialize_pqc_benchmark_comparison_result(
    result: PQCBenchmarkComparisonResult,
) -> dict:
    """Convert a PQC benchmark comparison into a JSON-compatible dictionary."""

    return {
        "purpose": result.purpose.value,
        "baseline": _serialize_pqc_benchmark_context(
            result.baseline
        ),
        "candidate": _serialize_pqc_benchmark_context(
            result.candidate
        ),
        "operation_comparisons": [
            {
                "operation_name": comparison.operation_name,
                "baseline_mean_time_ns": (
                    comparison.baseline_mean_time_ns
                ),
                "candidate_mean_time_ns": (
                    comparison.candidate_mean_time_ns
                ),
                "absolute_delta_ns": (
                    comparison.absolute_delta_ns
                ),
                "percentage_change": (
                    comparison.percentage_change
                ),
                "baseline_median_time_ns": (
                    comparison.baseline_median_time_ns
                ),
                "candidate_median_time_ns": (
                    comparison.candidate_median_time_ns
                ),
                "baseline_standard_deviation_ns": (
                    comparison.baseline_standard_deviation_ns
                ),
                "candidate_standard_deviation_ns": (
                    comparison.candidate_standard_deviation_ns
                ),
            }
            for comparison in result.operation_comparisons
        ],
        "baseline_only_operations": list(
            result.baseline_only_operations
        ),
        "candidate_only_operations": list(
            result.candidate_only_operations
        ),
        "warnings": [
            {
                "warning_type": warning.warning_type.value,
                "message": warning.message,
            }
            for warning in result.warnings
        ],
    }


def build_project_report(
    inventory: list[CryptographicAsset],
    dependency_graph: DependencyGraph,
    crypto_dependencies: list[CryptographicDependency] | None = None,
    quantum_risk_propagation: list[QuantumRiskPropagation] | None = None,
    pqc_migration_results: list[PQCMigrationTestResult] | None = None,
    pqc_benchmark_results: list[PQCBenchmarkResult] | None = None,
    pqc_benchmark_comparisons: (
        list[PQCBenchmarkComparisonResult] | None
    ) = None,
) -> dict:
    """
    Build a combined project report containing:

    - Cryptographic assets
    - Cryptographic asset-to-code mappings
    - Project dependency analysis
    - Quantum risk propagation results
    - PQC migration test results
    - PQC performance benchmark results
    - PQC benchmark comparison results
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
        "pqc_benchmark_comparisons": [
            _serialize_pqc_benchmark_comparison_result(result)
            for result in (pqc_benchmark_comparisons or [])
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
