
from collections import deque
from dataclasses import dataclass

from quantumready.analysis.crypto_dependency_mapper import (
    CryptographicDependency,
)
from quantumready.analysis.dependency_graph import DependencyGraph
from quantumready.analysis.quantum_risk import assess_quantum_risk


@dataclass(frozen=True)
class QuantumRiskPropagation:
    """Represent quantum risk propagated through project dependencies."""

    module_name: str
    file_path: str
    algorithm: str
    family: str
    evidence: str
    line: int
    risk_level: str
    quantum_algorithm: str
    affected_security: str
    explanation: str
    source_symbol: str | None
    propagation_status: str
    affected_symbols: tuple[str, ...]
    propagated_symbols: tuple[str, ...]
    propagation_paths: tuple[tuple[str, ...], ...]

    def to_dict(self) -> dict:
        """Convert the propagation result into a JSON-compatible dictionary."""

        return {
            "module_name": self.module_name,
            "file_path": self.file_path,
            "algorithm": self.algorithm,
            "family": self.family,
            "evidence": self.evidence,
            "line": self.line,
            "risk_level": self.risk_level,
            "quantum_algorithm": self.quantum_algorithm,
            "affected_security": self.affected_security,
            "explanation": self.explanation,
            "source_symbol": self.source_symbol,
            "propagation_status": self.propagation_status,
            "affected_symbols": list(self.affected_symbols),
            "propagated_symbols": list(self.propagated_symbols),
            "propagation_paths": [
                list(path)
                for path in self.propagation_paths
            ],
        }


def build_reverse_dependency_index(
    dependency_graph: DependencyGraph,
) -> dict[str, list[str]]:
    """
    Build a reverse dependency index.

    Original edges follow Caller -> Callee.
    Reverse edges allow risk to propagate from Callee to Caller.
    """

    node_set = set(dependency_graph.nodes)

    reverse_index = {
        node: set()
        for node in dependency_graph.nodes
    }

    for edge in dependency_graph.edges:

        if (
            edge.source not in node_set
            or edge.target not in node_set
        ):
            continue

        reverse_index[edge.target].add(edge.source)

    return {
        node: sorted(callers)
        for node, callers in reverse_index.items()
    }


def find_affected_callers(
    source_symbol: str,
    reverse_index: dict[str, list[str]],
) -> tuple[list[str], list[tuple[str, ...]]]:
    """
    Find all transitive callers of a cryptographically vulnerable symbol.

    Breadth-first search is used to ensure deterministic traversal
    and prevent infinite loops in cyclic dependency graphs.

    Each propagation path starts at the vulnerable symbol and
    follows reverse dependency relationships toward its callers.
    """

    queue = deque([
        (source_symbol, (source_symbol,))
    ])

    visited = {source_symbol}
    propagated_symbols = []
    propagation_paths = []

    while queue:

        current_symbol, current_path = queue.popleft()

        for caller in reverse_index.get(current_symbol, []):

            if caller in visited:
                continue

            visited.add(caller)

            new_path = current_path + (caller,)

            propagated_symbols.append(caller)
            propagation_paths.append(new_path)

            queue.append(
                (caller, new_path)
            )

    return propagated_symbols, propagation_paths


def propagate_quantum_risk(
    crypto_dependencies: list[CryptographicDependency],
    dependency_graph: DependencyGraph,
) -> list[QuantumRiskPropagation]:
    """
    Propagate cryptographic quantum risk through project dependencies.

    Risk originates from a cryptographic usage and propagates
    to functions or classes that directly or indirectly call
    the vulnerable symbol.

    Module-level usages and symbols missing from the dependency
    graph are preserved but are not propagated.

    Source files are never executed.
    """

    node_set = set(dependency_graph.nodes)

    reverse_index = build_reverse_dependency_index(
        dependency_graph
    )

    results = []

    for dependency in crypto_dependencies:

        assessment = assess_quantum_risk(
            dependency.algorithm
        )

        source_symbol = dependency.symbol

        affected_symbols = []
        propagated_symbols = []
        propagation_paths = []

        if source_symbol is None:

            propagation_status = "module_level_unmapped"

        elif source_symbol not in node_set:

            propagation_status = "symbol_not_in_graph"

        else:

            propagated_symbols, propagation_paths = (
                find_affected_callers(
                    source_symbol,
                    reverse_index,
                )
            )

            affected_symbols = [
                source_symbol,
                *propagated_symbols,
            ]

            propagation_status = (
                "propagated"
                if propagated_symbols
                else "direct_only"
            )

        results.append(
            QuantumRiskPropagation(
                module_name=dependency.module_name,
                file_path=dependency.file_path,
                algorithm=dependency.algorithm,
                family=dependency.family,
                evidence=dependency.evidence,
                line=dependency.line,
                risk_level=assessment.risk_level,
                quantum_algorithm=assessment.quantum_algorithm,
                affected_security=assessment.affected_security,
                explanation=assessment.explanation,
                source_symbol=source_symbol,
                propagation_status=propagation_status,
                affected_symbols=tuple(affected_symbols),
                propagated_symbols=tuple(propagated_symbols),
                propagation_paths=tuple(propagation_paths),
            )
        )

    return sorted(
        results,
        key=lambda item: (
            item.module_name,
            item.line,
            item.algorithm,
            item.source_symbol or "",
        ),
    )
