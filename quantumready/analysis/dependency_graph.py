
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from quantumready.analysis.dependency_analyzer import (
        CodeSymbol,
        FunctionCall,
    )


@dataclass(frozen=True)
class DependencyEdge:
    """Represent a dependency between two code symbols."""

    source: str
    target: str
    callee: str
    line: int


@dataclass
class DependencyGraph:
    """Represent function and class dependencies as a graph."""

    nodes: list[str]
    edges: list[DependencyEdge]
    unresolved_calls: list["FunctionCall"]


def build_dependency_graph(
    symbols: list["CodeSymbol"],
    calls: list["FunctionCall"],
) -> DependencyGraph:
    """
    Build a dependency graph from discovered symbols and function calls.

    Nodes represent functions and classes.
    Edges represent successfully resolved calls.
    Unresolved and ambiguous calls are preserved separately.
    """

    nodes = list(
        dict.fromkeys(
            symbol.qualified_name
            for symbol in symbols
        )
    )

    node_set = set(nodes)

    edges = []
    unresolved_calls = []

    for call in calls:

        if call.resolution_status != "resolved":
            unresolved_calls.append(call)
            continue

        if call.target is None:
            continue

        # Module-level calls have no function or class caller node.
        if call.caller not in node_set:
            continue

        # Only create edges between known graph nodes.
        if call.target not in node_set:
            continue

        edges.append(
            DependencyEdge(
                source=call.caller,
                target=call.target,
                callee=call.callee,
                line=call.line,
            )
        )

    return DependencyGraph(
        nodes=nodes,
        edges=edges,
        unresolved_calls=unresolved_calls,
    )
