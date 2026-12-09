
from pathlib import Path

from quantumready.analysis.dependency_analyzer import (
    analyze_dependencies,
)
from quantumready.analysis.dependency_graph import (
    DependencyEdge,
    DependencyGraph,
)
from quantumready.analysis.project_call_resolver import (
    analyze_project_calls,
)
from quantumready.analysis.project_imports import build_module_index


def build_project_dependency_graph(
    project_root: str | Path,
) -> DependencyGraph:
    """
    Build a dependency graph across all Python modules in a project.

    Nodes use project-qualified names, such as:
    'app.main' and 'crypto.encrypt'.

    Resolved calls become graph edges. Unresolved and ambiguous
    calls are preserved separately.

    Source files are analysed statically and never executed.
    """

    modules = build_module_index(project_root)

    nodes = []

    for module_name, module in modules.items():

        source_code = module.file_path.read_text(
            encoding="utf-8"
        )

        analysis = analyze_dependencies(source_code)

        for symbol in analysis.symbols:
            nodes.append(
                f"{module_name}.{symbol.qualified_name}"
            )

    nodes = list(dict.fromkeys(nodes))
    node_set = set(nodes)

    project_calls = analyze_project_calls(project_root)

    edges = []
    unresolved_calls = []

    for call in project_calls:

        if (
            call.resolution_status != "resolved"
            or call.target is None
        ):
            unresolved_calls.append(call)
            continue

        # Module-level calls do not have a function caller node.
        if call.caller not in node_set:
            continue

        # Preserve calls whose target is missing from the graph.
        if call.target not in node_set:
            unresolved_calls.append(call)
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
