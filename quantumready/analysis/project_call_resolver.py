
import tokenize
from pathlib import Path

from quantumready.analysis.dependency_analyzer import (
    FunctionCall,
    analyze_dependencies,
)
from quantumready.analysis.project_imports import (
    ImportReference,
    ProjectModule,
    build_module_index,
    discover_imports,
)


def resolve_imported_call(
    callee: str,
    imports: list[ImportReference],
    modules: dict[str, ProjectModule],
    analyses: dict,
) -> str | None:
    """Resolve an imported function or class method call."""

    candidates = set()

    for reference in imports:

        if reference.imported_module is None:
            continue

        if reference.import_kind == "module":

            if not callee.startswith(reference.local_name + "."):
                continue

            suffix = callee[len(reference.local_name) + 1:]

            # Python binds "import package.submodule" to "package"
            # unless an alias is explicitly provided.
            if reference.local_name == reference.imported_module.split(".")[0]:
                base_module = reference.local_name
            else:
                base_module = reference.imported_module

            candidates.add(f"{base_module}.{suffix}")

        elif reference.import_kind == "symbol_or_submodule":

            if callee == reference.local_name:
                candidates.add(
                    f"{reference.imported_module}.{reference.imported_name}"
                )

            elif callee.startswith(reference.local_name + "."):
                suffix = callee[len(reference.local_name) + 1:]

                candidates.add(
                    f"{reference.imported_module}."
                    f"{reference.imported_name}.{suffix}"
                )

    resolved_targets = set()

    for candidate in candidates:

        parts = candidate.split(".")

        for index in range(len(parts), 0, -1):

            module_name = ".".join(parts[:index])

            if module_name not in modules:
                continue

            symbol_name = ".".join(parts[index:])

            if not symbol_name:
                continue

            analysis = analyses[module_name]

            matching_symbols = [
                symbol
                for symbol in analysis.symbols
                if symbol.symbol_type == "function"
                and symbol.qualified_name == symbol_name
            ]

            for symbol in matching_symbols:
                resolved_targets.add(
                    f"{module_name}.{symbol.qualified_name}"
                )

            break

    if len(resolved_targets) == 1:
        return next(iter(resolved_targets))

    return None


def analyze_project_calls(
    project_root: str | Path,
) -> list[FunctionCall]:
    """
    Analyse function calls across Python project files.

    Source files are parsed without executing them.
    """

    modules = build_module_index(project_root)

    analyses = {}
    imports_by_module = {}

    for module_name, module in modules.items():

        with tokenize.open(module.file_path) as source_file:
            source_code = source_file.read()

        analyses[module_name] = analyze_dependencies(
            source_code
        )

        imports_by_module[module_name] = discover_imports(
            source_code,
            importer_module=module_name,
            is_package=module.is_package,
        )

    project_calls = []

    for module_name, analysis in analyses.items():

        for call in analysis.calls:

            caller = (
                module_name
                if call.caller == "module"
                else f"{module_name}.{call.caller}"
            )

            target = None
            status = call.resolution_status

            # Local functions take precedence over imported functions.
            if status == "resolved" and call.target:
                target = f"{module_name}.{call.target}"

            else:
                target = resolve_imported_call(
                    callee=call.callee,
                    imports=imports_by_module[module_name],
                    modules=modules,
                    analyses=analyses,
                )

                if target:
                    status = "resolved"

            project_calls.append(
                FunctionCall(
                    caller=caller,
                    callee=call.callee,
                    line=call.line,
                    target=target,
                    resolution_status=status,
                )
            )

    return project_calls
