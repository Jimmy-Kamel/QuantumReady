
import ast
from dataclasses import dataclass
from pathlib import Path

from quantumready.discovery.source_scanner import (
    EXCLUDED_DIRECTORIES,
)


@dataclass(frozen=True)
class ProjectModule:
    """Represent a Python module inside a project."""

    module_name: str
    file_path: Path
    is_package: bool


@dataclass(frozen=True)
class ImportReference:
    """Represent an import statement discovered in a Python module."""

    importer_module: str
    imported_module: str | None
    imported_name: str | None
    local_name: str
    import_kind: str
    line: int


def build_module_index(
    project_root: str | Path,
) -> dict[str, ProjectModule]:
    """
    Build an index of Python modules inside a project.

    Module names are derived from paths relative to the project root.
    """

    root = Path(project_root).resolve()

    if not root.is_dir():
        raise NotADirectoryError(
            f"Project directory not found: {root}"
        )

    modules = {}

    for path in sorted(root.rglob("*.py")):

        if any(
            part in EXCLUDED_DIRECTORIES
            for part in path.parts
        ):
            continue

        relative_path = path.relative_to(root)
        parts = list(relative_path.with_suffix("").parts)

        is_package = parts[-1] == "__init__"

        if is_package:
            parts.pop()

        # A root-level __init__.py represents the root package.
        if not parts:
            parts = [root.name]

        module_name = ".".join(parts)

        if module_name in modules:
            raise ValueError(
                f"Duplicate module name '{module_name}' "
                f"found in the project."
            )

        modules[module_name] = ProjectModule(
            module_name=module_name,
            file_path=path,
            is_package=is_package,
        )

    return modules


def resolve_relative_import(
    importer_module: str,
    is_package: bool,
    level: int,
    imported_module: str | None,
) -> str | None:
    """Resolve a relative import to its absolute module name."""

    if level == 0:
        return imported_module

    module_parts = importer_module.split(".")

    if is_package:
        package_parts = module_parts
    else:
        package_parts = module_parts[:-1]

    if level > len(package_parts):
        return None

    remaining_parts = package_parts[:len(package_parts) - level + 1]

    if imported_module:
        remaining_parts.extend(imported_module.split("."))

    if not remaining_parts:
        return None

    return ".".join(remaining_parts)


def discover_imports(
    source_code: str,
    importer_module: str,
    is_package: bool = False,
) -> list[ImportReference]:
    """
    Discover absolute and relative imports in Python source code.

    Source files are parsed with AST and are never executed.
    """

    syntax_tree = ast.parse(
        source_code.lstrip("\ufeff")
    )

    imports = []

    for node in ast.walk(syntax_tree):

        if isinstance(node, ast.Import):

            for alias in node.names:
                imports.append(
                    ImportReference(
                        importer_module=importer_module,
                        imported_module=alias.name,
                        imported_name=None,
                        local_name=(
                            alias.asname
                            if alias.asname
                            else alias.name.split(".")[0]
                        ),
                        import_kind="module",
                        line=node.lineno,
                    )
                )

        elif isinstance(node, ast.ImportFrom):

            imported_module = resolve_relative_import(
                importer_module=importer_module,
                is_package=is_package,
                level=node.level,
                imported_module=node.module,
            )

            for alias in node.names:
                imports.append(
                    ImportReference(
                        importer_module=importer_module,
                        imported_module=imported_module,
                        imported_name=alias.name,
                        local_name=(
                            alias.asname
                            if alias.asname
                            else alias.name
                        ),
                        import_kind="symbol_or_submodule",
                        line=node.lineno,
                    )
                )

    return sorted(
        imports,
        key=lambda item: item.line,
    )
