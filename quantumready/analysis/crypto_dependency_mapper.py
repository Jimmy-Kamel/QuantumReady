import tokenize
from dataclasses import dataclass
from pathlib import Path

from quantumready.analysis.dependency_analyzer import (
    analyze_dependencies,
)
from quantumready.analysis.project_imports import (
    build_module_index,
)


@dataclass(frozen=True)
class CryptographicDependency:
    """Represent a cryptographic usage linked to a project symbol."""

    module_name: str
    file_path: str
    algorithm: str
    family: str
    evidence: str
    line: int
    symbol: str | None
    symbol_type: str

    def to_dict(self) -> dict:
        """Convert the dependency into a JSON-compatible dictionary."""

        return {
            "module_name": self.module_name,
            "file_path": self.file_path,
            "algorithm": self.algorithm,
            "family": self.family,
            "evidence": self.evidence,
            "line": self.line,
            "symbol": self.symbol,
            "symbol_type": self.symbol_type,
        }


def map_project_crypto_dependencies(
    project_root: str | Path,
) -> list[CryptographicDependency]:
    """
    Map cryptographic usages to functions and classes
    across a Python project.

    Source files are analysed statically and never executed.
    """

    modules = build_module_index(project_root)

    dependencies = []

    for module_name, module in modules.items():

        with tokenize.open(module.file_path) as source_file:
            source_code = source_file.read()

        analysis = analyze_dependencies(source_code)

        for usage in analysis.crypto_usages:

            if usage.function:
                symbol = (
                    f"{module_name}.{usage.function}"
                )
                symbol_type = "function"

            elif usage.class_name:
                symbol = (
                    f"{module_name}.{usage.class_name}"
                )
                symbol_type = "class"

            else:
                symbol = None
                symbol_type = "module"

            dependencies.append(
                CryptographicDependency(
                    module_name=module_name,
                    file_path=str(module.file_path),
                    algorithm=usage.algorithm,
                    family=usage.family,
                    evidence=usage.evidence,
                    line=usage.line,
                    symbol=symbol,
                    symbol_type=symbol_type,
                )
            )

    return sorted(
        dependencies,
        key=lambda item: (
            item.module_name,
            item.line,
            item.algorithm,
        ),
    )
