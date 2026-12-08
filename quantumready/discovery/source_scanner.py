
from dataclasses import dataclass
from pathlib import Path
import tokenize

from quantumready.analysis.algorithm_detector import (
    AlgorithmFinding,
    detect_algorithms,
)


EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
}


@dataclass
class FileScanResult:
    file_path: str
    findings: list[AlgorithmFinding]
    error: str | None = None


def scan_file(file_path: str | Path) -> FileScanResult:
    """Scan one Python file for cryptographic algorithm usage."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    if path.suffix.lower() != ".py":
        raise ValueError("Only Python files are supported.")

    try:
        # tokenize.open respects Python source encoding declarations.
        with tokenize.open(path) as source_file:
            source_code = source_file.read()

        findings = detect_algorithms(source_code)

        return FileScanResult(
            file_path=str(path),
            findings=findings,
        )

    except (SyntaxError, UnicodeDecodeError, OSError) as error:
        return FileScanResult(
            file_path=str(path),
            findings=[],
            error=str(error),
        )


def scan_directory(directory: str | Path) -> list[FileScanResult]:
    """Recursively scan Python files in a directory."""

    root = Path(directory)

    if not root.is_dir():
        raise NotADirectoryError(f"Directory not found: {root}")

    results = []

    for path in sorted(root.rglob("*.py")):

        # Skip virtual environments, Git data and cache directories.
        if any(part in EXCLUDED_DIRECTORIES for part in path.parts):
            continue

        results.append(scan_file(path))

    return results
