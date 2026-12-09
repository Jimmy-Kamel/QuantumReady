
import argparse
from pathlib import Path

from quantumready.analysis.project_dependency_graph import (
    build_project_dependency_graph,
)
from quantumready.analysis.crypto_dependency_mapper import (
    map_project_crypto_dependencies,
)
from quantumready.discovery.source_scanner import scan_directory
from quantumready.reports.inventory import build_inventory
from quantumready.reports.project_report import (
    build_project_report,
    export_project_report,
)


def main():
    parser = argparse.ArgumentParser(
        description="QuantumReady - Cryptographic Discovery Scanner"
    )

    parser.add_argument(
        "target",
        help="Path to the Python project or directory to scan.",
    )

    parser.add_argument(
        "-o",
        "--output",
        default="reports/cryptographic_inventory.json",
        help="Path for the JSON project report.",
    )

    args = parser.parse_args()

    target = Path(args.target).resolve()
    output = Path(args.output).resolve()

    if not target.is_dir():
        parser.error(
            f"Target directory does not exist: {target}"
        )

    print("\nQuantumReady - Cryptographic Discovery")
    print("=" * 45)
    print(f"Target: {target}")
    print("\nScanning Python files...\n")

    scan_results = scan_directory(target)

    inventory = build_inventory(scan_results)

    print("Building project dependency graph...\n")

    dependency_graph = build_project_dependency_graph(target)

    print("Mapping cryptographic dependencies...\n")

    crypto_dependencies = map_project_crypto_dependencies(target)

    project_report = build_project_report(
        inventory,
        dependency_graph,
        crypto_dependencies,
    )

    export_project_report(
        project_report,
        output,
    )

    total_files = len(scan_results)

    failed_files = sum(
        1
        for result in scan_results
        if result.error
    )

    successful_files = total_files - failed_files

    total_occurrences = sum(
        len(asset.occurrences)
        for asset in inventory
    )

    print("Scan completed.")
    print("-" * 45)

    print(f"Files scanned: {total_files}")
    print(f"Successfully analysed: {successful_files}")
    print(f"Files with errors: {failed_files}")

    print(f"Cryptographic assets found: {len(inventory)}")
    print(f"Total cryptographic occurrences: {total_occurrences}")
    print(
        f"Cryptographic dependencies: "
        f"{len(crypto_dependencies)}"
    )

    print("\nDependency analysis:")

    print(f"Dependency nodes: {len(dependency_graph.nodes)}")
    print(f"Resolved dependency edges: {len(dependency_graph.edges)}")

    print(
        f"Unresolved function calls: "
        f"{len(dependency_graph.unresolved_calls)}"
    )

    if inventory:
        print("\nDetected algorithms:")

        for asset in inventory:
            print(
                f"  {asset.algorithm:<10} "
                f"| {asset.quantum_risk:<8} "
                f"| {asset.file_path}"
            )
    else:
        print("\nNo supported cryptographic algorithms detected.")

    print(f"\nProject report saved to: {output}")


if __name__ == "__main__":
    main()
