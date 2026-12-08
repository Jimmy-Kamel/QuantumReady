
import argparse
from pathlib import Path

from quantumready.discovery.source_scanner import scan_directory
from quantumready.reports.inventory import (
    build_inventory,
    export_inventory,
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
        help="Path for the JSON inventory report.",
    )

    args = parser.parse_args()

    target = Path(args.target).resolve()
    output = Path(args.output).resolve()

    if not target.is_dir():
        parser.error(f"Target directory does not exist: {target}")

    print("\nQuantumReady - Cryptographic Discovery")
    print("=" * 45)
    print(f"Target: {target}")
    print("\nScanning Python files...\n")

    scan_results = scan_directory(target)

    inventory = build_inventory(scan_results)

    export_inventory(inventory, output)

    total_files = len(scan_results)
    failed_files = sum(
        1 for result in scan_results if result.error
    )
    successful_files = total_files - failed_files

    total_occurrences = sum(
        len(asset.occurrences) for asset in inventory
    )

    print("Scan completed.")
    print("-" * 45)
    print(f"Files scanned: {total_files}")
    print(f"Successfully analysed: {successful_files}")
    print(f"Files with errors: {failed_files}")
    print(f"Cryptographic assets found: {len(inventory)}")
    print(f"Total occurrences: {total_occurrences}")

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

    print(f"\nJSON report saved to: {output}")


if __name__ == "__main__":
    main()
