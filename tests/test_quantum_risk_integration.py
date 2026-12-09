
import json
import tempfile
import unittest

from pathlib import Path

from quantumready.analysis.project_dependency_graph import (
    build_project_dependency_graph,
)
from quantumready.analysis.crypto_dependency_mapper import (
    map_project_crypto_dependencies,
)
from quantumready.analysis.quantum_risk_propagation import (
    propagate_quantum_risk,
)
from quantumready.discovery.source_scanner import scan_directory
from quantumready.reports.inventory import build_inventory
from quantumready.reports.project_report import (
    build_project_report,
    export_project_report,
)


class TestQuantumRiskIntegration(unittest.TestCase):

    def create_project(self, project_root: Path):

        (project_root / "crypto.py").write_text(
            """
from cryptography.hazmat.primitives.asymmetric import rsa

def encrypt(data):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return data
""",
            encoding="utf-8",
        )

        (project_root / "service.py").write_text(
            """
from crypto import encrypt

def process(data):
    return encrypt(data)
""",
            encoding="utf-8",
        )

        (project_root / "app.py").write_text(
            """
from service import process

def main():
    return process("payload")
""",
            encoding="utf-8",
        )

    def test_end_to_end_quantum_risk_propagation(self):

        with tempfile.TemporaryDirectory() as temp_dir:

            project_root = Path(temp_dir)

            self.create_project(project_root)

            # Step 1: Discover cryptographic assets.
            scan_results = scan_directory(project_root)

            inventory = build_inventory(scan_results)

            # Step 2: Build the project-wide dependency graph.
            dependency_graph = build_project_dependency_graph(
                project_root
            )

            # Step 3: Map cryptographic usage to code symbols.
            crypto_dependencies = map_project_crypto_dependencies(
                project_root
            )

            # Step 4: Propagate quantum risk.
            propagation_results = propagate_quantum_risk(
                crypto_dependencies,
                dependency_graph,
            )

            # Step 5: Build the combined project report.
            report = build_project_report(
                inventory,
                dependency_graph,
                crypto_dependencies,
                propagation_results,
            )

            # Verify cryptographic mapping.
            self.assertTrue(
                any(
                    dependency.algorithm.upper() == "RSA"
                    and dependency.symbol == "crypto.encrypt"
                    for dependency in crypto_dependencies
                )
            )

            # Verify cross-module dependency edges.
            edge_pairs = {
                (edge.source, edge.target)
                for edge in dependency_graph.edges
            }

            self.assertIn(
                ("service.process", "crypto.encrypt"),
                edge_pairs,
            )

            self.assertIn(
                ("app.main", "service.process"),
                edge_pairs,
            )

            # Verify risk propagation.
            rsa_results = [
                result
                for result in propagation_results
                if result.algorithm.upper() == "RSA"
            ]

            self.assertTrue(rsa_results)

            result = next(
                item
                for item in rsa_results
                if item.source_symbol == "crypto.encrypt"
            )

            self.assertEqual(
                result.risk_level,
                "Critical",
            )

            self.assertEqual(
                result.quantum_algorithm,
                "Shor",
            )

            self.assertEqual(
                result.propagation_status,
                "propagated",
            )

            self.assertEqual(
                result.affected_symbols,
                (
                    "crypto.encrypt",
                    "service.process",
                    "app.main",
                ),
            )

            # Verify JSON report integration.
            report_results = report[
                "quantum_risk_propagation"
            ]

            self.assertTrue(report_results)

            report_result = next(
                item
                for item in report_results
                if item["source_symbol"] == "crypto.encrypt"
            )

            self.assertEqual(
                report_result["risk_level"],
                "Critical",
            )

            self.assertIn(
                "app.main",
                report_result["propagated_symbols"],
            )

            # Verify exported JSON.
            output_path = (
                project_root
                / "reports"
                / "project_report.json"
            )

            export_project_report(
                report,
                output_path,
            )

            self.assertTrue(output_path.exists())

            exported_report = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            self.assertIn(
                "quantum_risk_propagation",
                exported_report,
            )

            exported_result = next(
                item
                for item in exported_report[
                    "quantum_risk_propagation"
                ]
                if item["source_symbol"] == "crypto.encrypt"
            )

            self.assertEqual(
                exported_result["risk_level"],
                "Critical",
            )

            self.assertEqual(
                exported_result["propagated_symbols"],
                [
                    "service.process",
                    "app.main",
                ],
            )


if __name__ == "__main__":
    unittest.main()
