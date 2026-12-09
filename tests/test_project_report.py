
import json
import tempfile
import unittest

from pathlib import Path

from quantumready.analysis.dependency_analyzer import FunctionCall
from quantumready.analysis.dependency_graph import (
    DependencyEdge,
    DependencyGraph,
)
from quantumready.analysis.crypto_dependency_mapper import (
    CryptographicDependency,
)
from quantumready.reports.project_report import (
    build_project_report,
    export_project_report,
)


class TestProjectReport(unittest.TestCase):

    def setUp(self):
        self.graph = DependencyGraph(
            nodes=[
                "app.main",
                "crypto.encrypt",
            ],
            edges=[
                DependencyEdge(
                    source="app.main",
                    target="crypto.encrypt",
                    callee="encrypt",
                    line=5,
                )
            ],
            unresolved_calls=[
                FunctionCall(
                    caller="app.main",
                    callee="unknown_function",
                    line=8,
                    resolution_status="unresolved",
                )
            ],
        )

        self.crypto_dependencies = [
            CryptographicDependency(
                module_name="crypto",
                file_path="crypto.py",
                algorithm="RSA",
                family="RSA",
                evidence="rsa.generate_private_key",
                line=10,
                symbol="crypto.generate_key",
                symbol_type="function",
            )
        ]

    def test_build_report_contains_dependency_nodes(self):
        report = build_project_report(
            [],
            self.graph,
        )

        self.assertEqual(
            report["dependency_analysis"]["nodes"],
            ["app.main", "crypto.encrypt"],
        )

    def test_build_report_contains_dependency_edges(self):
        report = build_project_report(
            [],
            self.graph,
        )

        edges = report["dependency_analysis"]["edges"]

        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["source"], "app.main")
        self.assertEqual(edges[0]["target"], "crypto.encrypt")

    def test_build_report_preserves_unresolved_calls(self):
        report = build_project_report(
            [],
            self.graph,
        )

        unresolved = report["dependency_analysis"]["unresolved_calls"]

        self.assertEqual(len(unresolved), 1)

        self.assertEqual(
            unresolved[0]["callee"],
            "unknown_function",
        )

        self.assertEqual(
            unresolved[0]["resolution_status"],
            "unresolved",
        )

    def test_build_report_contains_cryptographic_dependencies(self):
        report = build_project_report(
            [],
            self.graph,
            self.crypto_dependencies,
        )

        dependencies = report["cryptographic_dependencies"]

        self.assertEqual(len(dependencies), 1)

        self.assertEqual(
            dependencies[0]["algorithm"],
            "RSA",
        )

        self.assertEqual(
            dependencies[0]["symbol"],
            "crypto.generate_key",
        )

        self.assertEqual(
            dependencies[0]["symbol_type"],
            "function",
        )

    def test_build_report_uses_empty_crypto_dependencies_by_default(self):
        report = build_project_report(
            [],
            self.graph,
        )

        self.assertEqual(
            report["cryptographic_dependencies"],
            [],
        )

    def test_export_project_report(self):
        report = build_project_report(
            [],
            self.graph,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = (
                Path(temp_dir)
                / "reports"
                / "project.json"
            )

            export_project_report(
                report,
                output_path,
            )

            self.assertTrue(output_path.exists())

            exported_data = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            self.assertIn(
                "cryptographic_assets",
                exported_data,
            )

            self.assertIn(
                "cryptographic_dependencies",
                exported_data,
            )

            self.assertIn(
                "dependency_analysis",
                exported_data,
            )

    def test_export_report_preserves_cryptographic_dependencies(self):
        report = build_project_report(
            [],
            self.graph,
            self.crypto_dependencies,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = (
                Path(temp_dir)
                / "reports"
                / "project.json"
            )

            export_project_report(
                report,
                output_path,
            )

            exported_data = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            dependencies = exported_data[
                "cryptographic_dependencies"
            ]

            self.assertEqual(len(dependencies), 1)

            self.assertEqual(
                dependencies[0]["algorithm"],
                "RSA",
            )

            self.assertEqual(
                dependencies[0]["symbol"],
                "crypto.generate_key",
            )


if __name__ == "__main__":
    unittest.main()
