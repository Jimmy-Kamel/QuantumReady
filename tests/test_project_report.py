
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
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.migration_test_models import (
    PQCMigrationCheckResult,
    PQCMigrationTestResult,
)
from quantumready.pqc.resolution_models import PQCResolution
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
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

    def create_migration_result(self, all_passed=True):
        configuration = PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            resolution=PQCResolution(
                algorithm_name="ML-KEM",
                parameter_set_name="ML-KEM-768",
                oqs_mechanism_name="ML-KEM-768",
                security_category=3,
            ),
        )

        checks = (
            PQCMigrationCheckResult(
                check_name="Key Generation",
                passed=True,
                message="Key pair generated successfully.",
            ),
            PQCMigrationCheckResult(
                check_name="Encapsulation",
                passed=True,
                message="Encapsulation completed successfully.",
            ),
            PQCMigrationCheckResult(
                check_name="Decapsulation",
                passed=all_passed,
                message=(
                    "Decapsulation completed successfully."
                    if all_passed
                    else "Decapsulation failed."
                ),
            ),
            PQCMigrationCheckResult(
                check_name="Shared Secret Match",
                passed=True,
                message="Shared secrets match.",
            ),
        )

        return PQCMigrationTestResult(
            configuration=configuration,
            checks=checks,
        )

    def create_benchmark_result(self):
        configuration = PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set="ML-KEM-768",
            resolution=PQCResolution(
                algorithm_name="ML-KEM",
                parameter_set_name="ML-KEM-768",
                oqs_mechanism_name="ML-KEM-768",
                security_category=3,
            ),
        )

        operations = (
            PQCBenchmarkOperationResult(
                operation_name="Key Generation",
                iterations=100,
                mean_time_ns=12000,
                median_time_ns=11500,
                min_time_ns=9000,
                max_time_ns=18000,
                standard_deviation_ns=1500.5,
            ),
            PQCBenchmarkOperationResult(
                operation_name="Encapsulation",
                iterations=100,
                mean_time_ns=8000,
                median_time_ns=7500,
                min_time_ns=6000,
                max_time_ns=12000,
                standard_deviation_ns=1000.0,
            ),
            PQCBenchmarkOperationResult(
                operation_name="Decapsulation",
                iterations=100,
                mean_time_ns=9000,
                median_time_ns=8500,
                min_time_ns=7000,
                max_time_ns=13000,
                standard_deviation_ns=1100.0,
            ),
        )

        return PQCBenchmarkResult(
            configuration=configuration,
            operations=operations,
        )

    # Dependency report tests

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

    # Cryptographic dependency tests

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

    # PQC migration report tests

    def test_build_report_uses_empty_migration_results_by_default(self):
        report = build_project_report(
            [],
            self.graph,
        )

        self.assertEqual(
            report["pqc_migration"],
            [],
        )

    def test_build_report_contains_successful_migration_result(self):
        migration_result = self.create_migration_result()

        report = build_project_report(
            [],
            self.graph,
            pqc_migration_results=[migration_result],
        )

        migration = report["pqc_migration"][0]

        self.assertEqual(migration["classical_algorithm"], "RSA")
        self.assertEqual(migration["purpose"], "key_establishment")
        self.assertEqual(migration["pqc_algorithm"], "ML-KEM")
        self.assertEqual(migration["parameter_set"], "ML-KEM-768")
        self.assertEqual(migration["oqs_mechanism_name"], "ML-KEM-768")
        self.assertEqual(migration["security_category"], 3)
        self.assertTrue(migration["passed"])
        self.assertEqual(len(migration["checks"]), 4)

    def test_build_report_preserves_failed_migration_check(self):
        migration_result = self.create_migration_result(
            all_passed=False,
        )

        report = build_project_report(
            [],
            self.graph,
            pqc_migration_results=[migration_result],
        )

        migration = report["pqc_migration"][0]

        self.assertFalse(migration["passed"])

        failed_checks = [
            check
            for check in migration["checks"]
            if not check["passed"]
        ]

        self.assertEqual(len(failed_checks), 1)

        self.assertEqual(
            failed_checks[0]["check_name"],
            "Decapsulation",
        )

        self.assertEqual(
            failed_checks[0]["message"],
            "Decapsulation failed.",
        )

    # PQC benchmark report tests

    def test_build_report_uses_empty_benchmark_results_by_default(self):
        report = build_project_report(
            [],
            self.graph,
        )

        self.assertEqual(
            report["pqc_benchmark"],
            [],
        )

    def test_build_report_contains_benchmark_result(self):
        benchmark_result = self.create_benchmark_result()

        report = build_project_report(
            [],
            self.graph,
            pqc_benchmark_results=[benchmark_result],
        )

        benchmark = report["pqc_benchmark"][0]

        self.assertEqual(benchmark["classical_algorithm"], "RSA")
        self.assertEqual(benchmark["purpose"], "key_establishment")
        self.assertEqual(benchmark["pqc_algorithm"], "ML-KEM")
        self.assertEqual(benchmark["parameter_set"], "ML-KEM-768")
        self.assertEqual(benchmark["oqs_mechanism_name"], "ML-KEM-768")
        self.assertEqual(benchmark["security_category"], 3)

        operations = benchmark["operations"]

        self.assertEqual(len(operations), 3)

        self.assertEqual(
            operations[0]["operation_name"],
            "Key Generation",
        )
        self.assertEqual(operations[0]["iterations"], 100)
        self.assertEqual(operations[0]["mean_time_ns"], 12000)
        self.assertEqual(operations[0]["median_time_ns"], 11500)
        self.assertEqual(operations[0]["min_time_ns"], 9000)
        self.assertEqual(operations[0]["max_time_ns"], 18000)
        self.assertEqual(
            operations[0]["standard_deviation_ns"],
            1500.5,
        )

    def test_export_report_preserves_benchmark_results(self):
        benchmark_result = self.create_benchmark_result()

        report = build_project_report(
            [],
            self.graph,
            pqc_benchmark_results=[benchmark_result],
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

            benchmark = exported_data["pqc_benchmark"][0]

            self.assertEqual(
                benchmark["pqc_algorithm"],
                "ML-KEM",
            )

            self.assertEqual(
                benchmark["operations"][0]["mean_time_ns"],
                12000,
            )

            self.assertEqual(
                benchmark["operations"][2]["operation_name"],
                "Decapsulation",
            )

    # Project report export tests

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

            self.assertIn("cryptographic_assets", exported_data)
            self.assertIn("cryptographic_dependencies", exported_data)
            self.assertIn("dependency_analysis", exported_data)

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
            self.assertEqual(dependencies[0]["algorithm"], "RSA")
            self.assertEqual(
                dependencies[0]["symbol"],
                "crypto.generate_key",
            )


if __name__ == "__main__":
    unittest.main()
