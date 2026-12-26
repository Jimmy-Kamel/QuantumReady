
import json
import tempfile
import unittest

from pathlib import Path

from quantumready.analysis.dependency_graph import DependencyGraph
from quantumready.pqc.benchmark_comparator import (
    PQCBenchmarkComparator,
)
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose
from quantumready.pqc.resolution_models import PQCResolution
from quantumready.reports.project_report import (
    build_project_report,
    export_project_report,
)


class TestPQCBenchmarkComparisonReport(unittest.TestCase):

    def setUp(self):
        self.graph = DependencyGraph(
            nodes=[],
            edges=[],
            unresolved_calls=[],
        )

    def create_configuration(
        self,
        parameter_set="ML-KEM-768",
    ):
        return PQCMigrationConfiguration(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            pqc_algorithm="ML-KEM",
            parameter_set=parameter_set,
            resolution=PQCResolution(
                algorithm_name="ML-KEM",
                parameter_set_name=parameter_set,
                oqs_mechanism_name=parameter_set,
                security_category=3,
            ),
        )

    def create_operation(
        self,
        operation_name,
        mean_time_ns,
        median_time_ns,
        minimum_time_ns,
        maximum_time_ns,
        standard_deviation_ns,
        iterations=10,
    ):
        return PQCBenchmarkOperationResult(
            operation_name=operation_name,
            iterations=iterations,
            mean_time_ns=mean_time_ns,
            median_time_ns=median_time_ns,
            min_time_ns=minimum_time_ns,
            max_time_ns=maximum_time_ns,
            standard_deviation_ns=standard_deviation_ns,
        )

    def create_benchmark(
        self,
        parameter_set="ML-KEM-768",
        iterations=10,
        warmup_iterations=2,
        operation_values=None,
    ):
        if operation_values is None:
            operation_values = [
                (
                    "Key Generation",
                    100,
                    95,
                    80,
                    120,
                    10.0,
                ),
                (
                    "Encapsulation",
                    200,
                    190,
                    170,
                    230,
                    15.0,
                ),
            ]

        operations = tuple(
            self.create_operation(
                operation_name=name,
                mean_time_ns=mean,
                median_time_ns=median,
                minimum_time_ns=minimum,
                maximum_time_ns=maximum,
                standard_deviation_ns=deviation,
                iterations=iterations,
            )
            for (
                name,
                mean,
                median,
                minimum,
                maximum,
                deviation,
            ) in operation_values
        )

        return PQCBenchmarkResult(
            configuration=self.create_configuration(parameter_set),
            operations=operations,
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

    def create_comparison(
        self,
        baseline=None,
        candidate=None,
    ):
        if baseline is None:
            baseline = self.create_benchmark()

        if candidate is None:
            candidate = self.create_benchmark(
                parameter_set="ML-KEM-1024",
                operation_values=[
                    (
                        "Key Generation",
                        125,
                        120,
                        110,
                        145,
                        12.0,
                    ),
                    (
                        "Encapsulation",
                        180,
                        175,
                        160,
                        210,
                        13.0,
                    ),
                ],
            )

        return PQCBenchmarkComparator().compare(
            baseline=baseline,
            candidate=candidate,
        )

    def build_report(self, comparison):
        return build_project_report(
            inventory=[],
            dependency_graph=self.graph,
            pqc_benchmark_comparisons=[comparison],
        )

    def test_report_uses_empty_comparisons_by_default(self):
        report = build_project_report(
            inventory=[],
            dependency_graph=self.graph,
        )

        self.assertEqual(
            report["pqc_benchmark_comparisons"],
            [],
        )

    def test_report_contains_benchmark_comparison(self):
        comparison = self.create_comparison()

        report = self.build_report(comparison)

        comparisons = report["pqc_benchmark_comparisons"]

        self.assertEqual(len(comparisons), 1)

        serialized = comparisons[0]

        self.assertEqual(
            serialized["purpose"],
            "key_establishment",
        )

        self.assertEqual(
            serialized["baseline"]["pqc_algorithm"],
            "ML-KEM",
        )

        self.assertEqual(
            serialized["baseline"]["parameter_set"],
            "ML-KEM-768",
        )

        self.assertEqual(
            serialized["candidate"]["pqc_algorithm"],
            "ML-KEM",
        )

        self.assertEqual(
            serialized["candidate"]["parameter_set"],
            "ML-KEM-1024",
        )

    def test_report_preserves_execution_context(self):
        comparison = self.create_comparison()

        report = self.build_report(comparison)

        serialized = report["pqc_benchmark_comparisons"][0]

        baseline = serialized["baseline"]
        candidate = serialized["candidate"]

        self.assertEqual(baseline["iterations"], 10)
        self.assertEqual(baseline["warmup_iterations"], 2)

        self.assertEqual(candidate["iterations"], 10)
        self.assertEqual(candidate["warmup_iterations"], 2)

        environment = baseline["environment"]

        self.assertIn("python_version", environment)
        self.assertIn("python_implementation", environment)
        self.assertIn("operating_system", environment)
        self.assertIn("operating_system_version", environment)
        self.assertIn("architecture", environment)
        self.assertIn("processor", environment)
        self.assertIn("liboqs_version", environment)
        self.assertIn("liboqs_python_version", environment)

    def test_report_preserves_operation_comparison_metrics(self):
        comparison = self.create_comparison()

        report = self.build_report(comparison)

        operations = report[
            "pqc_benchmark_comparisons"
        ][0]["operation_comparisons"]

        self.assertEqual(len(operations), 2)

        key_generation = operations[0]

        self.assertEqual(
            key_generation["operation_name"],
            "Key Generation",
        )

        self.assertEqual(
            key_generation["baseline_mean_time_ns"],
            100,
        )

        self.assertEqual(
            key_generation["candidate_mean_time_ns"],
            125,
        )

        self.assertEqual(
            key_generation["absolute_delta_ns"],
            25,
        )

        self.assertAlmostEqual(
            key_generation["percentage_change"],
            25.0,
        )

        self.assertEqual(
            key_generation["baseline_median_time_ns"],
            95,
        )

        self.assertEqual(
            key_generation["candidate_median_time_ns"],
            120,
        )

        self.assertEqual(
            key_generation["baseline_standard_deviation_ns"],
            10.0,
        )

        self.assertEqual(
            key_generation["candidate_standard_deviation_ns"],
            12.0,
        )

    def test_report_preserves_negative_percentage_change(self):
        comparison = self.create_comparison()

        report = self.build_report(comparison)

        operations = report[
            "pqc_benchmark_comparisons"
        ][0]["operation_comparisons"]

        encapsulation = next(
            operation
            for operation in operations
            if operation["operation_name"] == "Encapsulation"
        )

        self.assertEqual(
            encapsulation["absolute_delta_ns"],
            -20,
        )

        self.assertAlmostEqual(
            encapsulation["percentage_change"],
            -10.0,
        )

    def test_report_preserves_missing_operations(self):
        baseline = self.create_benchmark(
            operation_values=[
                (
                    "Key Generation",
                    100,
                    95,
                    80,
                    120,
                    10.0,
                ),
                (
                    "Encapsulation",
                    200,
                    190,
                    170,
                    230,
                    15.0,
                ),
                (
                    "Decapsulation",
                    150,
                    145,
                    130,
                    170,
                    12.0,
                ),
            ],
        )

        candidate = self.create_benchmark(
            parameter_set="ML-KEM-1024",
            operation_values=[
                (
                    "Key Generation",
                    125,
                    120,
                    110,
                    145,
                    12.0,
                ),
                (
                    "Encapsulation",
                    180,
                    175,
                    160,
                    210,
                    13.0,
                ),
            ],
        )

        comparison = self.create_comparison(
            baseline=baseline,
            candidate=candidate,
        )

        report = self.build_report(comparison)

        serialized = report["pqc_benchmark_comparisons"][0]

        self.assertEqual(
            serialized["baseline_only_operations"],
            ["Decapsulation"],
        )

        self.assertEqual(
            serialized["candidate_only_operations"],
            [],
        )

    def test_report_preserves_warning_details(self):
        baseline = self.create_benchmark(
            iterations=10,
            warmup_iterations=2,
        )

        candidate = self.create_benchmark(
            parameter_set="ML-KEM-1024",
            iterations=20,
            warmup_iterations=5,
        )

        comparison = self.create_comparison(
            baseline=baseline,
            candidate=candidate,
        )

        report = self.build_report(comparison)

        warnings = report[
            "pqc_benchmark_comparisons"
        ][0]["warnings"]

        warning_types = {
            warning["warning_type"]
            for warning in warnings
        }

        self.assertIn(
            "iterations_mismatch",
            warning_types,
        )

        self.assertIn(
            "warmup_mismatch",
            warning_types,
        )

        for warning in warnings:
            self.assertTrue(warning["message"])

    def test_zero_baseline_percentage_is_exported_as_null(self):
        baseline = self.create_benchmark(
            operation_values=[
                (
                    "Key Generation",
                    0,
                    0,
                    0,
                    0,
                    0.0,
                ),
            ],
        )

        candidate = self.create_benchmark(
            parameter_set="ML-KEM-1024",
            operation_values=[
                (
                    "Key Generation",
                    100,
                    95,
                    80,
                    120,
                    10.0,
                ),
            ],
        )

        comparison = self.create_comparison(
            baseline=baseline,
            candidate=candidate,
        )

        report = self.build_report(comparison)

        operation = report[
            "pqc_benchmark_comparisons"
        ][0]["operation_comparisons"][0]

        self.assertIsNone(
            operation["percentage_change"],
        )

        warnings = report[
            "pqc_benchmark_comparisons"
        ][0]["warnings"]

        self.assertTrue(
            any(
                warning["warning_type"] == "baseline_zero_time"
                for warning in warnings
            )
        )

        exported_json = json.dumps(report)

        self.assertIn(
            '"percentage_change": null',
            exported_json,
        )

    def test_export_report_preserves_benchmark_comparison(self):
        comparison = self.create_comparison()

        report = self.build_report(comparison)

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = (
                Path(temp_dir)
                / "reports"
                / "comparison.json"
            )

            export_project_report(
                report,
                output_path,
            )

            exported_data = json.loads(
                output_path.read_text(encoding="utf-8")
            )

            comparisons = exported_data[
                "pqc_benchmark_comparisons"
            ]

            self.assertEqual(len(comparisons), 1)

            self.assertEqual(
                comparisons[0]["baseline"]["parameter_set"],
                "ML-KEM-768",
            )

            self.assertEqual(
                comparisons[0]["candidate"]["parameter_set"],
                "ML-KEM-1024",
            )

            self.assertEqual(
                comparisons[0]["operation_comparisons"][0][
                    "absolute_delta_ns"
                ],
                25,
            )


if __name__ == "__main__":
    unittest.main()
