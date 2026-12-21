
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch

from quantumready.pqc.benchmark_environment import (
    PQCBenchmarkEnvironment,
    collect_benchmark_environment,
)


class TestPQCBenchmarkEnvironment(unittest.TestCase):

    def setUp(self):
        self.valid_data = {
            "python_version": "3.12.0",
            "python_implementation": "CPython",
            "operating_system": "Windows",
            "operating_system_version": "11",
            "architecture": "AMD64",
            "processor": "Test CPU",
            "liboqs_version": "0.16.0",
            "liboqs_python_version": "0.16.0.2",
        }

        self.platform_patches = [
            patch(
                "quantumready.pqc.benchmark_environment.platform.python_version",
                return_value="3.12.0",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.python_implementation",
                return_value="CPython",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.system",
                return_value="Windows",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.version",
                return_value="11",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.release",
                return_value="11",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.machine",
                return_value="AMD64",
            ),
            patch(
                "quantumready.pqc.benchmark_environment.platform.processor",
                return_value="Test CPU",
            ),
        ]

        for platform_patch in self.platform_patches:
            platform_patch.start()
            self.addCleanup(platform_patch.stop)

    def test_create_valid_environment(self):
        environment = PQCBenchmarkEnvironment(
            **self.valid_data
        )

        self.assertEqual(environment.python_version, "3.12.0")
        self.assertEqual(environment.liboqs_version, "0.16.0")
        self.assertEqual(
            environment.liboqs_python_version,
            "0.16.0.2",
        )

    def test_optional_fields_can_be_none(self):
        for field in (
            "processor",
            "liboqs_version",
            "liboqs_python_version",
        ):
            with self.subTest(field=field):
                data = self.valid_data.copy()
                data[field] = None

                environment = PQCBenchmarkEnvironment(**data)

                self.assertIsNone(getattr(environment, field))

    def test_required_fields_cannot_be_empty(self):
        required_fields = (
            "python_version",
            "python_implementation",
            "operating_system",
            "operating_system_version",
            "architecture",
        )

        for field in required_fields:
            with self.subTest(field=field):
                data = self.valid_data.copy()
                data[field] = " "

                with self.assertRaises(ValueError):
                    PQCBenchmarkEnvironment(**data)

    def test_required_fields_cannot_be_non_strings(self):
        required_fields = (
            "python_version",
            "python_implementation",
            "operating_system",
            "operating_system_version",
            "architecture",
        )

        for field in required_fields:
            with self.subTest(field=field):
                data = self.valid_data.copy()
                data[field] = 123

                with self.assertRaises(TypeError):
                    PQCBenchmarkEnvironment(**data)

    def test_optional_fields_cannot_be_non_strings(self):
        optional_fields = (
            "processor",
            "liboqs_version",
            "liboqs_python_version",
        )

        for field in optional_fields:
            with self.subTest(field=field):
                data = self.valid_data.copy()
                data[field] = 123

                with self.assertRaises(TypeError):
                    PQCBenchmarkEnvironment(**data)

    def test_optional_fields_cannot_be_empty_strings(self):
        optional_fields = (
            "processor",
            "liboqs_version",
            "liboqs_python_version",
        )

        for field in optional_fields:
            with self.subTest(field=field):
                data = self.valid_data.copy()
                data[field] = " "

                with self.assertRaises(ValueError):
                    PQCBenchmarkEnvironment(**data)

    def test_environment_is_immutable(self):
        environment = PQCBenchmarkEnvironment(
            **self.valid_data
        )

        with self.assertRaises(FrozenInstanceError):
            environment.python_version = "3.13.0"

    def test_collect_environment(self):
        oqs_module = SimpleNamespace(
            oqs_python_version=lambda: "0.16.0.2",
            oqs_version=lambda: "0.16.0",
        )

        with patch(
            "quantumready.pqc.benchmark_environment.importlib.import_module",
            return_value=oqs_module,
        ):
            environment = collect_benchmark_environment()

        self.assertEqual(environment.python_version, "3.12.0")
        self.assertEqual(
            environment.python_implementation,
            "CPython",
        )
        self.assertEqual(environment.operating_system, "Windows")
        self.assertEqual(
            environment.operating_system_version,
            "11",
        )
        self.assertEqual(environment.architecture, "AMD64")
        self.assertEqual(environment.processor, "Test CPU")
        self.assertEqual(environment.liboqs_version, "0.16.0")
        self.assertEqual(
            environment.liboqs_python_version,
            "0.16.0.2",
        )

    def test_collect_environment_with_missing_optional_values(self):
        with patch(
            "quantumready.pqc.benchmark_environment.platform.processor",
            return_value="",
        ):
            with patch(
                "quantumready.pqc.benchmark_environment.platform.machine",
                return_value="",
            ):
                with patch(
                    "quantumready.pqc.benchmark_environment.platform.version",
                    return_value="",
                ):
                    with patch(
                        "quantumready.pqc.benchmark_environment.platform.release",
                        return_value="11",
                    ):
                        with patch(
                            "quantumready.pqc.benchmark_environment.importlib.import_module",
                            side_effect=ImportError("Module unavailable"),
                        ):
                            environment = collect_benchmark_environment()

        self.assertIsNone(environment.processor)
        self.assertEqual(environment.architecture, "Unknown")
        self.assertEqual(
            environment.operating_system_version,
            "11",
        )
        self.assertIsNone(environment.liboqs_version)
        self.assertIsNone(environment.liboqs_python_version)

    def test_collect_environment_when_oqs_module_is_unavailable(self):
        with patch(
            "quantumready.pqc.benchmark_environment.importlib.import_module",
            side_effect=ImportError,
        ):
            environment = collect_benchmark_environment()

        self.assertIsNone(environment.liboqs_version)
        self.assertIsNone(environment.liboqs_python_version)
        self.assertEqual(environment.python_version, "3.12.0")

    def test_collect_environment_when_version_attributes_are_missing(self):
        oqs_module = SimpleNamespace()

        with patch(
            "quantumready.pqc.benchmark_environment.importlib.import_module",
            return_value=oqs_module,
        ):
            environment = collect_benchmark_environment()

        self.assertIsNone(environment.liboqs_version)
        self.assertIsNone(environment.liboqs_python_version)

    def test_collect_environment_when_version_functions_fail(self):
        def failing_version():
            raise RuntimeError("Version lookup failed")

        oqs_module = SimpleNamespace(
            oqs_python_version=failing_version,
            oqs_version=failing_version,
        )

        with patch(
            "quantumready.pqc.benchmark_environment.importlib.import_module",
            return_value=oqs_module,
        ):
            environment = collect_benchmark_environment()

        self.assertIsNone(environment.liboqs_version)
        self.assertIsNone(environment.liboqs_python_version)

    def test_collect_environment_rejects_invalid_version_values(self):
        oqs_module = SimpleNamespace(
            oqs_python_version=lambda: 123,
            oqs_version=lambda: " ",
        )

        with patch(
            "quantumready.pqc.benchmark_environment.importlib.import_module",
            return_value=oqs_module,
        ):
            environment = collect_benchmark_environment()

        self.assertIsNone(environment.liboqs_version)
        self.assertIsNone(environment.liboqs_python_version)


if __name__ == "__main__":
    unittest.main()
