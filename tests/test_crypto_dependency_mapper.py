
import tempfile
import unittest
from pathlib import Path

from quantumready.analysis.crypto_dependency_mapper import (
    map_project_crypto_dependencies,
)


class TestCryptoDependencyMapper(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.project_root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, relative_path, content):
        path = self.project_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_maps_crypto_usage_to_function(self):

        self.create_file(
            "crypto.py",
            """
import rsa

def generate_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
""",
        )

        dependencies = map_project_crypto_dependencies(
            self.project_root
        )

        self.assertEqual(len(dependencies), 1)

        dependency = dependencies[0]

        self.assertEqual(dependency.algorithm, "RSA")
        self.assertEqual(
            dependency.symbol,
            "crypto.generate_key",
        )
        self.assertEqual(
            dependency.symbol_type,
            "function",
        )

    def test_maps_crypto_usage_to_class_method(self):

        self.create_file(
            "crypto.py",
            """
import rsa

class KeyManager:

    def generate(self):
        return rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
""",
        )

        dependencies = map_project_crypto_dependencies(
            self.project_root
        )

        self.assertEqual(len(dependencies), 1)

        dependency = dependencies[0]

        self.assertEqual(
            dependency.symbol,
            "crypto.KeyManager.generate",
        )
        self.assertEqual(
            dependency.symbol_type,
            "function",
        )

    def test_preserves_module_level_crypto_usage(self):

        self.create_file(
            "crypto.py",
            """
import hashlib

digest = hashlib.sha256(b"example").digest()
""",
        )

        dependencies = map_project_crypto_dependencies(
            self.project_root
        )

        self.assertEqual(len(dependencies), 1)

        dependency = dependencies[0]

        self.assertIsNone(dependency.symbol)
        self.assertEqual(
            dependency.symbol_type,
            "module",
        )
        self.assertEqual(
            dependency.algorithm,
            "SHA-256",
        )

    def test_maps_crypto_usage_across_multiple_modules(self):

        self.create_file(
            "first.py",
            """
import rsa

def generate_rsa():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
""",
        )

        self.create_file(
            "second.py",
            """
import hashlib

def calculate_hash():
    return hashlib.sha256(b"example").digest()
""",
        )

        dependencies = map_project_crypto_dependencies(
            self.project_root
        )

        self.assertEqual(len(dependencies), 2)

        modules = {
            dependency.module_name
            for dependency in dependencies
        }

        algorithms = {
            dependency.algorithm
            for dependency in dependencies
        }

        self.assertEqual(
            modules,
            {"first", "second"},
        )

        self.assertEqual(
            algorithms,
            {"RSA", "SHA-256"},
        )

    def test_dependency_results_are_sorted(self):

        self.create_file(
            "z_module.py",
            """
import hashlib

def calculate():
    return hashlib.sha256(b"test").digest()
""",
        )

        self.create_file(
            "a_module.py",
            """
import rsa

def generate():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
""",
        )

        dependencies = map_project_crypto_dependencies(
            self.project_root
        )

        module_names = [
            dependency.module_name
            for dependency in dependencies
        ]

        self.assertEqual(
            module_names,
            sorted(module_names),
        )


if __name__ == "__main__":
    unittest.main()
