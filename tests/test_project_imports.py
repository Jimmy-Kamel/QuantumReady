
import tempfile
import unittest
from pathlib import Path

from quantumready.analysis.project_imports import (
    build_module_index,
    discover_imports,
    resolve_relative_import,
)


class TestBuildModuleIndex(unittest.TestCase):

    def test_discovers_python_modules(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            (root / "app.py").write_text(
                "def main(): pass",
                encoding="utf-8",
            )

            package = root / "crypto"
            package.mkdir()

            (package / "__init__.py").write_text(
                "",
                encoding="utf-8",
            )

            (package / "rsa.py").write_text(
                "def encrypt(): pass",
                encoding="utf-8",
            )

            modules = build_module_index(root)

            self.assertIn("app", modules)
            self.assertIn("crypto", modules)
            self.assertIn("crypto.rsa", modules)

    def test_skips_excluded_directories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            excluded = root / ".venv"
            excluded.mkdir()

            (excluded / "ignored.py").write_text(
                "",
                encoding="utf-8",
            )

            (root / "app.py").write_text(
                "",
                encoding="utf-8",
            )

            modules = build_module_index(root)

            self.assertIn("app", modules)
            self.assertNotIn(
                ".venv.ignored",
                modules,
            )

    def test_raises_error_for_missing_directory(self):
        with self.assertRaises(NotADirectoryError):
            build_module_index(
                Path("directory_that_does_not_exist")
            )


class TestDiscoverImports(unittest.TestCase):

    def test_discovers_regular_import(self):
        source = "import hashlib"

        imports = discover_imports(
            source,
            importer_module="app",
        )

        self.assertEqual(len(imports), 1)
        self.assertEqual(
            imports[0].imported_module,
            "hashlib",
        )
        self.assertEqual(imports[0].local_name, "hashlib")
        self.assertEqual(imports[0].import_kind, "module")

    def test_discovers_aliased_import(self):
        source = "import hashlib as h"

        imports = discover_imports(
            source,
            importer_module="app",
        )

        self.assertEqual(imports[0].local_name, "h")
        self.assertEqual(
            imports[0].imported_module,
            "hashlib",
        )

    def test_discovers_from_import(self):
        source = "from hashlib import sha256"

        imports = discover_imports(
            source,
            importer_module="app",
        )

        self.assertEqual(
            imports[0].imported_module,
            "hashlib",
        )
        self.assertEqual(
            imports[0].imported_name,
            "sha256",
        )
        self.assertEqual(
            imports[0].local_name,
            "sha256",
        )

    def test_discovers_aliased_symbol_import(self):
        source = "from hashlib import sha256 as hash_function"

        imports = discover_imports(
            source,
            importer_module="app",
        )

        self.assertEqual(
            imports[0].local_name,
            "hash_function",
        )
        self.assertEqual(
            imports[0].imported_name,
            "sha256",
        )

    def test_preserves_import_line_number(self):
        source = (
            "import os\n"
            "\n"
            "import hashlib\n"
        )

        imports = discover_imports(
            source,
            importer_module="app",
        )

        self.assertEqual(imports[0].line, 1)
        self.assertEqual(imports[1].line, 3)

    def test_raises_syntax_error_for_invalid_source(self):
        source = "def broken(:"

        with self.assertRaises(SyntaxError):
            discover_imports(
                source,
                importer_module="app",
            )


class TestResolveRelativeImport(unittest.TestCase):

    def test_resolves_single_dot_import(self):
        result = resolve_relative_import(
            importer_module="crypto.service",
            is_package=False,
            level=1,
            imported_module="utils",
        )

        self.assertEqual(result, "crypto.utils")

    def test_resolves_double_dot_import(self):
        result = resolve_relative_import(
            importer_module="crypto.services.auth",
            is_package=False,
            level=2,
            imported_module="utils",
        )

        self.assertEqual(result, "crypto.utils")

    def test_resolves_import_inside_package(self):
        result = resolve_relative_import(
            importer_module="crypto.services",
            is_package=True,
            level=1,
            imported_module="utils",
        )

        self.assertEqual(result, "crypto.services.utils")

    def test_rejects_relative_import_above_package_root(self):
        result = resolve_relative_import(
            importer_module="app",
            is_package=False,
            level=1,
            imported_module="utils",
        )

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
