
import tempfile
import unittest
from pathlib import Path

from quantumready.analysis.project_call_resolver import (
    analyze_project_calls,
)


def create_project(files):
    """Create a temporary Python project."""

    temp_dir = tempfile.TemporaryDirectory()
    project_root = Path(temp_dir.name)

    for relative_path, content in files.items():
        file_path = project_root / relative_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")

    return temp_dir, project_root


def find_call(calls, caller, callee):
    """Find a call by caller and callee."""

    return next(
        (
            call
            for call in calls
            if call.caller == caller and call.callee == callee
        ),
        None,
    )


class TestProjectCallResolution(unittest.TestCase):

    def test_resolves_direct_imported_function(self):
        files = {
            "app.py": """
from crypto import encrypt

def main():
    encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_aliased_function_import(self):
        files = {
            "app.py": """
from crypto import encrypt as secure_encrypt

def main():
    secure_encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "secure_encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_module_import(self):
        files = {
            "app.py": """
import crypto

def main():
    crypto.encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "crypto.encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_aliased_module_import(self):
        files = {
            "app.py": """
import crypto as crypt

def main():
    crypt.encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "crypt.encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_relative_import(self):
        files = {
            "app.py": """
from crypto import encrypt

def main():
    encrypt()
""",
            "crypto/__init__.py": "",
            "crypto/engine.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "encrypt")

            self.assertIsNotNone(call)
        finally:
            temp_dir.cleanup()

    def test_external_import_remains_unresolved(self):
        files = {
            "app.py": """
from requests import get

def main():
    get()
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "get")

            self.assertIsNotNone(call)
            self.assertIsNone(call.target)
            self.assertEqual(call.resolution_status, "unresolved")
        finally:
            temp_dir.cleanup()

    def test_local_function_takes_precedence(self):
        files = {
            "app.py": """
from crypto import encrypt

def encrypt():
    pass

def main():
    encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "app.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_imported_submodule(self):
        files = {
            "app.py": """
from crypto import engine

def main():
    engine.encrypt()
""",
            "crypto/__init__.py": "",
            "crypto/engine.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "engine.encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.engine.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_nested_module_import(self):
        files = {
            "app.py": """
import crypto.engine

def main():
    crypto.engine.encrypt()
""",
            "crypto/__init__.py": "",
            "crypto/engine.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(
                calls,
                "app.main",
                "crypto.engine.encrypt",
            )

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.engine.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_resolves_imported_class_method(self):
        files = {
            "app.py": """
from crypto import Cipher

def main():
    Cipher.encrypt()
""",
            "crypto.py": """
class Cipher:
    def encrypt(self):
        pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "Cipher.encrypt")

            self.assertIsNotNone(call)
            self.assertEqual(call.target, "crypto.Cipher.encrypt")
            self.assertEqual(call.resolution_status, "resolved")
        finally:
            temp_dir.cleanup()

    def test_ambiguous_import_remains_unresolved(self):
        files = {
            "app.py": """
from crypto_a import encrypt
from crypto_b import encrypt

def main():
    encrypt()
""",
            "crypto_a.py": """
def encrypt():
    pass
""",
            "crypto_b.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            calls = analyze_project_calls(root)
            call = find_call(calls, "app.main", "encrypt")

            self.assertIsNotNone(call)
            self.assertIsNone(call.target)
            self.assertEqual(call.resolution_status, "unresolved")
        finally:
            temp_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
