
import tempfile
import unittest
from pathlib import Path

from quantumready.analysis.project_dependency_graph import (
    build_project_dependency_graph,
)


def create_project(files):
    """Create a temporary Python project for testing."""

    temp_dir = tempfile.TemporaryDirectory()
    project_root = Path(temp_dir.name)

    for relative_path, content in files.items():
        file_path = project_root / relative_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")

    return temp_dir, project_root


class TestProjectDependencyIntegration(unittest.TestCase):

    def test_resolves_relative_import_across_package_modules(self):
        files = {
            "security/__init__.py": "",
            "security/app.py": """
from .crypto import encrypt

def main():
    encrypt()
""",
            "security/crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertIn("security.app.main", graph.nodes)
            self.assertIn("security.crypto.encrypt", graph.nodes)

            self.assertEqual(len(graph.edges), 1)

            edge = graph.edges[0]

            self.assertEqual(
                edge.source,
                "security.app.main",
            )
            self.assertEqual(
                edge.target,
                "security.crypto.encrypt",
            )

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
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 1)

            edge = graph.edges[0]

            self.assertEqual(edge.source, "app.main")
            self.assertEqual(edge.target, "crypto.encrypt")
            self.assertEqual(edge.callee, "secure_encrypt")

        finally:
            temp_dir.cleanup()

    def test_preserves_multiple_call_sites(self):
        files = {
            "app.py": """
from crypto import encrypt

def main():
    encrypt()
    encrypt()
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 2)

            self.assertTrue(
                all(
                    edge.source == "app.main"
                    and edge.target == "crypto.encrypt"
                    for edge in graph.edges
                )
            )

            self.assertEqual(
                len({edge.line for edge in graph.edges}),
                2,
            )

        finally:
            temp_dir.cleanup()

    def test_all_edges_reference_existing_nodes(self):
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
            graph = build_project_dependency_graph(root)

            node_set = set(graph.nodes)

            for edge in graph.edges:
                self.assertIn(edge.source, node_set)
                self.assertIn(edge.target, node_set)

        finally:
            temp_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
