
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


class TestProjectDependencyGraph(unittest.TestCase):

    def test_graph_contains_project_qualified_nodes(self):
        files = {
            "app.py": """
def main():
    pass
""",
            "crypto.py": """
def encrypt():
    pass
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertIn("app.main", graph.nodes)
            self.assertIn("crypto.encrypt", graph.nodes)

        finally:
            temp_dir.cleanup()

    def test_graph_creates_cross_file_dependency_edge(self):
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

            self.assertEqual(len(graph.edges), 1)

            edge = graph.edges[0]

            self.assertEqual(edge.source, "app.main")
            self.assertEqual(edge.target, "crypto.encrypt")
            self.assertEqual(edge.callee, "encrypt")
            self.assertGreater(edge.line, 0)

        finally:
            temp_dir.cleanup()

    def test_graph_preserves_unresolved_calls(self):
        files = {
            "app.py": """
def main():
    unknown_function()
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 0)
            self.assertEqual(len(graph.unresolved_calls), 1)

            call = graph.unresolved_calls[0]

            self.assertEqual(call.caller, "app.main")
            self.assertEqual(call.callee, "unknown_function")
            self.assertEqual(call.resolution_status, "unresolved")

        finally:
            temp_dir.cleanup()

    def test_graph_preserves_ambiguous_calls(self):
        files = {
            "app.py": """
class Encryption:
    def generate_key(self):
        pass

class KeyManager:
    def generate_key(self):
        pass

def main():
    generate_key()
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 0)
            self.assertEqual(len(graph.unresolved_calls), 1)

            call = graph.unresolved_calls[0]

            self.assertEqual(call.callee, "generate_key")
            self.assertEqual(call.resolution_status, "ambiguous")

        finally:
            temp_dir.cleanup()

    def test_module_level_calls_do_not_create_edges(self):
        files = {
            "app.py": """
def main():
    pass

main()
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 0)

        finally:
            temp_dir.cleanup()

    def test_graph_contains_class_and_method_nodes(self):
        files = {
            "crypto.py": """
class Cipher:
    def encrypt(self):
        pass

    def run(self):
        self.encrypt()
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertIn("crypto.Cipher", graph.nodes)
            self.assertIn("crypto.Cipher.encrypt", graph.nodes)
            self.assertIn("crypto.Cipher.run", graph.nodes)

            self.assertEqual(len(graph.edges), 1)

            edge = graph.edges[0]

            self.assertEqual(
                edge.source,
                "crypto.Cipher.run",
            )
            self.assertEqual(
                edge.target,
                "crypto.Cipher.encrypt",
            )

        finally:
            temp_dir.cleanup()

    def test_graph_does_not_create_edges_for_external_calls(self):
        files = {
            "app.py": """
from requests import get

def main():
    get()
""",
        }

        temp_dir, root = create_project(files)

        try:
            graph = build_project_dependency_graph(root)

            self.assertEqual(len(graph.edges), 0)
            self.assertEqual(len(graph.unresolved_calls), 1)

        finally:
            temp_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
