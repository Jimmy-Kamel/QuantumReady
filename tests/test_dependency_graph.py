
import unittest

from quantumready.analysis.dependency_analyzer import (
    analyze_dependencies,
)


class TestDependencyGraph(unittest.TestCase):

    def test_graph_contains_functions_and_classes(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

def main():
    return 10
"""

        result = analyze_dependencies(source_code)

        self.assertIn("Encryption", result.graph.nodes)
        self.assertIn(
            "Encryption.generate_key",
            result.graph.nodes,
        )
        self.assertIn("main", result.graph.nodes)

    def test_graph_creates_edge_for_resolved_function_call(self):
        source_code = """
def generate_key():
    return None

def main():
    generate_key()
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 1)

        edge = result.graph.edges[0]

        self.assertEqual(edge.source, "main")
        self.assertEqual(edge.target, "generate_key")
        self.assertEqual(edge.callee, "generate_key")
        self.assertGreater(edge.line, 0)

    def test_graph_creates_edge_for_method_call(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

    def run(self):
        self.generate_key()
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 1)

        edge = result.graph.edges[0]

        self.assertEqual(
            edge.source,
            "Encryption.run",
        )
        self.assertEqual(
            edge.target,
            "Encryption.generate_key",
        )

    def test_unresolved_calls_are_not_graph_edges(self):
        source_code = """
def main():
    print("Hello")
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 0)
        self.assertEqual(
            len(result.graph.unresolved_calls),
            1,
        )

        call = result.graph.unresolved_calls[0]

        self.assertEqual(call.callee, "print")
        self.assertEqual(
            call.resolution_status,
            "unresolved",
        )

    def test_ambiguous_calls_are_preserved(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

class KeyManager:
    def generate_key(self):
        return None

def main():
    generate_key()
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 0)
        self.assertEqual(
            len(result.graph.unresolved_calls),
            1,
        )

        call = result.graph.unresolved_calls[0]

        self.assertEqual(
            call.resolution_status,
            "ambiguous",
        )

    def test_multiple_calls_create_multiple_edges(self):
        source_code = """
def generate_key():
    return None

def encrypt():
    return None

def main():
    generate_key()
    encrypt()
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 2)

        targets = {
            edge.target
            for edge in result.graph.edges
        }

        self.assertEqual(
            targets,
            {"generate_key", "encrypt"},
        )

    def test_module_level_calls_do_not_create_edges(self):
        source_code = """
def generate_key():
    return None

generate_key()
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.graph.edges), 0)
        self.assertEqual(
            len(result.graph.unresolved_calls),
            0,
        )


if __name__ == "__main__":
    unittest.main()
