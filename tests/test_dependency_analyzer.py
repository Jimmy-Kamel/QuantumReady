
import unittest

from quantumready.analysis.dependency_analyzer import (
    analyze_dependencies,
)


class TestDependencyAnalyzer(unittest.TestCase):

    def test_detect_function(self):
        source_code = """
def encrypt():
    return True
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.symbols), 1)
        self.assertEqual(result.symbols[0].name, "encrypt")
        self.assertEqual(result.symbols[0].symbol_type, "function")

    def test_detect_class_and_method(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return True
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.symbols), 2)

        self.assertEqual(
            result.symbols[0].qualified_name,
            "Encryption",
        )

        self.assertEqual(
            result.symbols[1].qualified_name,
            "Encryption.generate_key",
        )

    def test_detect_function_call(self):
        source_code = """
def validate():
    return True

def encrypt():
    validate()
"""

        result = analyze_dependencies(source_code)

        self.assertTrue(
            any(
                call.caller == "encrypt"
                and call.callee == "validate"
                for call in result.calls
            )
        )

    def test_detect_method_call(self):
        source_code = """
class Encryption:
    def generate_key(self):
        self.validate()

    def validate(self):
        return True
"""

        result = analyze_dependencies(source_code)

        self.assertTrue(
            any(
                call.caller == "Encryption.generate_key"
                and call.callee == "self.validate"
                for call in result.calls
            )
        )

    def test_detect_async_function(self):
        source_code = """
async def connect():
    return True
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(result.symbols[0].name, "connect")
        self.assertEqual(result.symbols[0].symbol_type, "function")

    def test_detect_module_level_call(self):
        source_code = """
print("QuantumReady")
"""

        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.calls), 1)
        self.assertEqual(result.calls[0].caller, "module")
        self.assertEqual(result.calls[0].callee, "print")


if __name__ == "__main__":
    unittest.main()
