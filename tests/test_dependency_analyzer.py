
import unittest

from quantumready.analysis.dependency_analyzer import analyze_dependencies


class TestDependencyAnalyzer(unittest.TestCase):

    def test_detect_function(self):
        source_code = """
def calculate():
    return 10
"""
        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.symbols), 1)
        self.assertEqual(result.symbols[0].name, "calculate")
        self.assertEqual(
            result.symbols[0].qualified_name,
            "calculate",
        )
        self.assertEqual(result.symbols[0].symbol_type, "function")

    def test_detect_async_function(self):
        source_code = """
async def fetch_data():
    return "data"
"""
        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.symbols), 1)
        self.assertEqual(result.symbols[0].name, "fetch_data")
        self.assertEqual(result.symbols[0].symbol_type, "function")

    def test_detect_class_and_method(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None
"""
        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.symbols), 2)

        class_symbol = result.symbols[0]
        method_symbol = result.symbols[1]

        self.assertEqual(class_symbol.name, "Encryption")
        self.assertEqual(class_symbol.symbol_type, "class")

        self.assertEqual(method_symbol.name, "generate_key")
        self.assertEqual(
            method_symbol.qualified_name,
            "Encryption.generate_key",
        )
        self.assertEqual(method_symbol.symbol_type, "function")

    def test_detect_function_call(self):
        source_code = """
def calculate():
    return 10

def main():
    calculate()
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.caller == "main"
            and call.callee == "calculate"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertEqual(
            matching_calls[0].target,
            "calculate",
        )
        self.assertEqual(
            matching_calls[0].resolution_status,
            "resolved",
        )

    def test_detect_method_call(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

    def run(self):
        self.generate_key()
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.callee == "self.generate_key"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertEqual(
            matching_calls[0].caller,
            "Encryption.run",
        )
        self.assertEqual(
            matching_calls[0].target,
            "Encryption.generate_key",
        )
        self.assertEqual(
            matching_calls[0].resolution_status,
            "resolved",
        )

    def test_detect_module_level_call(self):
        source_code = """
print("Hello")
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.caller == "module"
            and call.callee == "print"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertIsNone(matching_calls[0].target)
        self.assertEqual(
            matching_calls[0].resolution_status,
            "unresolved",
        )

    def test_map_rsa_usage_to_function_and_class(self):
        source_code = """
from cryptography.hazmat.primitives.asymmetric import rsa

class Encryption:
    def generate_key(self):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
"""
        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.crypto_usages), 1)

        usage = result.crypto_usages[0]

        self.assertEqual(usage.algorithm, "RSA")
        self.assertEqual(
            usage.function,
            "Encryption.generate_key",
        )
        self.assertEqual(usage.class_name, "Encryption")
        self.assertIsNotNone(usage.line)
        self.assertIn("generate_private_key", usage.evidence)

    def test_crypto_usage_at_module_level(self):
        source_code = """
from cryptography.hazmat.primitives.asymmetric import rsa

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
"""
        result = analyze_dependencies(source_code)

        self.assertEqual(len(result.crypto_usages), 1)

        usage = result.crypto_usages[0]

        self.assertEqual(usage.algorithm, "RSA")
        self.assertIsNone(usage.function)
        self.assertIsNone(usage.class_name)

    def test_resolve_class_qualified_method_call(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

Encryption.generate_key()
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.callee == "Encryption.generate_key"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertEqual(
            matching_calls[0].target,
            "Encryption.generate_key",
        )
        self.assertEqual(
            matching_calls[0].resolution_status,
            "resolved",
        )

    def test_resolve_cls_method_call(self):
        source_code = """
class Encryption:
    @classmethod
    def generate_key(cls):
        return None

    @classmethod
    def run(cls):
        cls.generate_key()
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.callee == "cls.generate_key"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertEqual(
            matching_calls[0].target,
            "Encryption.generate_key",
        )
        self.assertEqual(
            matching_calls[0].resolution_status,
            "resolved",
        )

    def test_detect_ambiguous_function_call(self):
        source_code = """
class Encryption:
    def generate_key(self):
        return None

class KeyManager:
    def generate_key(self):
        return None

generate_key()
"""
        result = analyze_dependencies(source_code)

        matching_calls = [
            call
            for call in result.calls
            if call.callee == "generate_key"
        ]

        self.assertEqual(len(matching_calls), 1)
        self.assertIsNone(matching_calls[0].target)
        self.assertEqual(
            matching_calls[0].resolution_status,
            "ambiguous",
        )


if __name__ == "__main__":
    unittest.main()
