import unittest

from quantumready.analysis.algorithm_detector import detect_algorithms


class TestAlgorithmDetector(unittest.TestCase):

    def test_detect_rsa(self):
        code = """
from cryptography.hazmat.primitives.asymmetric import rsa

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
"""
        results = detect_algorithms(code)

        self.assertIn("RSA", [item.algorithm for item in results])

    def test_detect_sha256(self):
        code = """
import hashlib

result = hashlib.sha256(b"hello")
"""
        results = detect_algorithms(code)

        self.assertIn("SHA-256", [item.algorithm for item in results])

    def test_detect_aes(self):
        code = """
from cryptography.hazmat.primitives.ciphers import algorithms

cipher = algorithms.AES(b"0123456789abcdef")
"""
        results = detect_algorithms(code)

        self.assertIn("AES", [item.algorithm for item in results])

    def test_ignore_comments(self):
        code = """
# RSA and AES are mentioned here.
message = "SHA-256"
"""
        results = detect_algorithms(code)

        self.assertEqual(results, [])

    def test_detect_multiple_algorithms(self):
        code = """
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

digest = hashlib.sha256(b"test")
"""
        results = detect_algorithms(code)

        algorithms = [item.algorithm for item in results]

        self.assertIn("RSA", algorithms)
        self.assertIn("SHA-256", algorithms)


if __name__ == "__main__":
    unittest.main()
    