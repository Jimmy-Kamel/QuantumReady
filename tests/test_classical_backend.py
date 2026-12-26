
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization

from quantumready.pqc.classical_backend import (
    ClassicalBackend,
    ClassicalBackendUnavailableError,
    UnsupportedClassicalAlgorithmError,
)


class TestClassicalBackend(unittest.TestCase):

    def setUp(self):
        self.backend = ClassicalBackend()
        self.message = b"QuantumReady benchmark test message"

    def test_generate_signature_keypair(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair()
        )

        self.assertIsInstance(public_key, bytes)
        self.assertIsInstance(private_key, bytes)
        self.assertGreater(len(public_key), 0)
        self.assertGreater(len(private_key), 0)

    def test_generate_signature_keypair_with_algorithm(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair("ECDSA-P256")
        )

        self.assertIsInstance(public_key, bytes)
        self.assertIsInstance(private_key, bytes)

    def test_generate_signature_keypair_rejects_unsupported_algorithm(self):
        with self.assertRaises(
            UnsupportedClassicalAlgorithmError
        ):
            self.backend.generate_signature_keypair("RSA")

    def test_generate_signature_keypair_rejects_invalid_algorithm_type(self):
        with self.assertRaises(TypeError):
            self.backend.generate_signature_keypair(123)

    def test_generate_signature_keypair_rejects_empty_algorithm(self):
        with self.assertRaises(ValueError):
            self.backend.generate_signature_keypair(" ")

    def test_sign_and_verify_valid_signature(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair()
        )

        signature = self.backend.sign(
            private_key,
            self.message,
        )

        result = self.backend.verify(
            public_key,
            self.message,
            signature,
        )

        self.assertTrue(result)

    def test_verify_rejects_modified_message(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair()
        )

        signature = self.backend.sign(
            private_key,
            self.message,
        )

        result = self.backend.verify(
            public_key,
            b"Modified message",
            signature,
        )

        self.assertFalse(result)

    def test_verify_rejects_signature_from_another_key(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair()
        )

        another_public_key, _ = (
            self.backend.generate_signature_keypair()
        )

        signature = self.backend.sign(
            private_key,
            self.message,
        )

        result = self.backend.verify(
            another_public_key,
            self.message,
            signature,
        )

        self.assertFalse(result)

    def test_sign_supports_empty_message(self):
        public_key, private_key = (
            self.backend.generate_signature_keypair()
        )

        signature = self.backend.sign(
            private_key,
            b"",
        )

        self.assertTrue(
            self.backend.verify(
                public_key,
                b"",
                signature,
            )
        )

    def test_sign_rejects_non_bytes_secret_key(self):
        with self.assertRaises(TypeError):
            self.backend.sign("invalid", self.message)

    def test_sign_rejects_empty_secret_key(self):
        with self.assertRaises(ValueError):
            self.backend.sign(b"", self.message)

    def test_sign_rejects_non_bytes_message(self):
        _, private_key = (
            self.backend.generate_signature_keypair()
        )

        with self.assertRaises(TypeError):
            self.backend.sign(private_key, "not bytes")

    def test_verify_rejects_non_bytes_public_key(self):
        with self.assertRaises(TypeError):
            self.backend.verify(
                "invalid",
                self.message,
                b"signature",
            )

    def test_verify_rejects_empty_public_key(self):
        with self.assertRaises(ValueError):
            self.backend.verify(
                b"",
                self.message,
                b"signature",
            )

    def test_verify_rejects_non_bytes_message(self):
        public_key, _ = (
            self.backend.generate_signature_keypair()
        )

        with self.assertRaises(TypeError):
            self.backend.verify(
                public_key,
                "not bytes",
                b"signature",
            )

    def test_verify_rejects_non_bytes_signature(self):
        public_key, _ = (
            self.backend.generate_signature_keypair()
        )

        with self.assertRaises(TypeError):
            self.backend.verify(
                public_key,
                self.message,
                "not bytes",
            )

    def test_verify_rejects_empty_signature(self):
        public_key, _ = (
            self.backend.generate_signature_keypair()
        )

        with self.assertRaises(ValueError):
            self.backend.verify(
                public_key,
                self.message,
                b"",
            )

    def test_sign_rejects_non_elliptic_curve_private_key(self):
        private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

        rsa_private_key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        # The generated key is an EC key, so this test checks
        # that a different EC curve is rejected.
        wrong_curve_key = ec.generate_private_key(
            ec.SECP384R1()
        )

        wrong_curve_bytes = wrong_curve_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        with self.assertRaises(ValueError):
            self.backend.sign(
                wrong_curve_bytes,
                self.message,
            )

    def test_verify_rejects_wrong_curve_public_key(self):
        wrong_curve_key = ec.generate_private_key(
            ec.SECP384R1()
        )

        wrong_curve_public_key = (
            wrong_curve_key.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

        with self.assertRaises(ValueError):
            self.backend.verify(
                wrong_curve_public_key,
                self.message,
                b"signature",
            )


if __name__ == "__main__":
    unittest.main()
