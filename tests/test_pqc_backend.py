
import importlib
import unittest
from unittest.mock import patch

from quantumready.pqc.backend import (
    BackendUnavailableError,
    OQSBackend,
    UnsupportedMechanismError,
)


class FakeOQS:
    @staticmethod
    def get_enabled_kem_mechanisms():
        return ["ML-KEM-768"]

    @staticmethod
    def get_enabled_sig_mechanisms():
        return ["ML-DSA-65"]


class TestOQSBackend(unittest.TestCase):

    def setUp(self):
        self.backend = OQSBackend(oqs_module=FakeOQS)

    def test_backend_initialisation(self):
        self.assertIsInstance(self.backend, OQSBackend)

    def test_get_enabled_kem_mechanisms(self):
        mechanisms = self.backend.get_enabled_kem_mechanisms()

        self.assertEqual(mechanisms, ("ML-KEM-768",))

    def test_get_enabled_signature_mechanisms(self):
        mechanisms = self.backend.get_enabled_signature_mechanisms()

        self.assertEqual(mechanisms, ("ML-DSA-65",))

    def test_unsupported_kem_mechanism_raises_error(self):
        with self.assertRaises(UnsupportedMechanismError):
            self.backend.generate_kem_keypair("UNKNOWN-KEM")

    def test_unsupported_signature_mechanism_raises_error(self):
        with self.assertRaises(UnsupportedMechanismError):
            self.backend.generate_signature_keypair("UNKNOWN-SIG")

    def test_mechanism_name_must_be_string(self):
        with self.assertRaises(TypeError):
            self.backend.generate_kem_keypair(None)

    def test_empty_mechanism_name_is_rejected(self):
        with self.assertRaises(ValueError):
            self.backend.generate_kem_keypair("   ")

    def test_public_key_must_be_bytes(self):
        with self.assertRaises(TypeError):
            self.backend.encapsulate("ML-KEM-768", "invalid-key")

    def test_empty_public_key_is_rejected(self):
        with self.assertRaises(ValueError):
            self.backend.encapsulate("ML-KEM-768", b"")

    def test_message_must_be_bytes(self):
        with self.assertRaises(TypeError):
            self.backend.sign(
                "ML-DSA-65",
                b"secret-key",
                "not-bytes",
            )

    def test_empty_message_is_allowed(self):
        message = self.backend._validate_bytes(
            b"",
            "Message",
            allow_empty=True,
        )

        self.assertEqual(message, b"")

    def test_backend_unavailable_raises_error(self):
        with patch(
            "quantumready.pqc.backend.importlib.import_module",
            side_effect=ImportError,
        ):
            with self.assertRaises(BackendUnavailableError):
                OQSBackend()


class TestOQSBackendIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if importlib.util.find_spec("oqs") is None:
            raise unittest.SkipTest(
                "liboqs-python is not installed."
            )

        cls.backend = OQSBackend()

    def test_ml_kem_round_trip(self):
        public_key, secret_key = (
            self.backend.generate_kem_keypair("ML-KEM-768")
        )

        ciphertext, sender_secret = self.backend.encapsulate(
            "ML-KEM-768",
            public_key,
        )

        recipient_secret = self.backend.decapsulate(
            "ML-KEM-768",
            secret_key,
            ciphertext,
        )

        self.assertEqual(sender_secret, recipient_secret)

    def test_ml_dsa_signature_round_trip(self):
        public_key, secret_key = (
            self.backend.generate_signature_keypair("ML-DSA-65")
        )

        message = b"QuantumReady backend integration test"

        signature = self.backend.sign(
            "ML-DSA-65",
            secret_key,
            message,
        )

        self.assertTrue(
            self.backend.verify(
                "ML-DSA-65",
                public_key,
                message,
                signature,
            )
        )

    def test_modified_message_fails_signature_verification(self):
        public_key, secret_key = (
            self.backend.generate_signature_keypair("ML-DSA-65")
        )

        message = b"Original QuantumReady message"

        signature = self.backend.sign(
            "ML-DSA-65",
            secret_key,
            message,
        )

        self.assertFalse(
            self.backend.verify(
                "ML-DSA-65",
                public_key,
                message + b" modified",
                signature,
            )
        )


if __name__ == "__main__":
    unittest.main()
