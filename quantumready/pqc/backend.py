
import importlib


class BackendUnavailableError(RuntimeError):
    """Raised when the OQS backend cannot be loaded."""


class UnsupportedMechanismError(ValueError):
    """Raised when a requested mechanism is not enabled."""


class OQSBackend:
    """Backend adapter for the Open Quantum Safe Python library."""

    def __init__(self, oqs_module=None):
        if oqs_module is None:
            try:
                oqs_module = importlib.import_module("oqs")
            except ImportError as exc:
                raise BackendUnavailableError(
                    "The liboqs-python package is not available."
                ) from exc

        self._oqs = oqs_module

    @staticmethod
    def _validate_mechanism_name(name):
        if not isinstance(name, str):
            raise TypeError("Mechanism name must be a string.")

        name = name.strip()

        if not name:
            raise ValueError("Mechanism name cannot be empty.")

        return name

    @staticmethod
    def _validate_bytes(value, name, allow_empty=False):
        if not isinstance(value, bytes):
            raise TypeError(f"{name} must be bytes.")

        if not allow_empty and not value:
            raise ValueError(f"{name} cannot be empty.")

        return value

    def _require_enabled_mechanism(self, name, enabled_mechanisms):
        name = self._validate_mechanism_name(name)

        if name not in enabled_mechanisms:
            raise UnsupportedMechanismError(
                f"Mechanism '{name}' is not enabled in the OQS backend."
            )

        return name

    def get_enabled_kem_mechanisms(self):
        """Return enabled key encapsulation mechanisms."""
        return tuple(self._oqs.get_enabled_kem_mechanisms())

    def get_enabled_signature_mechanisms(self):
        """Return enabled digital signature mechanisms."""
        return tuple(self._oqs.get_enabled_sig_mechanisms())

    def generate_kem_keypair(self, algorithm_name):
        """Generate and return a KEM public and secret key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_kem_mechanisms(),
        )

        with self._oqs.KeyEncapsulation(algorithm_name) as mechanism:
            public_key = mechanism.generate_keypair()
            secret_key = mechanism.export_secret_key()

        return public_key, secret_key

    def encapsulate(self, algorithm_name, public_key):
        """Encapsulate a shared secret using a recipient public key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_kem_mechanisms(),
        )
        public_key = self._validate_bytes(public_key, "Public key")

        with self._oqs.KeyEncapsulation(algorithm_name) as mechanism:
            ciphertext, shared_secret = mechanism.encap_secret(public_key)

        return ciphertext, shared_secret

    def decapsulate(self, algorithm_name, secret_key, ciphertext):
        """Recover a shared secret using the recipient secret key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_kem_mechanisms(),
        )
        secret_key = self._validate_bytes(secret_key, "Secret key")
        ciphertext = self._validate_bytes(ciphertext, "Ciphertext")

        with self._oqs.KeyEncapsulation(
            algorithm_name,
            secret_key=secret_key,
        ) as mechanism:
            shared_secret = mechanism.decap_secret(ciphertext)

        return shared_secret

    def generate_signature_keypair(self, algorithm_name):
        """Generate and return a signature public and secret key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_signature_mechanisms(),
        )

        with self._oqs.Signature(algorithm_name) as mechanism:
            public_key = mechanism.generate_keypair()
            secret_key = mechanism.export_secret_key()

        return public_key, secret_key

    def sign(self, algorithm_name, secret_key, message):
        """Sign a message using a signature secret key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_signature_mechanisms(),
        )
        secret_key = self._validate_bytes(secret_key, "Secret key")
        message = self._validate_bytes(
            message,
            "Message",
            allow_empty=True,
        )

        with self._oqs.Signature(
            algorithm_name,
            secret_key=secret_key,
        ) as mechanism:
            signature = mechanism.sign(message)

        return signature

    def verify(self, algorithm_name, public_key, message, signature):
        """Verify a digital signature using a public key."""
        algorithm_name = self._require_enabled_mechanism(
            algorithm_name,
            self.get_enabled_signature_mechanisms(),
        )
        public_key = self._validate_bytes(public_key, "Public key")
        message = self._validate_bytes(
            message,
            "Message",
            allow_empty=True,
        )
        signature = self._validate_bytes(signature, "Signature")

        with self._oqs.Signature(algorithm_name) as mechanism:
            return mechanism.verify(message, signature, public_key)
