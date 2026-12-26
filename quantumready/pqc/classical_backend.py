import importlib


class ClassicalBackendUnavailableError(RuntimeError):
    """Raised when the classical cryptography backend is unavailable."""


class UnsupportedClassicalAlgorithmError(ValueError):
    """Raised when an unsupported classical algorithm is requested."""


class ClassicalBackend:
    """Backend adapter for classical digital signature algorithms."""

    ALGORITHM_NAME = "ECDSA-P256"

    def __init__(self, cryptography_modules=None):
        if cryptography_modules is None:
            try:
                ec = importlib.import_module(
                    "cryptography.hazmat.primitives.asymmetric.ec"
                )
                hashes = importlib.import_module(
                    "cryptography.hazmat.primitives.hashes"
                )
                serialization = importlib.import_module(
                    "cryptography.hazmat.primitives.serialization"
                )
                exceptions = importlib.import_module(
                    "cryptography.exceptions"
                )

            except ImportError as exc:
                raise ClassicalBackendUnavailableError(
                    "The cryptography package is not available."
                ) from exc

            self._ec = ec
            self._hashes = hashes
            self._serialization = serialization
            self._invalid_signature = exceptions.InvalidSignature

        else:
            self._ec = cryptography_modules["ec"]
            self._hashes = cryptography_modules["hashes"]
            self._serialization = cryptography_modules[
                "serialization"
            ]
            self._invalid_signature = cryptography_modules[
                "InvalidSignature"
            ]

    @staticmethod
    def _validate_bytes(value, name, allow_empty=False):
        if not isinstance(value, bytes):
            raise TypeError(f"{name} must be bytes.")

        if not allow_empty and not value:
            raise ValueError(f"{name} cannot be empty.")

        return value

    @classmethod
    def _validate_algorithm(cls, algorithm_name):
        if not isinstance(algorithm_name, str):
            raise TypeError("Algorithm name must be a string.")

        algorithm_name = algorithm_name.strip()

        if not algorithm_name:
            raise ValueError("Algorithm name cannot be empty.")

        if algorithm_name != cls.ALGORITHM_NAME:
            raise UnsupportedClassicalAlgorithmError(
                f"Unsupported classical algorithm: {algorithm_name}"
            )

        return algorithm_name

    def generate_signature_keypair(
        self,
        algorithm_name=ALGORITHM_NAME,
    ):
        """Generate an ECDSA P-256 public and private key pair."""

        self._validate_algorithm(algorithm_name)

        private_key = self._ec.generate_private_key(
            self._ec.SECP256R1()
        )

        public_key = private_key.public_key()

        public_key_bytes = public_key.public_bytes(
            encoding=self._serialization.Encoding.DER,
            format=self._serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        private_key_bytes = private_key.private_bytes(
            encoding=self._serialization.Encoding.DER,
            format=self._serialization.PrivateFormat.PKCS8,
            encryption_algorithm=(
                self._serialization.NoEncryption()
            ),
        )

        return public_key_bytes, private_key_bytes

    def sign(self, secret_key, message):
        """Sign a message using an ECDSA P-256 private key."""

        secret_key = self._validate_bytes(
            secret_key,
            "Secret key",
        )

        message = self._validate_bytes(
            message,
            "Message",
            allow_empty=True,
        )

        private_key = (
            self._serialization.load_der_private_key(
                secret_key,
                password=None,
            )
        )

        if not isinstance(
            private_key,
            self._ec.EllipticCurvePrivateKey,
        ):
            raise ValueError(
                "Secret key must be an elliptic curve private key."
            )

        if not isinstance(
            private_key.curve,
            self._ec.SECP256R1,
        ):
            raise ValueError(
                "Secret key must use the P-256 curve."
            )

        signature = private_key.sign(
            message,
            self._ec.ECDSA(
                self._hashes.SHA256()
            ),
        )

        return signature

    def verify(self, public_key, message, signature):
        """Verify an ECDSA P-256 digital signature."""

        public_key = self._validate_bytes(
            public_key,
            "Public key",
        )

        message = self._validate_bytes(
            message,
            "Message",
            allow_empty=True,
        )

        signature = self._validate_bytes(
            signature,
            "Signature",
        )

        loaded_public_key = (
            self._serialization.load_der_public_key(
                public_key
            )
        )

        if not isinstance(
            loaded_public_key,
            self._ec.EllipticCurvePublicKey,
        ):
            raise ValueError(
                "Public key must be an elliptic curve public key."
            )

        if not isinstance(
            loaded_public_key.curve,
            self._ec.SECP256R1,
        ):
            raise ValueError(
                "Public key must use the P-256 curve."
            )

        try:
            loaded_public_key.verify(
                signature,
                message,
                self._ec.ECDSA(
                    self._hashes.SHA256()
                ),
            )

        except self._invalid_signature:
            return False

        return True