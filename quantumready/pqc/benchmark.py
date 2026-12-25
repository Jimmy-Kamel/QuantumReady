
import statistics
import time

from quantumready.pqc.backend import OQSBackend
from quantumready.pqc.benchmark_models import (
    PQCBenchmarkOperationResult,
    PQCBenchmarkResult,
)
from quantumready.pqc.configuration_models import (
    PQCMigrationConfiguration,
)
from quantumready.pqc.mapping_models import CryptographicPurpose


class PQCBenchmarker:
    """Benchmark the performance of PQC migration operations."""

    TEST_MESSAGE = (
        b"QuantumReady PQC benchmark test message."
    )

    def __init__(self, backend=None):
        self.backend = (
            backend if backend is not None else OQSBackend()
        )

    @staticmethod
    def _validate_counts(iterations, warmup_iterations):
        if (
            not isinstance(iterations, int)
            or isinstance(iterations, bool)
        ):
            raise TypeError("Iterations must be an integer.")

        if iterations <= 0:
            raise ValueError(
                "Iterations must be greater than zero."
            )

        if (
            not isinstance(warmup_iterations, int)
            or isinstance(warmup_iterations, bool)
        ):
            raise TypeError(
                "Warm-up iterations must be an integer."
            )

        if warmup_iterations < 0:
            raise ValueError(
                "Warm-up iterations cannot be negative."
            )

    @staticmethod
    def _measure_operation(
        operation_name,
        operation,
        iterations,
        warmup_iterations,
    ):
        """Measure an operation and calculate its statistics."""

        for _ in range(warmup_iterations):
            operation()

        measurements = []

        for _ in range(iterations):
            start_time = time.perf_counter_ns()
            operation()
            elapsed_time = time.perf_counter_ns() - start_time

            measurements.append(elapsed_time)

        return PQCBenchmarkOperationResult(
            operation_name=operation_name,
            iterations=iterations,
            mean_time_ns=round(
                statistics.mean(measurements)
            ),
            median_time_ns=round(
                statistics.median(measurements)
            ),
            min_time_ns=min(measurements),
            max_time_ns=max(measurements),
            standard_deviation_ns=statistics.pstdev(
                measurements
            ),
        )

    def run(
        self,
        configuration,
        iterations=100,
        warmup_iterations=5,
    ):
        """Run performance benchmarks for a PQC configuration."""

        if not isinstance(
            configuration,
            PQCMigrationConfiguration,
        ):
            raise TypeError(
                "Configuration must be a "
                "PQCMigrationConfiguration."
            )

        self._validate_counts(
            iterations,
            warmup_iterations,
        )

        if (
            configuration.purpose
            == CryptographicPurpose.KEY_ESTABLISHMENT
        ):
            operations = self._benchmark_kem(
                configuration,
                iterations,
                warmup_iterations,
            )

        elif (
            configuration.purpose
            == CryptographicPurpose.DIGITAL_SIGNATURE
        ):
            operations = self._benchmark_signature(
                configuration,
                iterations,
                warmup_iterations,
            )

        else:
            raise ValueError(
                "Benchmarking supports key establishment "
                "and digital signature configurations only."
            )

        return PQCBenchmarkResult(
            configuration=configuration,
            operations=tuple(operations),
            iterations=iterations,
            warmup_iterations=warmup_iterations,
        )

    def _benchmark_kem(
        self,
        configuration,
        iterations,
        warmup_iterations,
    ):
        """Benchmark KEM key generation and secret exchange."""

        mechanism = (
            configuration.resolution.oqs_mechanism_name
        )

        # Prepare keys outside the timed operations.
        public_key, secret_key = (
            self.backend.generate_kem_keypair(mechanism)
        )

        # Perform a preflight encapsulation.
        ciphertext, expected_secret = (
            self.backend.encapsulate(
                mechanism,
                public_key,
            )
        )

        # Verify that decapsulation recovers the shared secret.
        actual_secret = self.backend.decapsulate(
            mechanism,
            secret_key,
            ciphertext,
        )

        if actual_secret != expected_secret:
            raise RuntimeError(
                "KEM shared secret validation failed "
                "before benchmarking."
            )

        operations = [
            (
                "Key Generation",
                lambda: self.backend.generate_kem_keypair(
                    mechanism
                ),
            ),
            (
                "Encapsulation",
                lambda: self.backend.encapsulate(
                    mechanism,
                    public_key,
                ),
            ),
            (
                "Decapsulation",
                lambda: self.backend.decapsulate(
                    mechanism,
                    secret_key,
                    ciphertext,
                ),
            ),
        ]

        return [
            self._measure_operation(
                operation_name=name,
                operation=operation,
                iterations=iterations,
                warmup_iterations=warmup_iterations,
            )
            for name, operation in operations
        ]

    def _benchmark_signature(
        self,
        configuration,
        iterations,
        warmup_iterations,
    ):
        """Benchmark signature key generation, signing and verification."""

        mechanism = (
            configuration.resolution.oqs_mechanism_name
        )

        # Prepare keys outside the timed operations.
        public_key, secret_key = (
            self.backend.generate_signature_keypair(
                mechanism
            )
        )

        # Create a signature for the preflight check.
        signature = self.backend.sign(
            mechanism,
            secret_key,
            self.TEST_MESSAGE,
        )

        if not signature:
            raise RuntimeError(
                "Signature generation failed before benchmarking."
            )

        # Confirm that the initial signature is valid.
        is_valid = self.backend.verify(
            mechanism,
            public_key,
            self.TEST_MESSAGE,
            signature,
        )

        if not is_valid:
            raise RuntimeError(
                "Signature validation failed before benchmarking."
            )

        def verify_signature():
            """Verify a signature and reject unsuccessful results."""

            is_valid = self.backend.verify(
                mechanism,
                public_key,
                self.TEST_MESSAGE,
                signature,
            )

            if not is_valid:
                raise RuntimeError(
                    "Signature verification failed during "
                    "benchmarking."
                )

            return is_valid

        def generate_signature():
            """Generate a signature and check its result."""

            generated_signature = self.backend.sign(
                mechanism,
                secret_key,
                self.TEST_MESSAGE,
            )

            if not generated_signature:
                raise RuntimeError(
                    "Signature generation failed during "
                    "benchmarking."
                )

            return generated_signature

        operations = [
            (
                "Key Generation",
                lambda: self.backend.generate_signature_keypair(
                    mechanism
                ),
            ),
            (
                "Signing",
                generate_signature,
            ),
            (
                "Verification",
                verify_signature,
            ),
        ]

        return [
            self._measure_operation(
                operation_name=name,
                operation=operation,
                iterations=iterations,
                warmup_iterations=warmup_iterations,
            )
            for name, operation in operations
        ]


def run_pqc_benchmark(
    configuration,
    backend=None,
    iterations=100,
    warmup_iterations=5,
):
    """Run a PQC performance benchmark."""

    benchmarker = PQCBenchmarker(backend=backend)

    return benchmarker.run(
        configuration=configuration,
        iterations=iterations,
        warmup_iterations=warmup_iterations,
    )
