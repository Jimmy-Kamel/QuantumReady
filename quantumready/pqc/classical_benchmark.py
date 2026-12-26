
import platform
import statistics
import time
from importlib.metadata import version

from cryptography.hazmat.backends.openssl.backend import backend

from quantumready.pqc.classical_backend import ClassicalBackend
from quantumready.pqc.classical_benchmark_models import (
    ClassicalBenchmarkOperationResult,
    ClassicalBenchmarkResult,
)


class ClassicalBenchmarker:
    """Run performance benchmarks for classical digital signatures."""

    TEST_MESSAGE = b"QuantumReady PQC benchmark test message."

    def __init__(self, backend_adapter=None):
        self.backend = (
            backend_adapter
            if backend_adapter is not None
            else ClassicalBackend()
        )

    @staticmethod
    def _validate_counts(iterations, warmup_iterations):
        if isinstance(iterations, bool) or not isinstance(iterations, int):
            raise TypeError("Iterations must be an integer.")

        if iterations <= 0:
            raise ValueError("Iterations must be greater than zero.")

        if isinstance(warmup_iterations, bool) or not isinstance(
            warmup_iterations, int
        ):
            raise TypeError("Warm-up iterations must be an integer.")

        if warmup_iterations < 0:
            raise ValueError("Warm-up iterations cannot be negative.")

    @staticmethod
    def _measure_operation(operation_name, operation, iterations):
        durations_ms = []

        for _ in range(iterations):
            start_ns = time.perf_counter_ns()
            operation()
            end_ns = time.perf_counter_ns()

            durations_ms.append(
                (end_ns - start_ns) / 1_000_000
            )

        return ClassicalBenchmarkOperationResult(
            operation_name=operation_name,
            iterations=iterations,
            mean_time_ms=statistics.mean(durations_ms),
            median_time_ms=statistics.median(durations_ms),
            min_time_ms=min(durations_ms),
            max_time_ms=max(durations_ms),
            stddev_time_ms=(
                statistics.pstdev(durations_ms)
                if len(durations_ms) > 1
                else 0.0
            ),
        )

    @staticmethod
    def _collect_environment():
        try:
            processor = platform.processor() or platform.machine()
        except Exception:
            processor = "Unknown"

        return {
            "python_version": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "operating_system": platform.system(),
            "operating_system_version": platform.version(),
            "architecture": platform.machine(),
            "processor": processor,
            "cryptography_version": version("cryptography"),
            "cryptography_backend_version": backend.openssl_version_text(),
        }

    def run(self, iterations=100, warmup_iterations=5):
        """Benchmark ECDSA P-256 key generation, signing and verification."""

        self._validate_counts(iterations, warmup_iterations)

        algorithm_name = ClassicalBackend.ALGORITHM_NAME
        message = self.TEST_MESSAGE

        public_key, private_key = (
            self.backend.generate_signature_keypair(algorithm_name)
        )

        signature = self.backend.sign(private_key, message)

        if not self.backend.verify(public_key, message, signature):
            raise RuntimeError(
                "Classical signature preflight verification failed."
            )

        def generate_keypair():
            return self.backend.generate_signature_keypair(algorithm_name)

        def sign_message():
            return self.backend.sign(private_key, message)

        def verify_signature():
            return self.backend.verify(public_key, message, signature)

        operations = (
            ("Key Generation", generate_keypair),
            ("Signing", sign_message),
            ("Verification", verify_signature),
        )

        # Warm-up each operation. Check verification in the same call.
        for operation_name, operation in operations:
            for _ in range(warmup_iterations):
                operation_result = operation()

                if (
                    operation_name == "Verification"
                    and not operation_result
                ):
                    raise RuntimeError(
                        "Signature verification failed during warm-up."
                    )

        operation_results = []

        for operation_name, operation in operations:
            result = self._measure_operation(
                operation_name=operation_name,
                operation=operation,
                iterations=iterations,
            )
            operation_results.append(result)

        environment = self._collect_environment()

        return ClassicalBenchmarkResult(
            algorithm_name=algorithm_name,
            operations=tuple(operation_results),
            public_key_size_bytes=len(public_key),
            private_key_size_bytes=len(private_key),
            signature_size_bytes=len(signature),
            iterations=iterations,
            warmup_iterations=warmup_iterations,
            **environment,
        )


def run_classical_benchmark(iterations=100, warmup_iterations=5):
    """Convenience function for running an ECDSA P-256 benchmark."""

    benchmarker = ClassicalBenchmarker()

    return benchmarker.run(
        iterations=iterations,
        warmup_iterations=warmup_iterations,
    )
