
import importlib
import platform
from dataclasses import dataclass


@dataclass(frozen=True)
class PQCBenchmarkEnvironment:
    """Represent the environment used for a PQC benchmark."""

    python_version: str
    python_implementation: str
    operating_system: str
    operating_system_version: str
    architecture: str
    processor: str | None = None
    liboqs_version: str | None = None
    liboqs_python_version: str | None = None

    def __post_init__(self):
        required_fields = {
            "Python version": self.python_version,
            "Python implementation": self.python_implementation,
            "Operating system": self.operating_system,
            "Operating system version": self.operating_system_version,
            "Architecture": self.architecture,
        }

        for name, value in required_fields.items():
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a string.")

            if not value.strip():
                raise ValueError(f"{name} cannot be empty.")

        optional_fields = {
            "Processor": self.processor,
            "liboqs version": self.liboqs_version,
            "liboqs-python version": self.liboqs_python_version,
        }

        for name, value in optional_fields.items():
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a string.")

            if value is not None and not value.strip():
                raise ValueError(f"{name} cannot be empty.")


def _read_version(module, attribute_name):
    """Read a version attribute or function from a module."""

    try:
        value = getattr(module, attribute_name)

        if callable(value):
            value = value()

    except Exception:
        return None

    if not isinstance(value, str):
        return None

    value = value.strip()
    return value or None


def _collect_oqs_versions():
    """Collect liboqs and liboqs-python versions when available."""

    try:
        oqs_module = importlib.import_module("oqs")
    except Exception:
        return None, None

    liboqs_python_version = _read_version(
        oqs_module,
        "oqs_python_version",
    )

    liboqs_version = _read_version(
        oqs_module,
        "oqs_version",
    )

    return liboqs_version, liboqs_python_version


def collect_benchmark_environment() -> PQCBenchmarkEnvironment:
    """Collect metadata about the current benchmark environment."""

    processor = platform.processor().strip() or None

    liboqs_version, liboqs_python_version = (
        _collect_oqs_versions()
    )

    return PQCBenchmarkEnvironment(
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        operating_system=platform.system(),
        operating_system_version=(
            platform.version() or platform.release()
        ),
        architecture=platform.machine() or "Unknown",
        processor=processor,
        liboqs_version=liboqs_version,
        liboqs_python_version=liboqs_python_version,
    )
