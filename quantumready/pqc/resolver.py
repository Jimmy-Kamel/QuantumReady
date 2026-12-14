"""Resolve standardised PQC parameter sets to OQS mechanisms."""

from quantumready.pqc.backend import (
    OQSBackend,
    UnsupportedMechanismError,
)
from quantumready.pqc.models import CryptographicPrimitive
from quantumready.pqc.oqs_mapping import PQC_TO_OQS_MECHANISM
from quantumready.pqc.registry import (
    get_pqc_algorithm,
    get_pqc_parameter_set,
)
from quantumready.pqc.resolution_models import PQCResolution


def resolve_pqc_parameter_set(
    algorithm_name,
    parameter_set_name,
    backend=None,
):
    """Resolve a PQC parameter set and verify backend availability."""

    algorithm = get_pqc_algorithm(algorithm_name)

    parameter_set = get_pqc_parameter_set(
        algorithm.name,
        parameter_set_name,
    )

    oqs_mechanism_name = PQC_TO_OQS_MECHANISM.get(
        parameter_set.name
    )

    if oqs_mechanism_name is None:
        raise KeyError(
            f"No OQS mechanism mapping exists for "
            f"parameter set '{parameter_set.name}'."
        )

    if backend is None:
        backend = OQSBackend()

    if algorithm.primitive == CryptographicPrimitive.KEM:
        enabled_mechanisms = backend.get_enabled_kem_mechanisms()

    elif algorithm.primitive == CryptographicPrimitive.DIGITAL_SIGNATURE:
        enabled_mechanisms = (
            backend.get_enabled_signature_mechanisms()
        )

    else:
        raise ValueError(
            f"Unsupported cryptographic primitive for "
            f"algorithm '{algorithm.name}'."
        )

    if oqs_mechanism_name not in enabled_mechanisms:
        raise UnsupportedMechanismError(
            f"Mechanism '{oqs_mechanism_name}' is not enabled "
            f"in the OQS backend."
        )

    return PQCResolution(
        algorithm_name=algorithm.name,
        parameter_set_name=parameter_set.name,
        oqs_mechanism_name=oqs_mechanism_name,
        security_category=parameter_set.security_category,
    )