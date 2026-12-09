
from quantumready.pqc.models import (
    AlgorithmFamily,
    CryptographicPrimitive,
    PQCAlgorithm,
    PQCParameterSet,
    StandardisationStatus,
)


def _parameter_set(name, category, strength):
    return PQCParameterSet(
        name=name,
        security_category=category,
        classical_security_strength_bits=strength,
    )


ML_KEM = PQCAlgorithm(
    name="ML-KEM",
    standard="FIPS 203",
    family=AlgorithmFamily.LATTICE_BASED,
    primitive=CryptographicPrimitive.KEM,
    intended_use="Key establishment",
    parameter_sets=(
        _parameter_set("ML-KEM-512", 1, 128),
        _parameter_set("ML-KEM-768", 3, 192),
        _parameter_set("ML-KEM-1024", 5, 256),
    ),
    standardisation_status=StandardisationStatus.FINAL,
    official_reference="https://csrc.nist.gov/pubs/fips/203/final",
)


ML_DSA = PQCAlgorithm(
    name="ML-DSA",
    standard="FIPS 204",
    family=AlgorithmFamily.LATTICE_BASED,
    primitive=CryptographicPrimitive.DIGITAL_SIGNATURE,
    intended_use="Digital signature generation and verification",
    parameter_sets=(
        _parameter_set("ML-DSA-44", 2, 128),
        _parameter_set("ML-DSA-65", 3, 192),
        _parameter_set("ML-DSA-87", 5, 256),
    ),
    standardisation_status=StandardisationStatus.FINAL,
    official_reference="https://csrc.nist.gov/pubs/fips/204/final",
)


SLH_DSA = PQCAlgorithm(
    name="SLH-DSA",
    standard="FIPS 205",
    family=AlgorithmFamily.HASH_BASED,
    primitive=CryptographicPrimitive.DIGITAL_SIGNATURE,
    intended_use="Stateless hash-based digital signatures",
    parameter_sets=(
        _parameter_set("SLH-DSA-SHA2-128s", 1, 128),
        _parameter_set("SLH-DSA-SHA2-128f", 1, 128),
        _parameter_set("SLH-DSA-SHA2-192s", 3, 192),
        _parameter_set("SLH-DSA-SHA2-192f", 3, 192),
        _parameter_set("SLH-DSA-SHA2-256s", 5, 256),
        _parameter_set("SLH-DSA-SHA2-256f", 5, 256),
        _parameter_set("SLH-DSA-SHAKE-128s", 1, 128),
        _parameter_set("SLH-DSA-SHAKE-128f", 1, 128),
        _parameter_set("SLH-DSA-SHAKE-192s", 3, 192),
        _parameter_set("SLH-DSA-SHAKE-192f", 3, 192),
        _parameter_set("SLH-DSA-SHAKE-256s", 5, 256),
        _parameter_set("SLH-DSA-SHAKE-256f", 5, 256),
    ),
    standardisation_status=StandardisationStatus.FINAL,
    official_reference="https://csrc.nist.gov/pubs/fips/205/final",
)


PQC_REGISTRY = (
    ML_KEM,
    ML_DSA,
    SLH_DSA,
)


def list_pqc_algorithms():
    """Return all registered PQC algorithms."""
    return PQC_REGISTRY


def get_pqc_algorithm(name):
    """Find a registered PQC algorithm by name."""
    normalised_name = name.strip().upper()

    for algorithm in PQC_REGISTRY:
        if algorithm.name.upper() == normalised_name:
            return algorithm

    raise KeyError(
        f"PQC algorithm '{name}' is not registered."
    )
