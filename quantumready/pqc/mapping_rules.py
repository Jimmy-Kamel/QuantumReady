from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
    MappingStatus,
    PQCMapping,
)


_SIGNATURE_ALGORITHMS = ("ML-DSA", "SLH-DSA")

_HASH_ALGORITHMS = {
    "MD5",
    "SHA-1",
    "SHA-256",
    "SHA-384",
    "SHA-512",
}

_SUPPORTED_ALGORITHMS = {
    "RSA",
    "ECC",
    "ECDSA",
    "DSA",
    "AES",
    *_HASH_ALGORITHMS,
}


def map_classical_to_pqc(classical_algorithm, purpose):
    """Map a classical cryptographic algorithm to suitable PQC options."""

    if not isinstance(classical_algorithm, str):
        raise TypeError("Classical algorithm must be a string.")

    algorithm = classical_algorithm.strip().upper()

    if not algorithm:
        raise ValueError("Classical algorithm cannot be empty.")

    if not isinstance(purpose, CryptographicPurpose):
        raise TypeError("Purpose must be a CryptographicPurpose.")

    if purpose == CryptographicPurpose.UNKNOWN:
        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale=(
                "The cryptographic purpose must be identified before "
                "a suitable PQC algorithm can be recommended."
            ),
        )

    if algorithm not in _SUPPORTED_ALGORITHMS:
        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.NO_DIRECT_EQUIVALENT,
            recommended_algorithms=(),
            rationale=(
                "The algorithm is not covered by the current "
                "classical-to-PQC mapping rules."
            ),
        )

    if algorithm in {"RSA", "ECC"}:
        if purpose == CryptographicPurpose.KEY_ESTABLISHMENT:
            return PQCMapping(
                classical_algorithm=algorithm,
                purpose=purpose,
                status=MappingStatus.MAPPED,
                recommended_algorithms=("ML-KEM",),
                rationale=(
                    "ML-KEM is a post-quantum key encapsulation "
                    "mechanism suitable for key establishment."
                ),
            )

        if purpose == CryptographicPurpose.DIGITAL_SIGNATURE:
            return PQCMapping(
                classical_algorithm=algorithm,
                purpose=purpose,
                status=MappingStatus.MAPPED,
                recommended_algorithms=_SIGNATURE_ALGORITHMS,
                rationale=(
                    "ML-DSA and SLH-DSA are post-quantum digital "
                    "signature algorithms."
                ),
            )

        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale=(
                "The specified purpose does not establish a supported "
                "mapping for this algorithm."
            ),
        )

    if algorithm in {"ECDSA", "DSA"}:
        if purpose == CryptographicPurpose.DIGITAL_SIGNATURE:
            return PQCMapping(
                classical_algorithm=algorithm,
                purpose=purpose,
                status=MappingStatus.MAPPED,
                recommended_algorithms=_SIGNATURE_ALGORITHMS,
                rationale=(
                    "ML-DSA and SLH-DSA provide post-quantum "
                    "digital signature options."
                ),
            )

        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale=(
                "ECDSA and DSA are signature algorithms. "
                "The supplied purpose does not match their "
                "known cryptographic operation."
            ),
        )

    if algorithm == "AES":
        if purpose == CryptographicPurpose.SYMMETRIC_ENCRYPTION:
            return PQCMapping(
                classical_algorithm=algorithm,
                purpose=purpose,
                status=MappingStatus.NO_DIRECT_EQUIVALENT,
                recommended_algorithms=(),
                rationale=(
                    "The current PQC registry does not contain a direct "
                    "replacement for symmetric encryption algorithms."
                ),
            )

        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale=(
                "AES is a symmetric encryption algorithm. "
                "The supplied purpose does not match its known operation."
            ),
        )

    if algorithm in _HASH_ALGORITHMS:
        if purpose == CryptographicPurpose.HASHING:
            return PQCMapping(
                classical_algorithm=algorithm,
                purpose=purpose,
                status=MappingStatus.NO_DIRECT_EQUIVALENT,
                recommended_algorithms=(),
                rationale=(
                    "The current PQC registry does not contain a direct "
                    "replacement for hash functions."
                ),
            )

        return PQCMapping(
            classical_algorithm=algorithm,
            purpose=purpose,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale=(
                "The algorithm is a hash function. "
                "The supplied purpose does not match its known operation."
            ),
        )

    return PQCMapping(
        classical_algorithm=algorithm,
        purpose=purpose,
        status=MappingStatus.CONTEXT_REQUIRED,
        recommended_algorithms=(),
        rationale=(
            "Additional cryptographic context is required to determine "
            "a suitable migration approach."
        ),
    )