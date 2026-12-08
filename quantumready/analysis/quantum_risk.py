
from dataclasses import dataclass


@dataclass(frozen=True)
class QuantumRiskAssessment:
    algorithm: str
    quantum_algorithm: str
    risk_level: str
    affected_security: str
    explanation: str


QUANTUM_RISK_RULES = {
    "RSA": {
        "quantum_algorithm": "Shor",
        "risk_level": "Critical",
        "affected_security": "Public-key encryption and key exchange",
        "explanation": (
            "Shor's algorithm could efficiently factor large integers, "
            "undermining RSA security on a sufficiently powerful "
            "fault-tolerant quantum computer."
        ),
    },
    "ECC": {
        "quantum_algorithm": "Shor",
        "risk_level": "Critical",
        "affected_security": "Elliptic curve cryptography",
        "explanation": (
            "Shor's algorithm could solve the elliptic curve "
            "discrete logarithm problem, undermining ECC security."
        ),
    },
    "ECDSA": {
        "quantum_algorithm": "Shor",
        "risk_level": "Critical",
        "affected_security": "Digital signatures",
        "explanation": (
            "Shor's algorithm could solve the elliptic curve "
            "discrete logarithm problem used by ECDSA."
        ),
    },
    "DSA": {
        "quantum_algorithm": "Shor",
        "risk_level": "Critical",
        "affected_security": "Digital signatures",
        "explanation": (
            "Shor's algorithm could solve the discrete logarithm "
            "problem underlying DSA."
        ),
    },
    "AES": {
        "quantum_algorithm": "Grover",
        "risk_level": "Moderate",
        "affected_security": "Symmetric encryption key search",
        "explanation": (
            "Grover's algorithm provides a quadratic speedup for "
            "unstructured key search. The actual security impact "
            "depends on the AES key length."
        ),
    },
    "SHA-1": {
        "quantum_algorithm": "Grover",
        "risk_level": "High",
        "affected_security": "Hash preimage resistance",
        "explanation": (
            "Grover's algorithm could reduce generic preimage "
            "search security. SHA-1 also has existing classical "
            "collision weaknesses."
        ),
    },
    "SHA-256": {
        "quantum_algorithm": "Grover",
        "risk_level": "Moderate",
        "affected_security": "Hash preimage resistance",
        "explanation": (
            "Grover's algorithm could reduce the generic preimage "
            "security of SHA-256 from approximately 256 bits "
            "to 128 bits."
        ),
    },
    "SHA-384": {
        "quantum_algorithm": "Grover",
        "risk_level": "Low",
        "affected_security": "Hash preimage resistance",
        "explanation": (
            "Grover's algorithm could reduce generic preimage "
            "security from approximately 384 bits to 192 bits."
        ),
    },
    "SHA-512": {
        "quantum_algorithm": "Grover",
        "risk_level": "Low",
        "affected_security": "Hash preimage resistance",
        "explanation": (
            "Grover's algorithm could reduce generic preimage "
            "security from approximately 512 bits to 256 bits."
        ),
    },
    "MD5": {
        "quantum_algorithm": "Grover",
        "risk_level": "High",
        "affected_security": "Hash security",
        "explanation": (
            "MD5 is already considered cryptographically broken "
            "due to classical weaknesses. Its quantum risk is "
            "not the primary reason it should be avoided."
        ),
    },
}


def assess_quantum_risk(
    algorithm: str,
) -> QuantumRiskAssessment:
    """Assess the preliminary quantum risk of an algorithm."""

    normalized_algorithm = algorithm.strip().upper()

    rule = QUANTUM_RISK_RULES.get(normalized_algorithm)

    if rule is None:
        return QuantumRiskAssessment(
            algorithm=normalized_algorithm,
            quantum_algorithm="Unknown",
            risk_level="Unassessed",
            affected_security="Unknown",
            explanation=(
                "No quantum risk assessment rule is currently "
                "available for this algorithm."
            ),
        )

    return QuantumRiskAssessment(
        algorithm=normalized_algorithm,
        quantum_algorithm=rule["quantum_algorithm"],
        risk_level=rule["risk_level"],
        affected_security=rule["affected_security"],
        explanation=rule["explanation"],
    )
