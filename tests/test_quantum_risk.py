
import unittest

from quantumready.analysis.quantum_risk import (
    assess_quantum_risk,
)


class TestQuantumRiskAssessment(unittest.TestCase):

    def test_rsa_uses_shor_algorithm(self):
        result = assess_quantum_risk("RSA")

        self.assertEqual(result.quantum_algorithm, "Shor")
        self.assertEqual(result.risk_level, "Critical")

    def test_ecc_uses_shor_algorithm(self):
        result = assess_quantum_risk("ECC")

        self.assertEqual(result.quantum_algorithm, "Shor")
        self.assertEqual(result.risk_level, "Critical")

    def test_aes_uses_grover_algorithm(self):
        result = assess_quantum_risk("AES")

        self.assertEqual(result.quantum_algorithm, "Grover")
        self.assertEqual(result.risk_level, "Moderate")

    def test_sha256_assessment(self):
        result = assess_quantum_risk("SHA-256")

        self.assertEqual(result.quantum_algorithm, "Grover")
        self.assertEqual(result.risk_level, "Moderate")
        self.assertEqual(
            result.affected_security,
            "Hash preimage resistance",
        )

    def test_algorithm_name_is_case_insensitive(self):
        result = assess_quantum_risk("rsa")

        self.assertEqual(result.algorithm, "RSA")
        self.assertEqual(result.risk_level, "Critical")

    def test_unknown_algorithm(self):
        result = assess_quantum_risk("UNKNOWN")

        self.assertEqual(result.quantum_algorithm, "Unknown")
        self.assertEqual(result.risk_level, "Unassessed")


if __name__ == "__main__":
    unittest.main()
