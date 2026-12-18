import unittest

from quantumready.analysis.purpose_models import (
    PurposeAnalysisResult,
    PurposeAnalysisStatus,
)
from quantumready.pqc.mapping_models import CryptographicPurpose


class TestPurposeAnalysisResult(unittest.TestCase):

    def test_create_identified_result(self):
        result = PurposeAnalysisResult(
            algorithm="RSA",
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
            evidence=("private_key.sign",),
            source_symbol="Encryption.sign_message",
            confidence=0.95,
            status=PurposeAnalysisStatus.IDENTIFIED,
        )

        self.assertEqual(result.algorithm, "RSA")
        self.assertEqual(
            result.purpose,
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )
        self.assertEqual(result.confidence, 0.95)
        self.assertEqual(
            result.status,
            PurposeAnalysisStatus.IDENTIFIED,
        )

    def test_create_context_required_result(self):
        result = PurposeAnalysisResult(
            algorithm="RSA",
            purpose=CryptographicPurpose.UNKNOWN,
            evidence=("rsa.generate_private_key",),
            source_symbol="Encryption",
            confidence=0.0,
            status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
        )

        self.assertEqual(
            result.purpose,
            CryptographicPurpose.UNKNOWN,
        )

    def test_reject_empty_algorithm(self):
        with self.assertRaises(ValueError):
            PurposeAnalysisResult(
                algorithm=" ",
                purpose=CryptographicPurpose.UNKNOWN,
                evidence=(),
                source_symbol=None,
                confidence=0.0,
                status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
            )

    def test_reject_invalid_confidence(self):
        with self.assertRaises(ValueError):
            PurposeAnalysisResult(
                algorithm="RSA",
                purpose=CryptographicPurpose.UNKNOWN,
                evidence=(),
                source_symbol=None,
                confidence=1.5,
                status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
            )

    def test_reject_boolean_confidence(self):
        with self.assertRaises(TypeError):
            PurposeAnalysisResult(
                algorithm="RSA",
                purpose=CryptographicPurpose.UNKNOWN,
                evidence=(),
                source_symbol=None,
                confidence=True,
                status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
            )

    def test_reject_identified_unknown_purpose(self):
        with self.assertRaises(ValueError):
            PurposeAnalysisResult(
                algorithm="RSA",
                purpose=CryptographicPurpose.UNKNOWN,
                evidence=("rsa.sign",),
                source_symbol=None,
                confidence=0.9,
                status=PurposeAnalysisStatus.IDENTIFIED,
            )

    def test_reject_non_identified_known_purpose(self):
        with self.assertRaises(ValueError):
            PurposeAnalysisResult(
                algorithm="RSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                evidence=("rsa.sign",),
                source_symbol=None,
                confidence=0.9,
                status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
            )

    def test_reject_non_tuple_evidence(self):
        with self.assertRaises(TypeError):
            PurposeAnalysisResult(
                algorithm="RSA",
                purpose=CryptographicPurpose.UNKNOWN,
                evidence=["rsa.sign"],
                source_symbol=None,
                confidence=0.0,
                status=PurposeAnalysisStatus.CONTEXT_REQUIRED,
            )


if __name__ == "__main__":
    unittest.main()