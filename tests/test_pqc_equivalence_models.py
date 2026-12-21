
import unittest

from quantumready.pqc.equivalence_models import (
    CryptographicEquivalenceResult,
    EquivalenceCheckResult,
    EquivalenceCheckStatus,
    EquivalenceStatus,
)
from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
)


class TestEquivalenceCheckResult(unittest.TestCase):

    def test_create_passed_check(self):
        result = EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.PASSED,
            message="Cryptographic purposes are compatible.",
        )

        self.assertEqual(
            result.status,
            EquivalenceCheckStatus.PASSED,
        )

    def test_reject_empty_check_name(self):
        with self.assertRaises(ValueError):
            EquivalenceCheckResult(
                check_name=" ",
                status=EquivalenceCheckStatus.PASSED,
                message="Check passed.",
            )

    def test_reject_invalid_status(self):
        with self.assertRaises(TypeError):
            EquivalenceCheckResult(
                check_name="Purpose Compatibility",
                status="passed",
                message="Check passed.",
            )

    def test_reject_empty_message(self):
        with self.assertRaises(ValueError):
            EquivalenceCheckResult(
                check_name="Purpose Compatibility",
                status=EquivalenceCheckStatus.PASSED,
                message=" ",
            )


class TestCryptographicEquivalenceResult(unittest.TestCase):

    def create_result(self):
        check = EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.PASSED,
            message="Cryptographic purposes are compatible.",
        )

        return CryptographicEquivalenceResult(
            classical_algorithm="RSA",
            pqc_algorithm="ML-DSA",
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
            status=EquivalenceStatus.COMPATIBLE,
            checks=(check,),
            limitations=(),
        )

    def test_create_compatible_result(self):
        result = self.create_result()

        self.assertEqual(result.classical_algorithm, "RSA")
        self.assertEqual(result.pqc_algorithm, "ML-DSA")
        self.assertEqual(
            result.status,
            EquivalenceStatus.COMPATIBLE,
        )

    def test_create_result_with_limitations(self):
        check = EquivalenceCheckResult(
            check_name="Interface Compatibility",
            status=EquivalenceCheckStatus.CONTEXT_REQUIRED,
            message="Interface requirements need further review.",
        )

        result = CryptographicEquivalenceResult(
            classical_algorithm="RSA",
            pqc_algorithm="ML-DSA",
            purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
            status=EquivalenceStatus.CONTEXT_REQUIRED,
            checks=(check,),
            limitations=("Application interface was not inspected.",),
        )

        self.assertEqual(len(result.limitations), 1)

    def test_reject_empty_classical_algorithm(self):
        with self.assertRaises(ValueError):
            CryptographicEquivalenceResult(
                classical_algorithm=" ",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(
                    EquivalenceCheckResult(
                        "Purpose Compatibility",
                        EquivalenceCheckStatus.PASSED,
                        "Compatible.",
                    ),
                ),
                limitations=(),
            )

    def test_reject_empty_pqc_algorithm(self):
        with self.assertRaises(ValueError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm=" ",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(
                    EquivalenceCheckResult(
                        "Purpose Compatibility",
                        EquivalenceCheckStatus.PASSED,
                        "Compatible.",
                    ),
                ),
                limitations=(),
            )

    def test_reject_invalid_purpose(self):
        with self.assertRaises(TypeError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose="digital_signature",
                status=EquivalenceStatus.COMPATIBLE,
                checks=(
                    EquivalenceCheckResult(
                        "Purpose Compatibility",
                        EquivalenceCheckStatus.PASSED,
                        "Compatible.",
                    ),
                ),
                limitations=(),
            )

    def test_reject_empty_checks(self):
        with self.assertRaises(ValueError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(),
                limitations=(),
            )

    def test_reject_non_tuple_checks(self):
        with self.assertRaises(TypeError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=[],
                limitations=(),
            )

    def test_reject_duplicate_check_names(self):
        check = EquivalenceCheckResult(
            check_name="Purpose Compatibility",
            status=EquivalenceCheckStatus.PASSED,
            message="Compatible.",
        )

        with self.assertRaises(ValueError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(check, check),
                limitations=(),
            )

    def test_reject_non_tuple_limitations(self):
        with self.assertRaises(TypeError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(
                    EquivalenceCheckResult(
                        "Purpose Compatibility",
                        EquivalenceCheckStatus.PASSED,
                        "Compatible.",
                    ),
                ),
                limitations=["Some limitation."],
            )

    def test_reject_empty_limitation(self):
        with self.assertRaises(ValueError):
            CryptographicEquivalenceResult(
                classical_algorithm="RSA",
                pqc_algorithm="ML-DSA",
                purpose=CryptographicPurpose.DIGITAL_SIGNATURE,
                status=EquivalenceStatus.COMPATIBLE,
                checks=(
                    EquivalenceCheckResult(
                        "Purpose Compatibility",
                        EquivalenceCheckStatus.PASSED,
                        "Compatible.",
                    ),
                ),
                limitations=(" ",),
            )


if __name__ == "__main__":
    unittest.main()
