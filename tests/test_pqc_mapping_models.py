
import unittest
from dataclasses import FrozenInstanceError

from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
    MappingStatus,
    PQCMapping,
)


class TestPQCMappingModels(unittest.TestCase):

    def test_create_valid_mapped_result(self):
        mapping = PQCMapping(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            status=MappingStatus.MAPPED,
            recommended_algorithms=("ML-KEM",),
            rationale="ML-KEM supports post-quantum key establishment.",
        )

        self.assertEqual(mapping.classical_algorithm, "RSA")
        self.assertEqual(mapping.recommended_algorithms, ("ML-KEM",))

    def test_create_context_required_result(self):
        mapping = PQCMapping(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.UNKNOWN,
            status=MappingStatus.CONTEXT_REQUIRED,
            recommended_algorithms=(),
            rationale="The original cryptographic purpose is unknown.",
        )

        self.assertEqual(mapping.status, MappingStatus.CONTEXT_REQUIRED)

    def test_create_no_direct_equivalent_result(self):
        mapping = PQCMapping(
            classical_algorithm="AES",
            purpose=CryptographicPurpose.SYMMETRIC_ENCRYPTION,
            status=MappingStatus.NO_DIRECT_EQUIVALENT,
            recommended_algorithms=(),
            rationale="The current PQC registry has no direct equivalent.",
        )

        self.assertEqual(
            mapping.status,
            MappingStatus.NO_DIRECT_EQUIVALENT,
        )

    def test_classical_algorithm_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            PQCMapping(
                classical_algorithm=" ",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                status=MappingStatus.MAPPED,
                recommended_algorithms=("ML-KEM",),
                rationale="Valid rationale.",
            )

    def test_purpose_must_be_valid_enum(self):
        with self.assertRaises(TypeError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose="key_establishment",
                status=MappingStatus.MAPPED,
                recommended_algorithms=("ML-KEM",),
                rationale="Valid rationale.",
            )

    def test_status_must_be_valid_enum(self):
        with self.assertRaises(TypeError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                status="mapped",
                recommended_algorithms=("ML-KEM",),
                rationale="Valid rationale.",
            )

    def test_mapped_result_requires_recommendation(self):
        with self.assertRaises(ValueError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                status=MappingStatus.MAPPED,
                recommended_algorithms=(),
                rationale="Valid rationale.",
            )

    def test_unmapped_result_cannot_have_recommendations(self):
        with self.assertRaises(ValueError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.UNKNOWN,
                status=MappingStatus.CONTEXT_REQUIRED,
                recommended_algorithms=("ML-KEM",),
                rationale="Valid rationale.",
            )

    def test_recommended_algorithms_must_be_unique(self):
        with self.assertRaises(ValueError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                status=MappingStatus.MAPPED,
                recommended_algorithms=("ML-KEM", "ML-KEM"),
                rationale="Valid rationale.",
            )

    def test_rationale_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            PQCMapping(
                classical_algorithm="RSA",
                purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
                status=MappingStatus.MAPPED,
                recommended_algorithms=("ML-KEM",),
                rationale=" ",
            )

    def test_mapping_is_immutable(self):
        mapping = PQCMapping(
            classical_algorithm="RSA",
            purpose=CryptographicPurpose.KEY_ESTABLISHMENT,
            status=MappingStatus.MAPPED,
            recommended_algorithms=("ML-KEM",),
            rationale="Valid rationale.",
        )

        with self.assertRaises(FrozenInstanceError):
            mapping.classical_algorithm = "ECC"


if __name__ == "__main__":
    unittest.main()
