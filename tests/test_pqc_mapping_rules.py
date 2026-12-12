import unittest

from quantumready.pqc.mapping_models import (
    CryptographicPurpose,
    MappingStatus,
)


class TestPQCMappingRules(unittest.TestCase):

    def test_rsa_key_establishment_maps_to_ml_kem(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "RSA",
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(result.recommended_algorithms, ("ML-KEM",))

    def test_rsa_signature_maps_to_signature_algorithms(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "RSA",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(
            result.recommended_algorithms,
            ("ML-DSA", "SLH-DSA"),
        )

    def test_ecc_key_establishment_maps_to_ml_kem(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "ECC",
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(result.recommended_algorithms, ("ML-KEM",))

    def test_ecc_signature_maps_to_signature_algorithms(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "ECC",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(
            result.recommended_algorithms,
            ("ML-DSA", "SLH-DSA"),
        )

    def test_ecdsa_maps_to_signature_algorithms(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "ECDSA",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(
            result.recommended_algorithms,
            ("ML-DSA", "SLH-DSA"),
        )

    def test_dsa_maps_to_signature_algorithms(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "DSA",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(
            result.recommended_algorithms,
            ("ML-DSA", "SLH-DSA"),
        )

    def test_aes_has_no_direct_pqc_equivalent(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "AES",
            CryptographicPurpose.SYMMETRIC_ENCRYPTION,
        )

        self.assertEqual(
            result.status,
            MappingStatus.NO_DIRECT_EQUIVALENT,
        )
        self.assertEqual(result.recommended_algorithms, ())

    def test_sha256_has_no_direct_pqc_equivalent(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "SHA-256",
            CryptographicPurpose.HASHING,
        )

        self.assertEqual(
            result.status,
            MappingStatus.NO_DIRECT_EQUIVALENT,
        )
        self.assertEqual(result.recommended_algorithms, ())

    def test_unknown_purpose_requires_context(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "RSA",
            CryptographicPurpose.UNKNOWN,
        )

        self.assertEqual(
            result.status,
            MappingStatus.CONTEXT_REQUIRED,
        )
        self.assertEqual(result.recommended_algorithms, ())

    def test_unknown_algorithm_has_no_direct_equivalent(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "UNKNOWN-ALGORITHM",
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(
            result.status,
            MappingStatus.NO_DIRECT_EQUIVALENT,
        )

    def test_algorithm_matching_is_case_insensitive(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "rsa",
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(result.status, MappingStatus.MAPPED)
        self.assertEqual(result.recommended_algorithms, ("ML-KEM",))

    def test_algorithm_name_cannot_be_empty(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        with self.assertRaises(ValueError):
            map_classical_to_pqc(
                " ",
                CryptographicPurpose.KEY_ESTABLISHMENT,
            )
    def test_aes_with_signature_purpose_requires_context(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "AES",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.CONTEXT_REQUIRED)

    def test_hash_with_signature_purpose_requires_context(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "SHA-256",
            CryptographicPurpose.DIGITAL_SIGNATURE,
        )

        self.assertEqual(result.status, MappingStatus.CONTEXT_REQUIRED)

    def test_rsa_with_symmetric_encryption_purpose_requires_context(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "RSA",
            CryptographicPurpose.SYMMETRIC_ENCRYPTION,
        )

        self.assertEqual(result.status, MappingStatus.CONTEXT_REQUIRED)

    def test_ecdsa_with_key_establishment_purpose_requires_context(self):
        from quantumready.pqc.mapping_rules import map_classical_to_pqc

        result = map_classical_to_pqc(
            "ECDSA",
            CryptographicPurpose.KEY_ESTABLISHMENT,
        )

        self.assertEqual(result.status, MappingStatus.CONTEXT_REQUIRED)

if __name__ == "__main__":
    unittest.main()