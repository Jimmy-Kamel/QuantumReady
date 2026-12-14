import unittest
from unittest.mock import patch

from quantumready.pqc.backend import UnsupportedMechanismError
from quantumready.pqc.oqs_mapping import PQC_TO_OQS_MECHANISM
from quantumready.pqc.registry import list_pqc_algorithms
from quantumready.pqc.resolution_models import PQCResolution
from quantumready.pqc.resolver import resolve_pqc_parameter_set


class FakeBackend:

    def __init__(
        self,
        kem_mechanisms=(),
        signature_mechanisms=(),
    ):
        self.kem_mechanisms = tuple(kem_mechanisms)
        self.signature_mechanisms = tuple(signature_mechanisms)

        self.kem_calls = 0
        self.signature_calls = 0

    def get_enabled_kem_mechanisms(self):
        self.kem_calls += 1
        return self.kem_mechanisms

    def get_enabled_signature_mechanisms(self):
        self.signature_calls += 1
        return self.signature_mechanisms


class TestPQCResolver(unittest.TestCase):

    def test_resolves_ml_kem_768(self):
        result = resolve_pqc_parameter_set(
            "ML-KEM",
            "ML-KEM-768",
        )

        self.assertIsInstance(result, PQCResolution)
        self.assertEqual(result.algorithm_name, "ML-KEM")
        self.assertEqual(result.parameter_set_name, "ML-KEM-768")
        self.assertEqual(result.oqs_mechanism_name, "ML-KEM-768")
        self.assertEqual(result.security_category, 3)

    def test_resolves_ml_dsa_65(self):
        result = resolve_pqc_parameter_set(
            "ML-DSA",
            "ML-DSA-65",
        )

        self.assertEqual(result.algorithm_name, "ML-DSA")
        self.assertEqual(result.parameter_set_name, "ML-DSA-65")
        self.assertEqual(result.oqs_mechanism_name, "ML-DSA-65")
        self.assertEqual(result.security_category, 3)

    def test_resolves_slh_dsa_parameter_set(self):
        result = resolve_pqc_parameter_set(
            "SLH-DSA",
            "SLH-DSA-SHA2-128s",
        )

        self.assertEqual(
            result.oqs_mechanism_name,
            "SLH_DSA_PURE_SHA2_128S",
        )
        self.assertEqual(result.security_category, 1)

    def test_rejects_unknown_algorithm(self):
        with self.assertRaises(KeyError):
            resolve_pqc_parameter_set(
                "UNKNOWN-ALGORITHM",
                "UNKNOWN-PARAMETER",
            )

    def test_rejects_parameter_set_from_wrong_algorithm(self):
        with self.assertRaises(KeyError):
            resolve_pqc_parameter_set(
                "ML-KEM",
                "ML-DSA-65",
            )

    def test_rejects_unknown_parameter_set(self):
        with self.assertRaises(KeyError):
            resolve_pqc_parameter_set(
                "ML-KEM",
                "ML-KEM-999",
            )

    def test_rejects_missing_oqs_mapping(self):
        with patch.dict(
            PQC_TO_OQS_MECHANISM,
            {"ML-KEM-768": None},
        ):
            with self.assertRaises(KeyError):
                resolve_pqc_parameter_set(
                    "ML-KEM",
                    "ML-KEM-768",
                )

    def test_all_registry_parameter_sets_can_be_resolved(self):
        for algorithm in list_pqc_algorithms():
            for parameter_set in algorithm.parameter_sets:
                with self.subTest(
                    algorithm=algorithm.name,
                    parameter_set=parameter_set.name,
                ):
                    result = resolve_pqc_parameter_set(
                        algorithm.name,
                        parameter_set.name,
                    )

                    self.assertEqual(
                        result.parameter_set_name,
                        parameter_set.name,
                    )

                    self.assertEqual(
                        result.oqs_mechanism_name,
                        PQC_TO_OQS_MECHANISM[parameter_set.name],
                    )

    def test_kem_uses_kem_mechanism_list(self):
        backend = FakeBackend(
            kem_mechanisms=["ML-KEM-768"],
        )

        result = resolve_pqc_parameter_set(
            "ML-KEM",
            "ML-KEM-768",
            backend=backend,
        )

        self.assertEqual(
            result.oqs_mechanism_name,
            "ML-KEM-768",
        )
        self.assertEqual(backend.kem_calls, 1)
        self.assertEqual(backend.signature_calls, 0)

    def test_signature_uses_signature_mechanism_list(self):
        backend = FakeBackend(
            signature_mechanisms=["ML-DSA-65"],
        )

        result = resolve_pqc_parameter_set(
            "ML-DSA",
            "ML-DSA-65",
            backend=backend,
        )

        self.assertEqual(
            result.oqs_mechanism_name,
            "ML-DSA-65",
        )
        self.assertEqual(backend.kem_calls, 0)
        self.assertEqual(backend.signature_calls, 1)

    def test_slh_dsa_uses_signature_mechanism_list(self):
        backend = FakeBackend(
            signature_mechanisms=[
                "SLH_DSA_PURE_SHA2_128S",
            ],
        )

        result = resolve_pqc_parameter_set(
            "SLH-DSA",
            "SLH-DSA-SHA2-128s",
            backend=backend,
        )

        self.assertEqual(
            result.oqs_mechanism_name,
            "SLH_DSA_PURE_SHA2_128S",
        )
        self.assertEqual(backend.kem_calls, 0)
        self.assertEqual(backend.signature_calls, 1)

    def test_rejects_disabled_kem_mechanism(self):
        backend = FakeBackend()

        with self.assertRaises(UnsupportedMechanismError):
            resolve_pqc_parameter_set(
                "ML-KEM",
                "ML-KEM-768",
                backend=backend,
            )

        self.assertEqual(backend.kem_calls, 1)
        self.assertEqual(backend.signature_calls, 0)

    def test_rejects_disabled_signature_mechanism(self):
        backend = FakeBackend()

        with self.assertRaises(UnsupportedMechanismError):
            resolve_pqc_parameter_set(
                "ML-DSA",
                "ML-DSA-65",
                backend=backend,
            )

        self.assertEqual(backend.kem_calls, 0)
        self.assertEqual(backend.signature_calls, 1)


if __name__ == "__main__":
    unittest.main()