import unittest

from quantumready.pqc.resolution_models import PQCResolution


class TestPQCResolution(unittest.TestCase):

    def setUp(self):
        self.resolution = PQCResolution(
            algorithm_name="ML-KEM",
            parameter_set_name="ML-KEM-768",
            oqs_mechanism_name="ML-KEM-768",
            security_category=3,
        )

    def test_valid_resolution(self):
        self.assertEqual(self.resolution.algorithm_name, "ML-KEM")
        self.assertEqual(
            self.resolution.parameter_set_name,
            "ML-KEM-768",
        )
        self.assertEqual(
            self.resolution.oqs_mechanism_name,
            "ML-KEM-768",
        )
        self.assertEqual(self.resolution.security_category, 3)

    def test_algorithm_name_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            PQCResolution("", "ML-KEM-768", "ML-KEM-768", 3)

    def test_parameter_set_name_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            PQCResolution("ML-KEM", "", "ML-KEM-768", 3)

    def test_oqs_mechanism_name_cannot_be_empty(self):
        with self.assertRaises(ValueError):
            PQCResolution("ML-KEM", "ML-KEM-768", "", 3)

    def test_algorithm_name_must_be_string(self):
        with self.assertRaises(TypeError):
            PQCResolution(123, "ML-KEM-768", "ML-KEM-768", 3)

    def test_parameter_set_name_must_be_string(self):
        with self.assertRaises(TypeError):
            PQCResolution("ML-KEM", 123, "ML-KEM-768", 3)

    def test_oqs_mechanism_name_must_be_string(self):
        with self.assertRaises(TypeError):
            PQCResolution("ML-KEM", "ML-KEM-768", 123, 3)

    def test_security_category_must_be_integer(self):
        with self.assertRaises(TypeError):
            PQCResolution("ML-KEM", "ML-KEM-768", "ML-KEM-768", "3")

    def test_security_category_must_not_be_boolean(self):
        with self.assertRaises(TypeError):
            PQCResolution("ML-KEM", "ML-KEM-768", "ML-KEM-768", True)

    def test_security_category_must_be_between_one_and_five(self):
        for category in (0, 6, -1):
            with self.subTest(category=category):
                with self.assertRaises(ValueError):
                    PQCResolution(
                        "ML-KEM",
                        "ML-KEM-768",
                        "ML-KEM-768",
                        category,
                    )

    def test_resolution_is_immutable(self):
        with self.assertRaises(AttributeError):
            self.resolution.algorithm_name = "ML-DSA"


if __name__ == "__main__":
    unittest.main()