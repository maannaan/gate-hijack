import unittest

from app.ledger import split_bill


class SplitBillTest(unittest.TestCase):
    def test_even_split(self) -> None:
        self.assertEqual(split_bill(100, 4), [25, 25, 25, 25])

    def test_remainder_goes_to_the_first_people(self) -> None:
        self.assertEqual(split_bill(100, 3), [34, 33, 33])

    def test_rejects_zero_people(self) -> None:
        with self.assertRaises(ValueError):
            split_bill(100, 0)


if __name__ == "__main__":
    unittest.main()
