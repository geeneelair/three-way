"""Проверки формата слов и обоих направлений преобразования."""

import unittest
from threeway import VECTORS, decrypt_block, encrypt_block


class BlockTests(unittest.TestCase):
    def test_encrypt_specification(self):
        for i, vector in enumerate(VECTORS, 1):
            with self.subTest(vector=i):
                key, plain, expected = map(bytes.fromhex, vector)
                self.assertEqual(encrypt_block(plain, key), expected)

    def test_decrypt_specification(self):
        for i, vector in enumerate(VECTORS, 1):
            with self.subTest(vector=i):
                key, plain, expected = map(bytes.fromhex, vector)
                self.assertEqual(decrypt_block(expected, key), plain)

    def test_invalid_key_or_block_length(self):
        for size in (0, 11, 13, 24):
            for op in (encrypt_block, decrypt_block):
                with self.subTest(size=size, op=op), self.assertRaises(ValueError):
                    op(bytes(size), bytes(12))
                with self.subTest(size=size, op=op), self.assertRaises(ValueError):
                    op(bytes(12), bytes(size))

    def test_encryption_reproduces_example_from_report(self):
        key = bytes(12)
        plain = bytes.fromhex("00000001 00000001 00000000")
        expected = bytes.fromhex("3cfd8df8 f58a9c20 9bc5fb39")
        self.assertEqual(encrypt_block(plain, key), expected)
