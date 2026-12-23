"""Явные блоки дополнения позволяют заметить ошибки в длине и порядке байтов."""
import unittest

from threeway import encrypt_block


def reference_hash(message):
    bits = (8 * len(message)).to_bytes(8, "big")
    message += b"\x80"
    while (len(message) + 8) % 12:
        message += b"\0"
    message += bits
    h = bytes(12)
    for offset in range(0, len(message), 12):
        encrypted = encrypt_block(h, message[offset:offset+12])
        h = bytes(a ^ b for a, b in zip(encrypted, h))
    return h


class HashTests(unittest.TestCase):
    def setUp(self):
        import integrity
        self.dm = integrity.DaviesMeyer
        self.mac = integrity.HmacDM

    def test_padding_has_big_endian_bit_length(self):
        for text, final in [(b"", "800000000000000000000000"),
                            (b"abc", "616263800000000000000018")]:
            with self.subTest(text=text):
                want = encrypt_block(bytes(12), bytes.fromhex(final))
                self.assertEqual(self.dm(text).digest(), want)

    def test_streaming_with_length_spilling_into_second_block(self):
        for size in (4, 5, 11, 12, 13, 15, 16, 23, 24, 129):
            data = bytes(range(size))
            with self.subTest(size=size):
                h = self.dm()
                for start in range(0, size, 5):
                    h.update(data[start:start+5])
                self.assertEqual(h.digest(), reference_hash(data))

    def test_digest_does_not_finalize_original_state(self):
        h = self.dm(b"abc")
        self.assertEqual(h.digest(), reference_hash(b"abc"))
        h.update(b"def")
        self.assertEqual(h.digest(), reference_hash(b"abcdef"))

    def test_mac_matches_two_nested_hashes(self):
        key = bytes([0x11]) * 12
        inner = reference_hash(b"\x27" * 12 + b"example")
        expected = reference_hash(b"\x4d" * 12 + inner)
        mac = self.mac(key)
        mac.update(b"exam")
        mac.update(b"ple")
        self.assertEqual(mac.digest(), expected)
        self.assertEqual(mac.digest(), expected)
