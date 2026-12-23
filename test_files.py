"""Проверки контейнера 3WC1, режима CBC и обработки ошибок."""

from pathlib import Path
import tempfile
import unittest

from threeway import decrypt_block
from integrity import HmacDM, subkey


class FileTests(unittest.TestCase):
    def setUp(self):
        import files
        self.f = files
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.src, self.enc, self.dst = (base / n for n in ("текст.bin", "data.3w", "out.bin"))
        self.key = bytes(range(12))
        self.src.write_bytes(b"0123456789ab" * 2)

    def test_roundtrip_and_padded_lengths(self):
        for size in (0, 1, 11, 12, 13, 23, 24, 25, 256, 12289):
            with self.subTest(size=size):
                raw = (bytes(range(256)) * (1 + size // 256))[:size]
                self.src.write_bytes(raw)
                self.f.encrypt_file(self.src, self.enc, self.key)
                self.assertEqual(self.enc.stat().st_size, 28 + (size // 12 + 1) * 12)
                self.f.decrypt_file(self.enc, self.dst, self.key)
                self.assertEqual(self.dst.read_bytes(), raw)
                self.enc.unlink()
                self.dst.unlink()

    def test_layout_cbc_chaining_and_authentication(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        raw = self.enc.read_bytes()
        self.assertEqual(raw[:4], b"3WC1")
        enc_key = subkey(self.key, b"3WC1/enc")
        prev = raw[4:16]
        for offset, plain in [(16, b"0123456789ab"), (28, b"0123456789ab"), (40, b"\x0c"*12)]:
            block = raw[offset:offset+12]
            decoded = decrypt_block(block, enc_key)
            self.assertEqual(bytes(x ^ y for x, y in zip(decoded, prev)), plain)
            prev = block
        mac = HmacDM(subkey(self.key, b"3WC1/mac"))
        mac.update(raw[:-12])
        self.assertEqual(mac.digest(), raw[-12:])

    def test_fresh_iv(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        self.f.encrypt_file(self.src, self.dst, self.key)
        self.assertNotEqual(self.enc.read_bytes()[4:16], self.dst.read_bytes()[4:16])

    def test_changed_header_iv_ciphertext_or_tag(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        raw = self.enc.read_bytes()
        for offset in (0, 3, 4, 15, 16, 29, -13, -12, -1):
            with self.subTest(offset=offset):
                changed = bytearray(raw)
                changed[offset] ^= 0x01
                self.enc.write_bytes(changed)
                with self.assertRaises(self.f.IntegrityError):
                    self.f.decrypt_file(self.enc, self.dst, self.key)
                self.assertFalse(self.dst.exists())

    def test_wrong_key(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        with self.assertRaises(self.f.IntegrityError):
            self.f.decrypt_file(self.enc, self.dst, bytes(12))
        self.assertFalse(self.dst.exists())

    def test_truncation_and_trailing_data(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        raw = self.enc.read_bytes()
        for bad in (b"", raw[:16], raw[:-12], raw[:-1], raw + bytes(12), raw + b"!"):
            self.enc.write_bytes(bad)
            with self.assertRaises(self.f.IntegrityError):
                self.f.decrypt_file(self.enc, self.dst, self.key)
            self.assertFalse(self.dst.exists())

    def test_bad_pkcs7(self):
        for trailer in (b"\x00", b"\x0d", b"\x02\x03", b"\xff"):
            with self.assertRaises(self.f.IntegrityError):
                self.f.unpad(trailer.rjust(12, b"X"))

    def test_output_is_never_overwritten(self):
        self.f.encrypt_file(self.src, self.enc, self.key)
        original = self.src.read_bytes()
        with self.assertRaises(FileExistsError):
            self.f.encrypt_file(self.src, self.src, self.key)
        with self.assertRaises(FileExistsError):
            self.f.decrypt_file(self.enc, self.src, self.key)
        self.assertEqual(self.src.read_bytes(), original)
