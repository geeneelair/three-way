"""Проверки интерфейса в отдельном процессе и временной папке."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from threeway import VECTORS


class CommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def cli(self, *args, status=0, module="main.py"):
        script = Path(__file__).with_name(module).resolve()
        cmd = [sys.executable, "-B", "-X", "utf8", str(script), *args]
        run = subprocess.run(cmd, cwd=self.root, capture_output=True, encoding="utf-8")
        self.assertEqual(run.returncode, status, run.stderr)
        return run.stdout.strip(), run.stderr.strip()

    def test_official_block(self):
        k, p, c = (x.replace(" ", "") for x in VECTORS[1])
        self.assertEqual(self.cli("encrypt", p, k, module="threeway.py")[0], c)
        self.assertEqual(self.cli("decrypt", c, k, module="threeway.py")[0], p)

    def test_keygen_and_files(self):
        self.cli("keygen", "k.3wk")
        self.assertEqual((self.root / "k.3wk").stat().st_size, 12)
        (self.root / "in").write_bytes(b"sample")
        self.cli("encrypt", "in", "enc", "--key", "k.3wk")
        self.cli("decrypt", "enc", "out", "--key", "k.3wk")
        self.assertEqual((self.root / "out").read_bytes(), b"sample")
        digest = self.cli("hash", "out")[0]
        self.assertEqual(len(bytes.fromhex(digest)), 12)
        self.assertEqual(digest, self.cli("hash", "in")[0])

    def test_corruption_has_separate_return_code(self):
        self.cli("keygen", "k")
        (self.root / "enc").write_bytes(bytes(40))
        _, err = self.cli("decrypt", "enc", "out", "--key", "k", status=3)
        self.assertIn("целостности", err)
        self.assertFalse((self.root / "out").exists())

    def test_invalid_key_file_rejected(self):
        (self.root / "k").write_bytes(bytes(13))
        (self.root / "in").write_bytes(b"abc")
        self.cli("encrypt", "in", "enc", "--key", "k", status=1)
        self.assertFalse((self.root / "enc").exists())

    def test_demo_runs_without_user_files(self):
        out, _ = self.cli("demo", "--html", "run.html")
        self.assertIn("46 / 96", out)
        self.assertIn("44 / 96", out)
        self.assertIn("целостности", (self.root / "run.html").read_text("utf-8"))
        self.assertEqual(list(self.root.iterdir()), [self.root / "run.html"])

    def test_benchmark_checks_three_file_roundtrips(self):
        result, _ = self.cli(module="benchmark.py")
        self.assertIn("65536", result)
        self.assertIn("3 / 3", result)
        self.assertEqual(list(self.root.iterdir()), [])
