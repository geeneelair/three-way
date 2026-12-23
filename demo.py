"""Воспроизводимые примеры. Все рабочие файлы создаются во временной папке."""

from html import escape
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

from files import HEADER, encrypt_file, decrypt_file, hash_file, new_file
from threeway import BLOCK_SIZE as BLOCK, VECTORS, decrypt_block, encrypt_block


def check(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def examples(root: Path) -> list[Path]:
    """Текст, несжатый 24-битный BMP, ZIP с фиксированной датой и пустой файл."""
    text, image, archive, empty = [root / n for n in ("note.txt", "grid.bmp", "data.zip", "empty.bin")]
    text.write_bytes("Три слова по 32 бита образуют один блок Three-Way.\n".encode("utf-8"))
    w, h = 64, 40
    pixels = bytes(v for y in range(h) for x in range(w) for v in (x*4, y*6, (x^y)*4))
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    image.write_bytes(header + info + pixels)
    with ZipFile(archive, "w") as z:
        for path in (text, image):
            entry = ZipInfo(path.name, (2026, 1, 1, 0, 0, 0))
            entry.create_system = 0
            entry.external_attr = 0x20
            z.writestr(entry, path.read_bytes())
    empty.write_bytes(b"")
    return [text, image, archive, empty]


def vectors() -> list[str]:
    rows = []
    for i, vector in enumerate(VECTORS, 1):
        key, plain, expected = map(bytes.fromhex, vector)
        actual = encrypt_block(plain, key)
        back = decrypt_block(expected, key)
        check((actual, back) == (expected, plain), f"Не совпал вектор {i}.")
        rows.append(f"{i}. {actual.hex()}   Шифрование и расшифрование верны")
    return rows


def avalanche() -> list[str]:
    """По одному опыту с младшим битом на первом контрольном векторе."""
    k, p, c = map(bytes.fromhex, VECTORS[0])

    def flip(x):
        return x[:-1] + bytes([x[-1] ^ 1])

    rows = []
    for name, key, plain in [("Текст", k, flip(p)), ("Ключ", flip(k), p)]:
        other = encrypt_block(plain, key)
        count = sum((x ^ y).bit_count() for x, y in zip(other, c))
        rows.append(f"{name:5}   {other.hex()}   {count} / 96   {100 * count / 96:.2f} %")
    return rows


def file_checks(root: Path, key: bytes) -> list[str]:
    rows = []
    for src in examples(root):
        enc = root / (src.name + ".3w")
        dst = root / ("copy-" + src.name)
        encrypt_file(src, enc, key)
        decrypt_file(enc, dst, key)
        before, after = hash_file(src).hex(), hash_file(dst).hex()
        check(src.read_bytes() == dst.read_bytes() and before == after, f"Ошибка в {src.name}.")
        rows.extend([f"{src.name}   {src.stat().st_size} байт → {enc.stat().st_size} байт → "
                     f"{dst.stat().st_size} байт   Совпадение",
                     f"  Исходный  {before}    Копия  {after}"])
    return rows


def damaged_copy(root: Path, key: bytes) -> list[str]:
    """Проверка настоящего кода возврата CLI на испорченной копии."""
    original = (root / "note.txt.3w").read_bytes()
    data = bytearray(original)
    data[HEADER] ^= 0x01
    (root / "bad.3w").write_bytes(data)
    (root / "demo.3wk").write_bytes(key)
    args = ["decrypt", "bad.3w", "out.txt", "--key", "demo.3wk"]
    run = subprocess.run(
        [sys.executable, "-B", "-X", "utf8", str(Path(__file__).with_name("main.py").resolve()), *args],
        cwd=root, capture_output=True, encoding="utf-8")
    check(run.returncode == 3 and not (root / "out.txt").exists(),
          "Повреждение файла не обработано должным образом.")
    return [f"Смещение {HEADER}   0x{original[HEADER]:02X} → 0x{data[HEADER]:02X}   Изменён 1 байт",
            "$ python3 main.py " + " ".join(args), run.stderr.strip(),
            f"Код возврата {run.returncode}    Файл out.txt не создан"]


def demonstrate(html_path: Path | None = None) -> None:
    with TemporaryDirectory() as folder:
        root = Path(folder)
        key = os.urandom(BLOCK)
        report = [("Контрольные векторы", vectors()),
                  ("Лавинный эффект", avalanche()),
                  ("Сравнение файлов и хешей", file_checks(root, key)),
                  ("Проверка повреждённой копии", damaged_copy(root, key))]
    for title, lines in report:
        print(title, *lines, "", sep="\n")
    if html_path:
        template = Path(__file__).with_name("protocol.html").read_text(encoding="utf-8")
        sections = []
        for title, lines in [report[-1], *report[:-1]]:
            body = "".join(f"<div>{escape(line)}</div>" for line in lines)
            sections.append(f"<section><h2>{escape(title)}</h2><pre>{body}</pre></section>")
        html = template.replace("<!--RESULTS-->", "\n".join(sections))
        with new_file(html_path) as f:
            f.write(html.encode("utf-8"))
        print(f"Протокол сохранён в {html_path}")
