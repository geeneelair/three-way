"""Контейнер 3WC1 = сигнатура, IV, шифртекст CBC с PKCS#7, тег HMAC-DM."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO, Iterator

from integrity import DaviesMeyer, HmacDM, subkey, xor_block
from threeway import BLOCK_SIZE as BLOCK, encrypt_block, decrypt_block

MAGIC = b"3WC1"
HEADER = len(MAGIC) + BLOCK
CHUNK = BLOCK * 1024


class IntegrityError(ValueError):
    def __init__(self):
        super().__init__("Проверка целостности не пройдена. Неверный ключ или файл изменён.")


@contextmanager
def new_file(path: Path) -> Iterator[BinaryIO]:
    """Открыть только новый файл. При сбое убрать незавершённый результат."""
    path = Path(path)
    stream = open(path, "xb", opener=_private)
    try:
        with stream:
            yield stream
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _private(path, flags):
    return os.open(path, flags, 0o600)


def hash_file(path: Path) -> bytes:
    h = DaviesMeyer()
    with open(path, "rb") as source:
        while chunk := source.read(CHUNK):
            h.update(chunk)
    return h.digest()


def unpad(block: bytes) -> bytes:
    if len(block) != BLOCK:
        raise IntegrityError()
    n = block[-1]
    if not 1 <= n <= BLOCK or block[-n:] != bytes([n]) * n:
        raise IntegrityError()
    return block[:-n]


def encrypt_file(source: Path, target: Path, key: bytes) -> None:
    enc_key = subkey(key, b"3WC1/enc")
    mac = HmacDM(subkey(key, b"3WC1/mac"))
    prev = os.urandom(BLOCK)
    header = MAGIC + prev
    with open(source, "rb") as inp, new_file(target) as out:
        out.write(header)
        mac.update(header)
        while True:
            data = inp.read(CHUNK)
            final = len(data) < CHUNK
            if final:
                count = BLOCK - len(data) % BLOCK
                data += bytes([count]) * count
            encrypted = bytearray()
            for pos in range(0, len(data), BLOCK):
                block = data[pos:pos+BLOCK]
                prev = encrypt_block(xor_block(block, prev), enc_key)
                encrypted.extend(prev)
            out.write(encrypted)
            mac.update(bytes(encrypted))
            if final:
                break
        out.write(mac.digest())


def _verify(inp: BinaryIO, saved: BinaryIO, key: bytes) -> bytes:
    """Сохранить те же байты, которые проверены, даже если исходник изменится."""
    header = inp.read(HEADER)
    if len(header) != HEADER or header[:len(MAGIC)] != MAGIC:
        raise IntegrityError()
    mac = HmacDM(subkey(key, b"3WC1/mac"))
    mac.update(header)
    # Отложить последние 12 байт. Тег в расчёт самого себя не входит.
    tail = b""
    while chunk := inp.read(CHUNK):
        data = tail + chunk
        body, tail = data[:-BLOCK], data[-BLOCK:]
        mac.update(body)
        saved.write(body)
    if len(tail) != BLOCK or saved.tell() == 0 or saved.tell() % BLOCK:
        raise IntegrityError()
    # Просмотреть все байты тега без досрочного выхода из цикла.
    diff = 0
    for actual, expected in zip(tail, mac.digest()):
        diff |= actual ^ expected
    if diff:
        raise IntegrityError()
    saved.seek(0)
    return header[len(MAGIC):]


def decrypt_file(source: Path, target: Path, key: bytes) -> None:
    with open(source, "rb") as inp, TemporaryFile() as saved:
        prev = _verify(inp, saved, key)
        enc_key = subkey(key, b"3WC1/enc")
        with new_file(target) as out:
            last = b""
            while block := saved.read(BLOCK):
                out.write(last)
                last = xor_block(decrypt_block(block, enc_key), prev)
                prev = block
            out.write(unpad(last))
