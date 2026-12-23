"""Дэвис — Мейер, дополнение с длиной и HMAC для учебного формата 3WC1."""

from threeway import BLOCK_SIZE as BLOCK, encrypt_block


def xor_block(x: bytes, y: bytes) -> bytes:
    if len(x) != BLOCK or len(y) != BLOCK:
        raise ValueError("Для XOR нужны два блока по 12 байт.")
    return bytes(a ^ b for a, b in zip(x, y))


def compress(h: bytes, block: bytes) -> bytes:
    encrypted = encrypt_block(h, block)
    return xor_block(encrypted, h)


class DaviesMeyer:
    """Потоковый хеш с 96-битным начальным состоянием из нулей."""

    def __init__(self, data: bytes = b""):
        self._h = bytes(BLOCK)
        self._length = 0
        self._tail = b""
        self.update(data)

    def update(self, data: bytes) -> None:
        self._length += len(data)
        data = self._tail + data
        stop = len(data) - len(data) % BLOCK
        for offset in range(0, stop, BLOCK):
            self._h = compress(self._h, data[offset:offset+BLOCK])
        self._tail = data[stop:]

    def digest(self) -> bytes:
        # Merkle–Damgård strengthening. Длина учитывается до дополнения.
        bits = (8 * self._length).to_bytes(8, "big")
        zeros = (-self._length - 1 - len(bits)) % BLOCK
        end = self._tail + b"\x80" + bytes(zeros) + bits
        h = self._h
        for offset in range(0, len(end), BLOCK):
            h = compress(h, end[offset:offset+BLOCK])
        return h


class HmacDM:
    """Конструкция HMAC с фиксированным 12-байтовым ключом проекта."""

    def __init__(self, key: bytes):
        self._inner = DaviesMeyer(xor_block(key, b"\x36" * BLOCK))
        self._outer_pad = xor_block(key, b"\x5c" * BLOCK)

    def update(self, data: bytes) -> None:
        self._inner.update(data)

    def digest(self) -> bytes:
        return DaviesMeyer(self._outer_pad + self._inner.digest()).digest()


def subkey(master: bytes, label: bytes) -> bytes:
    """Разделение назначений ключа по двум фиксированным меткам формата."""
    mac = HmacDM(master)
    mac.update(label)
    return mac.digest()
