"""Задание 1. Учебная реализация блочного шифра Three-Way на Python 3.

Блок и ключ занимают по 12 байт. Внутри раунда порядок слов (a, b, c).
Для ввода и вывода принят порядок (c, b, a) из примеров задания 1.
Старший байт каждого 32-битного слова идёт первым.

    python3 threeway.py --self-test
    python3 threeway.py encrypt 000000010000000200000003 000000040000000500000006
    python3 threeway.py decrypt cab920cdd6144138d2f05b5e 000000040000000500000006
"""

import argparse
from struct import pack, unpack


BLOCK_SIZE = 12
MASK = (1 << 32) - 1


def rol(x, n):
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


def theta(s):
    """Линейное перемешивание трёх 32-битных слов."""
    a, b, c = s
    parity = a ^ b ^ c
    mix = rol(parity, 16) ^ rol(parity, 8)

    def word(x, y, z):
        cross = (x << 24) ^ (z >> 8) ^ (y << 8) ^ (x >> 24)
        return (x ^ mix ^ cross) & MASK

    return word(a, b, c), word(b, c, a), word(c, a, b)


def substitute(s):
    a, b, c = s
    a, c = rol(a, 22), rol(c, 1)            # π₁
    u = a ^ (b | ~c)                        # γ
    v = b ^ (c | ~a)
    w = c ^ (a | ~b)
    return rol(u, 1), v & MASK, rol(w, 22)  # π₂


def core(s, key, rc):
    """11 полных раундов и заключительный ввод ключа с преобразованием θ."""
    k0, k1, k2 = key
    for step in range(12):
        a, b, c = s
        s = theta((a ^ k0 ^ (rc << 16), b ^ k1, c ^ k2 ^ rc))
        if step == 11:
            return s
        s = substitute(s)
        rc <<= 1
        if rc & 0x10000:
            rc ^= 0x11011


def mu(s):
    """Разворот всех 96 бит."""
    return tuple(int(f"{x:032b}"[::-1], 2) for x in reversed(s))


def encrypt(block, key):
    return core(block, key, 0x0B0B)


def decrypt(block, key):
    return mu(core(mu(block), mu(theta(key)), 0xB1B1))


def _unpack(data: bytes):
    if len(data) != BLOCK_SIZE:
        raise ValueError("Блок и ключ должны занимать по 12 байт")
    c, b, a = unpack(">3I", data)
    return a, b, c


def _pack(state) -> bytes:
    a, b, c = state
    return pack(">3I", c, b, a)


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Зашифровать один блок без дополнения."""
    return _pack(encrypt(_unpack(block), _unpack(key)))


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Расшифровать один блок без дополнения."""
    return _pack(decrypt(_unpack(block), _unpack(key)))


# Ключ, открытый текст, шифротекст из контрольных примеров задания 1.
VECTORS = [
    ("00000000 00000000 00000000", "00000001 00000001 00000001",
     "ad21ecf7 83ae9dc4 4059c76e"),
    ("00000004 00000005 00000006", "00000001 00000002 00000003",
     "cab920cd d6144138 d2f05b5e"),
    ("bcdef012 456789ab def01234", "01234567 9abcdef0 23456789",
     "7cdb76b2 9cdddb6d 0aa55dbb"),
    ("cab920cd d6144138 d2f05b5e", "ad21ecf7 83ae9dc4 4059c76e",
     "15b155ed 6b13f17c 478ea871"),
]


def self_test():
    for i, vector in enumerate(VECTORS, 1):
        key, plain, cipher = map(bytes.fromhex, vector)
        if encrypt_block(plain, key) != cipher:
            raise AssertionError(f"Вектор {i}, ошибка шифрования")
        if decrypt_block(cipher, key) != plain:
            raise AssertionError(f"Вектор {i}, ошибка расшифрования")
    print(f"Three-Way. Шифрование и расшифрование проверены на {len(VECTORS)} векторах.")


def _hex_block(value):
    try:
        block = bytes.fromhex(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Ожидается шестнадцатеричная запись") from None
    if len(block) != BLOCK_SIZE:
        raise argparse.ArgumentTypeError("Требуется 24 шестнадцатеричные цифры")
    return block


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--self-test", action="store_true", help="проверить четыре вектора")
    parser.add_argument("mode", nargs="?", choices=("encrypt", "decrypt"))
    parser.add_argument("block", nargs="?", type=_hex_block, help="блок в hex")
    parser.add_argument("key", nargs="?", type=_hex_block, help="ключ в hex")
    args = parser.parse_args()
    if args.mode is None:
        self_test()
    elif args.self_test or args.block is None or args.key is None:
        parser.error("Укажите режим, блок и ключ либо только --self-test")
    else:
        operation = encrypt_block if args.mode == "encrypt" else decrypt_block
        print(operation(args.block, args.key).hex())


if __name__ == "__main__":
    main()
