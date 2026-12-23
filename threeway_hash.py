"""Задание 2. Бесключевая 128-битная хеш-функция на основе Three-Way.

Учебная адаптация MDC-2 (Handbook of Applied Cryptography, алгоритм 9.46,
https://cacr.uwaterloo.ca/hac/about/chap9.pdf#page=23). Для Three-Way
используем две ветви по 96 бит, отдельный блок длины и усечение до
64 бит на ветвь. Криптографическая стойкость этого варианта не оценивалась.

    python3 threeway_hash.py "Привет"
    python3 threeway_hash.py --file example.bin
    python3 threeway_hash.py --trace abc
    python3 threeway_hash.py --self-test
"""

import argparse
import sys
from typing import BinaryIO, Iterable, Iterator

from threeway import BLOCK_SIZE, encrypt_block


# Открытые начальные значения. Пользователь передаёт только сообщение.
IV_LEFT = b"\x52" * BLOCK_SIZE
IV_RIGHT = b"\x25" * BLOCK_SIZE
HALF = BLOCK_SIZE // 2


def padded_blocks(chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Собрать 12-байтовые блоки и дополнить сообщение ровно один раз."""
    total = 0
    tail = b""
    for chunk in chunks:
        total += len(chunk)
        data = tail + chunk
        stop = len(data) - len(data) % BLOCK_SIZE
        for start in range(0, stop, BLOCK_SIZE):
            yield data[start:start + BLOCK_SIZE]
        tail = data[stop:]

    # Даже для пустого ввода или целого числа блоков добавляем маркер.
    yield (tail + b"\x80").ljust(BLOCK_SIZE, b"\x00")
    yield (8 * total).to_bytes(BLOCK_SIZE, "big")


def branch(block: bytes, state: bytes, tag: int) -> bytes:
    """Сформировать ключ из состояния и вычислить E_key(block) XOR block."""
    # Второй и третий биты слева равны 10 для левой ветви и 01 для правой.
    key = bytes([(state[0] & 0x9F) | tag]) + state[1:]
    cipher = encrypt_block(block, key)
    return bytes(x ^ y for x, y in zip(cipher, block))


def hash_chunks(chunks: Iterable[bytes], *, trace: bool = False) -> bytes:
    """Вычислить хеш потока. Границы порций данных не влияют на результат."""
    left, right = IV_LEFT, IV_RIGHT
    for i, block in enumerate(padded_blocks(chunks), 1):
        x = branch(block, left, 0x40)
        y = branch(block, right, 0x20)
        # Обмен правыми половинами по 48 бит между ветвями MDC-2.
        left = x[:HALF] + y[HALF:]
        right = y[:HALF] + x[HALF:]
        if trace:
            print(f"{i}. M={block.hex()}  L={left.hex()}  R={right.hex()}",
                  file=sys.stderr)

    # Первые 8 байт каждой ветви дают 16 байт, то есть 128 бит.
    return left[:8] + right[:8]


def hash128(message: bytes, *, trace: bool = False) -> bytes:
    """Вернуть 16 байт хеша. Для шестнадцатеричной записи вызовите .hex()."""
    return hash_chunks((message,), trace=trace)


def hash_stream(stream: BinaryIO, *, trace: bool = False) -> bytes:
    """Читать двоичный поток порциями по 64 КиБ."""
    chunks = iter(lambda: stream.read(65536), b"")
    return hash_chunks(chunks, trace=trace)


def self_test():
    # Контрольные значения именно этой адаптации, включая границу в 12 байт.
    vectors = [
        (b"", "86f90604cdaff66da7d095995b54bbdf"),
        (b"abc", "39e406f49bf82d5c59f21b052b724b6a"),
        ("Привет".encode("utf-8"), "7e818f9d249d8f08d8ca18b8f77126fb"),
        (b"0123456789A", "95922ea86571c236506cb3d3a3563ced"),
        (b"0123456789AB", "6a1ebb98d48754f1db41008882dc6fde"),
        (b"0123456789ABC", "e47ae8a68cb91c4bbeabc3dd5d6f7503"),
        (bytes(range(256)), "b86fe8ec47138b8172ccc5b7de54a8e7"),
    ]
    for i, (message, expected) in enumerate(vectors, 1):
        digest = hash128(message)
        if digest.hex() != expected:
            raise AssertionError(f"Ошибка хеширования в примере {i}")
        chunks = (message[j:j + 5] for j in range(0, len(message), 5))
        if hash_chunks(chunks) != digest:
            raise AssertionError(f"Ошибка чтения по частям в примере {i}")
    print(f"Хеширование целиком и по частям проверено на {len(vectors)} примерах.")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("text", nargs="?", help="сообщение в UTF-8")
    source.add_argument("--file", metavar="ПУТЬ", help="прочитать файл как байты")
    source.add_argument("--self-test", action="store_true", help="запустить проверки")
    parser.add_argument("--trace", action="store_true", help="показать блоки и состояния")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return

    try:
        if args.file is not None:
            with open(args.file, "rb") as stream:
                digest = hash_stream(stream, trace=args.trace)
        elif args.text is not None or sys.stdin.isatty():
            text = args.text if args.text is not None else input("Введите сообщение: ")
            digest = hash128(text.encode("utf-8"), trace=args.trace)
        else:
            digest = hash_stream(sys.stdin.buffer, trace=args.trace)
    except (OSError, EOFError) as error:
        parser.error(str(error))
    print(digest.hex())


if __name__ == "__main__":
    main()
