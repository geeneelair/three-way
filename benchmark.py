"""Медиана трёх измерений полного файлового цикла с контролем целостности."""

import os
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from files import encrypt_file, decrypt_file
from threeway import BLOCK_SIZE


def benchmark() -> None:
    print(f"{platform.python_implementation()} {platform.python_version()}, "
          f"{platform.system()}, {platform.machine()}")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "input.bin"
        data = bytes(range(256)) * 256
        src.write_bytes(data)
        print(f"Размер файла {len(data)} байт")
        key = os.urandom(BLOCK_SIZE)
        enc_times, dec_times = [], []
        for i in range(3):
            enc = root / f"{i}.3w"
            dst = root / f"{i}.bin"
            start = perf_counter()
            encrypt_file(src, enc, key)
            middle = perf_counter()
            decrypt_file(enc, dst, key)
            end = perf_counter()
            if dst.read_bytes() != data:
                raise RuntimeError("Восстановленные данные не совпадают.")
            enc_times.append(middle - start)
            dec_times.append(end - middle)
            print(f"Прогон {i+1}   {enc_times[-1]:.6f} с   {dec_times[-1]:.6f} с")
        print("Побайтовое совпадение в 3 / 3 прогонах")
        for label, series in [("Шифрование и HMAC", enc_times),
                              ("Проверка и расшифрование", dec_times)]:
            seconds = median(series)
            speed = len(data) / 1024 / seconds
            print(f"{label}   {seconds:.6f} с   {speed:.2f} КиБ/с")


if __name__ == "__main__":
    benchmark()
