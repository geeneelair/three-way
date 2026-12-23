"""Командный интерфейс. Начать можно с python3 main.py demo."""

import argparse
import os
from pathlib import Path
import sys

from files import IntegrityError, decrypt_file, encrypt_file, hash_file, new_file
from threeway import BLOCK_SIZE as BLOCK


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Three-Way на Python. Только для учебных данных.")
    commands = p.add_subparsers(dest="cmd", required=True, title="Доступные команды")
    demo = commands.add_parser("demo", help="выполнить демонстрацию во временной папке")
    demo.add_argument("--html", type=Path, help="сохранить протокол в новом HTML-файле")
    key = commands.add_parser("keygen", help="создать случайный 96-битный ключ")
    key.add_argument("target", type=Path, help="новый файл ключа")
    for name, help_text in (("encrypt", "зашифровать файл"), ("decrypt", "проверить и расшифровать файл")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("source", type=Path, help="исходный файл")
        command.add_argument("target", type=Path, help="новый файл результата")
        command.add_argument("--key", required=True, type=Path, help="файл ключа из keygen")
    hash_cmd = commands.add_parser("hash", help="вычислить хеш Дэвиса — Мейера")
    hash_cmd.add_argument("source", type=Path)
    return p


def main() -> int:
    args = parser().parse_args()
    try:
        if args.cmd == "demo":
            from demo import demonstrate
            demonstrate(args.html)
        elif args.cmd == "keygen":
            with new_file(args.target) as stream:
                stream.write(os.urandom(BLOCK))
            print(f"Ключ создан в файле {args.target}. Храните его отдельно.")
        elif args.cmd == "hash":
            print(hash_file(args.source).hex())
        else:
            with args.key.open("rb") as stream:
                key = stream.read(BLOCK + 1)
            if len(key) != BLOCK:
                raise ValueError("Ожидается двоичный файл ключа длиной 12 байт.")
            if args.cmd == "encrypt":
                encrypt_file(args.source, args.target, key)
                print(f"Файл зашифрован и снабжён тегом HMAC. Результат — {args.target}")
            else:
                decrypt_file(args.source, args.target, key)
                print(f"Целостность подтверждена. Файл восстановлен — {args.target}")
    except IntegrityError as error:
        print(error, file=sys.stderr)
        return 3
    except FileExistsError as error:
        print(f"Файл уже существует. Выберите другое имя для результата ({error.filename}).",
              file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Ошибка. {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
