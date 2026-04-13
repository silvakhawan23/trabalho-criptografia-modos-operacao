from __future__ import annotations

import os
from pathlib import Path

from src import config
from src.utils_io import ensure_parent_dir


def _write_exact_bytes(path: Path, payload: bytes, target_size: int) -> None:
    ensure_parent_dir(path)
    with open(path, "wb") as f:
        written = 0
        while written < target_size:
            take = min(len(payload), target_size - written)
            f.write(payload[:take])
            written += take


def generate_txt_set(sizes: list[str]) -> None:
    out_dir = config.INPUT_DIR / "txt"
    out_dir.mkdir(parents=True, exist_ok=True)

    for s in sizes:
        n = config.SIZES[s]

        # "texto aleatório" (bytes imprimíveis)
        rnd = os.urandom(4096)
        rnd = bytes((32 + (b % 95)) for b in rnd)  # ASCII imprimível
        _write_exact_bytes(out_dir / f"txt_random_{s}.bin", rnd + b"\n", n)

        # "texto repetitivo"
        rep = (b"ABCD " * 1024) + b"\n"
        _write_exact_bytes(out_dir / f"txt_repetitive_{s}.bin", rep, n)

        # "texto natural" (feito por nós; sem copiar conteúdo protegido)
        natural = (
            b"Este e um arquivo de texto com frases simples e repeticao moderada.\n"
            b"Ele serve para testar redundancia e padroes em modos de operacao.\n"
        )
        _write_exact_bytes(out_dir / f"txt_natural_{s}.bin", natural, n)
