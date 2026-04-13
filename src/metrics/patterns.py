from __future__ import annotations

from pathlib import Path
from collections import Counter

from src.utils_io import read_header


def repeated_block_ratio(enc_path: Path, block_size: int = 16, sample_bytes: int = 5 * 1024 * 1024) -> float:
    # pula header; pega amostra do payload
    with open(enc_path, "rb") as f:
        _ = read_header(f)
        data = f.read(sample_bytes)

    if len(data) < block_size * 4:
        return 0.0

    blocks = [data[i:i + block_size] for i in range(0, len(data) - (len(data) % block_size), block_size)]
    c = Counter(blocks)
    repeats = sum(v - 1 for v in c.values() if v > 1)
    return repeats / max(1, len(blocks))


def pattern_flag(enc_path: Path, mode: str) -> bool:
    # Heurística simples: ECB tende a ter muitos blocos repetidos em dados estruturados/BMP.
    # Para outros modos, a razão costuma ser muito baixa.
    ratio = repeated_block_ratio(enc_path, block_size=16)
    if mode.upper() == "ECB":
        return ratio > 0.01
    return ratio > 0.05
