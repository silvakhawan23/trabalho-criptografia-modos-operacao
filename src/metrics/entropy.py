from __future__ import annotations

import math
from pathlib import Path
from typing import Dict

from src.utils_io import iter_file_chunks, read_header


def shannon_entropy_bytes(freq: list[int], total: int) -> float:
    if total == 0:
        return 0.0
    h = 0.0
    for c in freq:
        if c:
            p = c / total
            h -= p * math.log2(p)
    return h


def entropy_of_encrypted_file(enc_path: Path, chunk_size: int = 4 * 1024 * 1024) -> float:
    # pula o header e calcula entropia só do payload cifrado
    freq = [0] * 256
    total = 0

    with open(enc_path, "rb") as f:
        _ = read_header(f)
        for chunk in iter_file_chunks(f, chunk_size):
            total += len(chunk)
            for b in chunk:
                freq[b] += 1

    return shannon_entropy_bytes(freq, total)
