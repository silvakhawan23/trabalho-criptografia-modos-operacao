from __future__ import annotations

from pathlib import Path
from Crypto.Hash import SHA256

from src.utils_io import iter_file_chunks


def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = SHA256.new()
    with open(path, "rb") as f:
        for chunk in iter_file_chunks(f, chunk_size):
            h.update(chunk)
    return h.hexdigest()


def verify_same_hash(a: Path, b: Path) -> bool:
    return sha256_file(a) == sha256_file(b)
