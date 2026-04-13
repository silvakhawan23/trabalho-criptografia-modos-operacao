from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Dict, Iterator, BinaryIO, Tuple


def ensure_parent_dir(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def iter_file_chunks(f: BinaryIO, chunk_size: int) -> Iterator[bytes]:
    while True:
        data = f.read(chunk_size)
        if not data:
            break
        yield data


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def write_header_and_payload(out_f: BinaryIO, header: Dict, payload_iter: Iterator[bytes]) -> None:
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    out_f.write(len(header_bytes).to_bytes(4, "big"))
    out_f.write(header_bytes)
    for chunk in payload_iter:
        out_f.write(chunk)


def read_header(in_f: BinaryIO) -> Dict:
    n = int.from_bytes(in_f.read(4), "big")
    header_bytes = in_f.read(n)
    return json.loads(header_bytes.decode("utf-8"))


def file_size(path: Path) -> int:
    return path.stat().st_size


def atomic_write_bytes(path: Path, data: bytes) -> None:
    ensure_parent_dir(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
