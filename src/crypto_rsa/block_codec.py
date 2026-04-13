from __future__ import annotations

import os
from dataclasses import dataclass
from Crypto.PublicKey import RSA


@dataclass(frozen=True)
class BlockParams:
    k: int      # bytes do módulo (ciphertext block)
    p: int      # bytes do plaintext block (garante m < n)
    # Observação acadêmica: usamos p = k-1 => m < 256^(k-1) < n (para chaves válidas)


def params_for_key(key: RSA.RsaKey) -> BlockParams:
    k = key.size_in_bytes()
    p = k - 1
    return BlockParams(k=k, p=p)


def bytes_xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pad_zeros_right(data: bytes, size: int) -> bytes:
    if len(data) > size:
        raise ValueError("bloco maior que permitido")
    return data + b"\x00" * (size - len(data))


def int_from_bytes_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def int_to_bytes_be(x: int, size: int) -> bytes:
    return x.to_bytes(size, "big")


def random_bytes(n: int) -> bytes:
    return os.urandom(n)
