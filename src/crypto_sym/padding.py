from __future__ import annotations


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(padded: bytes, block_size: int) -> bytes:
    if not padded or len(padded) % block_size != 0:
        raise ValueError("Padding inválido (tamanho)")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Padding inválido (valor)")
    if padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding inválido (conteúdo)")
    return padded[:-pad_len]
