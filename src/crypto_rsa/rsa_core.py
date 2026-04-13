from __future__ import annotations

from pathlib import Path

from src.utils_io import read_header


def rsa_encrypt_int(m: int, e: int, n: int) -> int:
    return pow(m, e, n)


def rsa_decrypt_int(c: int, d: int, n: int) -> int:
    return pow(c, d, n)


def decrypt_auto(enc_path: Path) -> Path:
    with open(enc_path, "rb") as f:
        header = read_header(f)
    if header.get("family") != "RSA":
        raise ValueError("não é RSA")

    mode = header.get("mode")
    if mode == "ECB":
        from src.crypto_rsa.rsa_ecb import decrypt_file_rsa_ecb
        return decrypt_file_rsa_ecb(enc_path)
    if mode == "CBC":
        from src.crypto_rsa.rsa_cbc import decrypt_file_rsa_cbc
        return decrypt_file_rsa_cbc(enc_path)
    if mode == "CTR":
        from src.crypto_rsa.rsa_ctr import decrypt_file_rsa_ctr
        return decrypt_file_rsa_ctr(enc_path)
    raise ValueError("modo RSA desconhecido")
