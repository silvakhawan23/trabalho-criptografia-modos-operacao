from __future__ import annotations

from pathlib import Path

from src import config
from src.crypto_rsa.rsa_keygen import load_or_generate
from src.crypto_rsa.block_codec import (
    params_for_key, pad_zeros_right, int_from_bytes_be, int_to_bytes_be,
    bytes_xor, random_bytes
)
from src.crypto_rsa.rsa_core import rsa_encrypt_int, rsa_decrypt_int
from src.utils_io import ensure_parent_dir, iter_file_chunks, write_header_and_payload, read_header, b64e, b64d


def encrypt_file_rsa_cbc(in_path: Path, rsa_bits: int, chunk_size: int = config.DEFAULT_CHUNK_SIZE) -> Path:
    key = load_or_generate(rsa_bits)
    bp = params_for_key(key)

    out_path = config.ENCRYPTED_DIR / f"{in_path.name}.rsa{rsa_bits}.cbc.enc"
    orig_size = in_path.stat().st_size

    iv = random_bytes(bp.p)
    chain = iv  # encadeamento em domínio de p bytes (adaptado)

    def payload_iter():
        nonlocal chain
        with open(in_path, "rb") as f:
            buf = b""
            for chunk in iter_file_chunks(f, chunk_size):
                buf += chunk
                while len(buf) >= bp.p:
                    pt = buf[:bp.p]
                    buf = buf[bp.p:]
                    x = bytes_xor(pt, chain)
                    m = int_from_bytes_be(x)
                    c = rsa_encrypt_int(m, key.e, key.n)
                    c_bytes = int_to_bytes_be(c, bp.k)
                    # próximo chain: últimos p bytes do ciphertext (adaptado)
                    chain = c_bytes[-bp.p:]
                    yield c_bytes
            if buf:
                pt = pad_zeros_right(buf, bp.p)
                x = bytes_xor(pt, chain)
                m = int_from_bytes_be(x)
                c = rsa_encrypt_int(m, key.e, key.n)
                c_bytes = int_to_bytes_be(c, bp.k)
                chain = c_bytes[-bp.p:]
                yield c_bytes

    header = {
        "magic": config.MAGIC.decode("ascii"),
        "version": config.VERSION,
        "family": "RSA",
        "algo": f"RSA-{rsa_bits}",
        "mode": "CBC",
        "orig_name": in_path.name,
        "orig_size": orig_size,
        "chunk_size": chunk_size,
        "k": bp.k,
        "p": bp.p,
        "params": {"iv": b64e(iv)},
        "note": "RSA-CBC adaptado: XOR em p bytes, chain = tail(p) do ciphertext.",
    }

    ensure_parent_dir(out_path)
    with open(out_path, "wb") as out_f:
        write_header_and_payload(out_f, header, payload_iter())
    return out_path


def decrypt_file_rsa_cbc(enc_path: Path) -> Path:
    out_path = config.DECRYPTED_DIR / enc_path.name.replace(".enc", ".dec")

    with open(enc_path, "rb") as in_f:
        header = read_header(in_f)
        if header.get("family") != "RSA" or header.get("mode") != "CBC":
            raise ValueError("Arquivo não é RSA-CBC")

        rsa_bits = int(header["algo"].split("-")[1])
        key = load_or_generate(rsa_bits)
        k = int(header["k"])
        p = int(header["p"])
        orig_size = int(header["orig_size"])
        iv = b64d(header["params"]["iv"])
        chain = iv

        ensure_parent_dir(out_path)
        with open(out_path, "wb") as out_f:
            remaining = orig_size
            while True:
                c_bytes = in_f.read(k)
                if not c_bytes:
                    break
                if len(c_bytes) != k:
                    raise ValueError("ciphertext truncado")
                c = int_from_bytes_be(c_bytes)
                m = rsa_decrypt_int(c, key.d, key.n)
                x = int_to_bytes_be(m, p)
                pt = bytes_xor(x, chain)
                chain = c_bytes[-p:]
                take = min(p, remaining)
                out_f.write(pt[:take])
                remaining -= take
                if remaining <= 0:
                    break

    return out_path
