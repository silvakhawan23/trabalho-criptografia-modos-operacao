from __future__ import annotations

import os
from pathlib import Path
from Crypto.Cipher import DES3
from Crypto.Hash import SHA256

from src import config
from src.crypto_sym.padding import pkcs7_pad, pkcs7_unpad
from src.utils_io import ensure_parent_dir, iter_file_chunks, write_header_and_payload, read_header, b64e, b64d


def _derive_key() -> bytes:
    # 3DES aceita 16 ou 24 bytes; vamos usar 24 e ajustar paridade.
    raw = SHA256.new(config.SECRET_PASSPHRASE + b"3DES").digest()
    raw = (raw + SHA256.new(raw).digest())[:24]
    return DES3.adjust_key_parity(raw)


def _make_cipher_encrypt(mode: str, key: bytes):
    mode = mode.upper()
    if mode == "ECB":
        return DES3.new(key, DES3.MODE_ECB), {}
    if mode == "CBC":
        iv = os.urandom(8)
        return DES3.new(key, DES3.MODE_CBC, iv=iv), {"iv": b64e(iv)}
    if mode == "CFB":
        iv = os.urandom(8)
        return DES3.new(key, DES3.MODE_CFB, iv=iv, segment_size=8), {"iv": b64e(iv), "segment_size": 8}
    if mode == "OFB":
        iv = os.urandom(8)
        return DES3.new(key, DES3.MODE_OFB, iv=iv), {"iv": b64e(iv)}
    if mode == "CTR":
        nonce = os.urandom(4)
        return DES3.new(key, DES3.MODE_CTR, nonce=nonce, initial_value=0), {"nonce": b64e(nonce), "initial_value": 0}
    raise ValueError(f"Modo inválido: {mode}")


def _make_cipher_decrypt(mode: str, key: bytes, params: dict):
    mode = mode.upper()
    if mode == "ECB":
        return DES3.new(key, DES3.MODE_ECB)
    if mode == "CBC":
        return DES3.new(key, DES3.MODE_CBC, iv=b64d(params["iv"]))
    if mode == "CFB":
        return DES3.new(key, DES3.MODE_CFB, iv=b64d(params["iv"]), segment_size=int(params.get("segment_size", 8)))
    if mode == "OFB":
        return DES3.new(key, DES3.MODE_OFB, iv=b64d(params["iv"]))
    if mode == "CTR":
        return DES3.new(key, DES3.MODE_CTR, nonce=b64d(params["nonce"]), initial_value=int(params.get("initial_value", 0)))
    raise ValueError(f"Modo inválido: {mode}")


def encrypt_file_tdes(in_path: Path, mode: str, chunk_size: int = config.DEFAULT_CHUNK_SIZE) -> Path:
    out_path = config.ENCRYPTED_DIR / f"{in_path.name}.enc"
    key = _derive_key()
    cipher, params = _make_cipher_encrypt(mode, key)
    block_size = 8

    def payload_iter():
        if mode.upper() in {"ECB", "CBC"}:
            buf = b""
            with open(in_path, "rb") as f:
                for chunk in iter_file_chunks(f, chunk_size):
                    buf += chunk
                    cut = (len(buf) // block_size) * block_size
                    if cut:
                        yield cipher.encrypt(buf[:cut])
                        buf = buf[cut:]
                yield cipher.encrypt(pkcs7_pad(buf, block_size))
        else:
            with open(in_path, "rb") as f:
                for chunk in iter_file_chunks(f, chunk_size):
                    yield cipher.encrypt(chunk)

    header = {
        "magic": config.MAGIC.decode("ascii"),
        "version": config.VERSION,
        "family": "SYM",
        "algo": "3DES",
        "mode": mode.upper(),
        "params": params,
        "orig_name": in_path.name,
        "orig_size": in_path.stat().st_size,
        "chunk_size": chunk_size,
        "padding": "PKCS7" if mode.upper() in {"ECB", "CBC"} else "NONE",
    }

    ensure_parent_dir(out_path)
    with open(out_path, "wb") as out_f:
        write_header_and_payload(out_f, header, payload_iter())
    return out_path


def decrypt_file_tdes(enc_path: Path) -> Path:
    out_path = config.DECRYPTED_DIR / enc_path.name.replace(".enc", ".dec")

    with open(enc_path, "rb") as in_f:
        header = read_header(in_f)
        if header.get("family") != "SYM" or header.get("algo") != "3DES":
            raise ValueError("Arquivo não é 3DES (SYM)")

        mode = header["mode"]
        params = header.get("params", {})
        orig_size = int(header["orig_size"])

        key = _derive_key()
        cipher = _make_cipher_decrypt(mode, key, params)
        block_size = 8

        ensure_parent_dir(out_path)
        with open(out_path, "wb") as out_f:
            if mode in {"ECB", "CBC"}:
                data = in_f.read()
                pt = cipher.decrypt(data)
                pt = pkcs7_unpad(pt, block_size)
                out_f.write(pt[:orig_size])
            else:
                remaining = orig_size
                while remaining > 0:
                    chunk = in_f.read(config.DEFAULT_CHUNK_SIZE)
                    if not chunk:
                        break
                    pt = cipher.decrypt(chunk)
                    take = min(len(pt), remaining)
                    out_f.write(pt[:take])
                    remaining -= take

    return out_path
