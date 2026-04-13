from __future__ import annotations

import os
from pathlib import Path
from Crypto.Cipher import AES
from Crypto.Hash import SHA256

from src import config
from src.crypto_sym.padding import pkcs7_pad, pkcs7_unpad
from src.utils_io import ensure_parent_dir, iter_file_chunks, write_header_and_payload, read_header, b64e, b64d


def _derive_key(key_len: int) -> bytes:
    h = SHA256.new(config.SECRET_PASSPHRASE).digest()
    while len(h) < key_len:
        h = h + SHA256.new(h).digest()
    return h[:key_len]


def _make_cipher_encrypt(mode: str, key: bytes):
    mode = mode.upper()
    if mode == "ECB":
        return AES.new(key, AES.MODE_ECB), {}
    if mode == "CBC":
        iv = os.urandom(16)
        return AES.new(key, AES.MODE_CBC, iv=iv), {"iv": b64e(iv)}
    if mode == "CFB":
        iv = os.urandom(16)
        return AES.new(key, AES.MODE_CFB, iv=iv, segment_size=8), {"iv": b64e(iv), "segment_size": 8}
    if mode == "OFB":
        iv = os.urandom(16)
        return AES.new(key, AES.MODE_OFB, iv=iv), {"iv": b64e(iv)}
    if mode == "CTR":
        nonce = os.urandom(8)
        return AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=0), {"nonce": b64e(nonce), "initial_value": 0}
    raise ValueError(f"Modo inválido: {mode}")


def _make_cipher_decrypt(mode: str, key: bytes, params: dict):
    mode = mode.upper()
    if mode == "ECB":
        return AES.new(key, AES.MODE_ECB)
    if mode == "CBC":
        return AES.new(key, AES.MODE_CBC, iv=b64d(params["iv"]))
    if mode == "CFB":
        return AES.new(key, AES.MODE_CFB, iv=b64d(params["iv"]), segment_size=int(params.get("segment_size", 8)))
    if mode == "OFB":
        return AES.new(key, AES.MODE_OFB, iv=b64d(params["iv"]))
    if mode == "CTR":
        return AES.new(key, AES.MODE_CTR, nonce=b64d(params["nonce"]), initial_value=int(params.get("initial_value", 0)))
    raise ValueError(f"Modo inválido: {mode}")


def encrypt_file_aes(in_path: Path, mode: str, aes_variant: str = "AES-256", chunk_size: int = config.DEFAULT_CHUNK_SIZE) -> Path:
    ensure_parent_dir(config.ENCRYPTED_DIR / "x")
    out_path = config.ENCRYPTED_DIR / f"{in_path.name}.enc"

    key_len = 16 if aes_variant.upper() == "AES-128" else 32
    key = _derive_key(key_len)

    cipher, params = _make_cipher_encrypt(mode, key)
    block_size = 16

    def payload_iter():
        if mode.upper() in {"ECB", "CBC"}:
            buf = b""
            with open(in_path, "rb") as f:
                for chunk in iter_file_chunks(f, chunk_size):
                    buf += chunk
                    cut = (len(buf) // block_size) * block_size
                    if cut:
                        out = cipher.encrypt(buf[:cut])
                        yield out
                        buf = buf[cut:]
                padded = pkcs7_pad(buf, block_size)
                yield cipher.encrypt(padded)
        else:
            with open(in_path, "rb") as f:
                for chunk in iter_file_chunks(f, chunk_size):
                    yield cipher.encrypt(chunk)

    header = {
        "magic": config.MAGIC.decode("ascii"),
        "version": config.VERSION,
        "family": "SYM",
        "algo": aes_variant.upper(),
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


def decrypt_file_aes(enc_path: Path) -> Path:
    out_path = config.DECRYPTED_DIR / enc_path.name.replace(".enc", ".dec")

    with open(enc_path, "rb") as in_f:
        header = read_header(in_f)
        if header.get("family") != "SYM" or not header.get("algo", "").startswith("AES"):
            raise ValueError("Arquivo não é AES (SYM)")

        algo = header["algo"]
        mode = header["mode"]
        params = header.get("params", {})
        orig_size = int(header["orig_size"])

        key_len = 16 if algo == "AES-128" else 32
        key = _derive_key(key_len)

        cipher = _make_cipher_decrypt(mode, key, params)
        block_size = 16

        ensure_parent_dir(out_path)
        with open(out_path, "wb") as out_f:
            if mode in {"ECB", "CBC"}:
                # Decriptação streaming preservando o último bloco para remover PKCS7
                cbuf = b""
                written = 0

                while True:
                    chunk = in_f.read(config.DEFAULT_CHUNK_SIZE)
                    if not chunk:
                        break
                    cbuf += chunk

                    # mantém pelo menos 1 bloco no buffer (para ser o "último" no fim)
                    while len(cbuf) >= 2 * block_size:
                        cblock = cbuf[:block_size]
                        cbuf = cbuf[block_size:]
                        pblock = cipher.decrypt(cblock)

                        # tudo antes do último bloco não tem padding
                        take = min(len(pblock), orig_size - written)
                        if take > 0:
                            out_f.write(pblock[:take])
                            written += take

                # fim do arquivo: cbuf deve conter múltiplos de block_size (normalmente 1 bloco)
                if len(cbuf) == 0 or (len(cbuf) % block_size) != 0:
                    raise ValueError("ciphertext truncado ou inválido (AES ECB/CBC)")

                # decifra o que sobrou, separa último bloco, remove padding nele
                tail_plain = cipher.decrypt(cbuf)
                if len(tail_plain) < block_size:
                    raise ValueError("ciphertext inválido (tail pequeno)")

                body, last = tail_plain[:-block_size], tail_plain[-block_size:]
                if body:
                    take = min(len(body), orig_size - written)
                    if take > 0:
                        out_f.write(body[:take])
                        written += take

                last_unp = pkcs7_unpad(last, block_size)
                take = min(len(last_unp), orig_size - written)
                if take > 0:
                    out_f.write(last_unp[:take])
                    written += take

            else:
                # CTR/CFB/OFB: tamanho preservado, sem padding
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


def decrypt_auto(enc_path: Path) -> Path:
    # AES-only auto (main.py usa isso e cai pra RSA se falhar)
    with open(enc_path, "rb") as f:
        header = read_header(f)
    if header.get("family") == "SYM" and header.get("algo", "").startswith("AES"):
        return decrypt_file_aes(enc_path)
    raise ValueError("não é AES")
