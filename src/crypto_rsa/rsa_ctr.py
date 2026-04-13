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


def _counter_block(nonce: bytes, counter: int, p: int) -> bytes:
    # monta um bloco de p bytes contendo nonce + contador (big-endian)
    # nonce pode ser menor; o resto vira contador.
    ctr_bytes_len = max(1, p - len(nonce))
    ctr = counter.to_bytes(ctr_bytes_len, "big")
    block = (nonce + ctr)
    if len(block) < p:
        block = (b"\x00" * (p - len(block))) + block
    return block[-p:]


def encrypt_file_rsa_ctr(in_path: Path, rsa_bits: int, chunk_size: int = config.DEFAULT_CHUNK_SIZE) -> Path:
    key = load_or_generate(rsa_bits)
    bp = params_for_key(key)

    out_path = config.ENCRYPTED_DIR / f"{in_path.name}.rsa{rsa_bits}.ctr.enc"
    orig_size = in_path.stat().st_size

    nonce = random_bytes(8)
    counter = 0

    def payload_iter():
        nonlocal counter
        with open(in_path, "rb") as f:
            buf = b""
            for chunk in iter_file_chunks(f, chunk_size):
                buf += chunk
                while len(buf) >= bp.p:
                    pt = buf[:bp.p]
                    buf = buf[bp.p:]

                    cb = _counter_block(nonce, counter, bp.p)
                    counter += 1

                    # keystream: RSA( counter_block_as_int ) -> k bytes; usa tail(p) para XOR
                    ks_int = rsa_encrypt_int(int_from_bytes_be(cb), key.e, key.n)
                    ks = int_to_bytes_be(ks_int, bp.k)[-bp.p:]

                    ct = bytes_xor(pt, ks)
                    yield ct  # CTR adaptado aqui gera ciphertext em p bytes (stream-like)

            if buf:
                pt = pad_zeros_right(buf, bp.p)
                cb = _counter_block(nonce, counter, bp.p)
                counter += 1
                ks_int = rsa_encrypt_int(int_from_bytes_be(cb), key.e, key.n)
                ks = int_to_bytes_be(ks_int, bp.k)[-bp.p:]
                ct = bytes_xor(pt, ks)
                yield ct

    header = {
        "magic": config.MAGIC.decode("ascii"),
        "version": config.VERSION,
        "family": "RSA",
        "algo": f"RSA-{rsa_bits}",
        "mode": "CTR",
        "orig_name": in_path.name,
        "orig_size": orig_size,
        "chunk_size": chunk_size,
        "k": bp.k,
        "p": bp.p,
        "params": {"nonce": b64e(nonce), "initial_counter": 0},
        "note": "RSA-CTR adaptado: ks = tail(p) de RSA(counter_block). Ciphertext em p bytes.",
    }

    ensure_parent_dir(out_path)
    with open(out_path, "wb") as out_f:
        write_header_and_payload(out_f, header, payload_iter())
    return out_path


def decrypt_file_rsa_ctr(enc_path: Path) -> Path:
    out_path = config.DECRYPTED_DIR / enc_path.name.replace(".enc", ".dec")

    with open(enc_path, "rb") as in_f:
        header = read_header(in_f)
        if header.get("family") != "RSA" or header.get("mode") != "CTR":
            raise ValueError("Arquivo não é RSA-CTR")

        rsa_bits = int(header["algo"].split("-")[1])
        key = load_or_generate(rsa_bits)
        k = int(header["k"])
        p = int(header["p"])
        orig_size = int(header["orig_size"])

        nonce = b64d(header["params"]["nonce"])
        counter = int(header["params"].get("initial_counter", 0))

        ensure_parent_dir(out_path)
        with open(out_path, "wb") as out_f:
            remaining = orig_size
            while remaining > 0:
                ct = in_f.read(min(config.DEFAULT_CHUNK_SIZE, remaining))
                if not ct:
                    break

                # processa em blocos de p
                buf = ct
                out = bytearray()
                i = 0
                while i < len(buf):
                    block = buf[i:i + p]
                    if len(block) < p:
                        block = pad_zeros_right(block, p)
                    cb = _counter_block(nonce, counter, p)
                    counter += 1
                    ks_int = rsa_encrypt_int(int_from_bytes_be(cb), key.e, key.n)
                    ks = int_to_bytes_be(ks_int, k)[-p:]
                    pt = bytes_xor(block, ks)
                    out.extend(pt)
                    i += p

                take = min(len(out), remaining)
                out_f.write(bytes(out[:take]))
                remaining -= take

    return out_path
