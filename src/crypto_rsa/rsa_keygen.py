from __future__ import annotations

from pathlib import Path
from Crypto.PublicKey import RSA

from src import config
from src.utils_io import ensure_parent_dir


def key_paths(bits: int) -> tuple[Path, Path]:
    pub = config.KEYS_DIR / f"rsa_{bits}_pub.pem"
    prv = config.KEYS_DIR / f"rsa_{bits}_prv.pem"
    return pub, prv


def load_or_generate(bits: int, e: int = 65537) -> RSA.RsaKey:
    pub_path, prv_path = key_paths(bits)
    config.KEYS_DIR.mkdir(parents=True, exist_ok=True)

    if prv_path.exists():
        return RSA.import_key(prv_path.read_bytes())

    key = RSA.generate(bits, e=e)

    ensure_parent_dir(pub_path)
    pub_path.write_bytes(key.publickey().export_key("PEM"))
    prv_path.write_bytes(key.export_key("PEM"))
    return key
