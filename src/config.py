from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DATA_DIR = BASE_DIR / "data"
INPUT_DIR = DATA_DIR / "input"
OUTPUT_DIR = DATA_DIR / "output"
ENCRYPTED_DIR = OUTPUT_DIR / "encrypted"
DECRYPTED_DIR = OUTPUT_DIR / "decrypted"

RESULTS_DIR = BASE_DIR / "results"
REPORT_DIR = BASE_DIR / "report"

KEYS_DIR = DATA_DIR / "keys"

DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4MB

SIZES = {
    "1KB": 1 * 1024,
    "10KB": 10 * 1024,
    "100KB": 100 * 1024,
    "1MB": 1 * 1024 * 1024,
    "10MB": 10 * 1024 * 1024,
    "100MB": 100 * 1024 * 1024,
    "500MB": 500 * 1024 * 1024,
    "1GB": 1024 * 1024 * 1024,
}

# Para RSA, o próprio enunciado recomenda limitar >10MB (amostra/lotes)
RSA_MAX_BYTES_DEFAULT = 10 * 1024 * 1024

# "Chave mestre" só para derivar chaves simétricas de forma reprodutível no experimento.
# (Não é objetivo aqui ser um KDF perfeito; é para padronizar o benchmark.)
SECRET_PASSPHRASE = b"trabalho-seguranca-passphrase-fixa"

MAGIC = b"TSEC1"
VERSION = 1


@dataclass(frozen=True)
class SymSpec:
    algo: str              # "AES-128", "AES-256", "DES", "3DES"
    mode: str              # "ECB","CBC","CFB","OFB","CTR"
