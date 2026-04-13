from __future__ import annotations

from pathlib import Path
import pandas as pd
from PIL import Image

from src import config
from src.utils_io import read_header


def _cipher_payload_bytes(enc_path: Path, max_bytes: int) -> bytes:
    with open(enc_path, "rb") as f:
        _ = read_header(f)
        return f.read(max_bytes)


def plot_bmp_matrices() -> None:
    """
    Gera uma visualização simples para BMP:
    - pega o BMP original e cria uma "imagem do ciphertext" mapeando bytes em pixels (grayscale)
    Isso ajuda a mostrar padrão residual (ECB costuma "vazar" estrutura).
    """
    csv_path = config.RESULTS_DIR / "benchmarks.csv"
    if not csv_path.exists():
        return

    df = pd.read_csv(csv_path)
    df = df[(df["file_type"] == "bmp") & (df["notes"].fillna("") == "")]

    fig_dir = config.RESULTS_DIR / "figures" / "image_matrices"
    fig_dir.mkdir(parents=True, exist_ok=True)

    # pega alguns exemplos (não explode em quantidade)
    sample = df.head(12)

    for _, row in sample.iterrows():
        in_name = row["file_name"]
        algo = row["algo"]
        mode = row["mode"]

        # tenta adivinhar o nome do arquivo cifrado baseado na convenção do nosso encrypt:
        # sym: {orig}.enc
        # rsa: {orig}.rsaBITS.mode.enc
        orig_path = _find_original_bmp(in_name)
        if orig_path is None:
            continue

        enc_path = _find_encrypted_for_original(orig_path, algo, mode)
        if enc_path is None or not enc_path.exists():
            continue

        img = Image.open(orig_path).convert("L")
        w, h = img.size
        needed = w * h
        payload = _cipher_payload_bytes(enc_path, needed)
        if len(payload) < needed:
            payload = payload + b"\x00" * (needed - len(payload))
        payload = payload[:needed]

        cipher_img = Image.frombytes("L", (w, h), payload)

        out = fig_dir / f"{orig_path.stem}__{algo}_{mode}.png"
        merged = Image.new("L", (w * 2, h))
        merged.paste(img, (0, 0))
        merged.paste(cipher_img, (w, 0))
        merged.save(out)


def _find_original_bmp(file_name: str) -> Path | None:
    p = config.INPUT_DIR / "bmp" / file_name
    return p if p.exists() else None


def _find_encrypted_for_original(orig_path: Path, algo: str, mode: str) -> Path | None:
    algo_u = str(algo).upper()
    mode_u = str(mode).upper()

    if algo_u.startswith("AES") or algo_u in {"DES", "3DES"}:
        return config.ENCRYPTED_DIR / f"{orig_path.name}.enc"

    if algo_u.startswith("RSA-"):
        bits = algo_u.split("-")[1]
        return config.ENCRYPTED_DIR / f"{orig_path.name}.rsa{bits}.{mode_u.lower()}.enc"

    return None
