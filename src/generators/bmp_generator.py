from __future__ import annotations

from pathlib import Path
from PIL import Image

from src import config
from src.utils_io import ensure_parent_dir


def _bmp_bytes_for_dims(w: int, h: int) -> int:
    # 24-bit BMP: rows padded to multiple of 4 bytes
    row = (w * 3 + 3) // 4 * 4
    pixel_data = row * h
    header = 54
    return header + pixel_data


def generate_bmp_set(sizes: list[str]) -> None:
    out_dir = config.INPUT_DIR / "bmp"
    out_dir.mkdir(parents=True, exist_ok=True)

    for s in sizes:
        target = config.SIZES[s]
        # escolhe dimensões para não passar do tamanho alvo
        w = h = 64
        while True:
            nxt = _bmp_bytes_for_dims(w * 2, h * 2)
            if nxt <= target:
                w *= 2
                h *= 2
            else:
                break

        img = Image.new("RGB", (w, h))
        px = img.load()

        # padrão bem "ECB-friendly": blocos repetidos
        block = 8
        for y in range(h):
            for x in range(w):
                if ((x // block) + (y // block)) % 2 == 0:
                    px[x, y] = (255, 255, 255)
                else:
                    px[x, y] = (0, 0, 0)

        path = out_dir / f"bmp_{s}.bmp"
        ensure_parent_dir(path)
        img.save(path, format="BMP")

        # ajusta para tamanho exato (bytes extras no final normalmente não quebram visualização)
        current = path.stat().st_size
        if current < target:
            with open(path, "ab") as f:
                f.write(b"\x00" * (target - current))
        elif current > target:
            # se passou (pouco provável com a lógica), não corta (cortar pode invalidar BMP)
            pass
