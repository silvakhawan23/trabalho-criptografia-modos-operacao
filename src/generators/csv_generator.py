from __future__ import annotations

from pathlib import Path
import random
import time

from src import config
from src.utils_io import ensure_parent_dir


def _write_csv_exact(path: Path, header: str, row_fn, target_size: int) -> None:
    ensure_parent_dir(path)
    with open(path, "wb") as f:
        f.write(header.encode("utf-8"))
        while f.tell() < target_size:
            row = row_fn()
            f.write(row.encode("utf-8"))
        # corta exatamente (mantém benchmark consistente)
        f.truncate(target_size)


def generate_csv_set(sizes: list[str]) -> None:
    out_dir = config.INPUT_DIR / "csv"
    out_dir.mkdir(parents=True, exist_ok=True)

    for s in sizes:
        n = config.SIZES[s]
        header = "produto,preco,quantidade,categoria,estado,timestamp\n"

        # repetitivo
        def row_rep():
            return "caneta,2.50,10,papelaria,SP,1700000000\n"

        _write_csv_exact(out_dir / f"csv_repetitive_{s}.csv", header, row_rep, n)

        # incremental
        i = 0
        def row_inc():
            nonlocal i
            i += 1
            return f"item{i},{(i%100)+0.99:.2f},{i%50},cat{i%5},RJ,{1700000000+i}\n"

        _write_csv_exact(out_dir / f"csv_incremental_{s}.csv", header, row_inc, n)

        # categórico
        cats = ["A", "B", "C", "D"]
        states = ["SP", "RJ", "MG", "RS"]
        def row_cat():
            return f"produto,{random.choice([9.9,19.9,29.9]):.2f},{random.choice([1,2,3,4,5])},{random.choice(cats)},{random.choice(states)},1700000000\n"

        _write_csv_exact(out_dir / f"csv_categorical_{s}.csv", header, row_cat, n)

        # "realista"
        base_ts = int(time.time())
        prod = ["mouse", "teclado", "monitor", "cabo", "hub", "fone"]
        def row_real():
            p = random.choice(prod)
            q = random.choice([1,1,1,2,3,5])      # viés (padrão sutil)
            price = {"mouse":59.9,"teclado":129.9,"monitor":899.0,"cabo":19.9,"hub":79.9,"fone":199.9}[p]
            return f"{p},{price:.2f},{q},eletronicos,{random.choice(states)},{base_ts + random.randint(0,1000)}\n"

        _write_csv_exact(out_dir / f"csv_realistic_{s}.csv", header, row_real, n)
