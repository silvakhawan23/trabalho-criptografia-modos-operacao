from __future__ import annotations

from pathlib import Path
import csv

from src import config
from src.utils_io import ensure_parent_dir


FIELDNAMES = [
    "algo", "mode", "file_type", "file_name", "size_bytes",
    "enc_mean_s", "enc_stdev_s",
    "dec_mean_s", "dec_stdev_s",
    "enc_throughput_mb_s", "dec_throughput_mb_s",
    "entropy", "pattern_flag", "notes",
]


def append_row(row: dict, csv_path: Path | None = None) -> Path:
    if csv_path is None:
        csv_path = config.RESULTS_DIR / "benchmarks.csv"
    ensure_parent_dir(csv_path)
    new_file = not csv_path.exists()

    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        if new_file:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in FIELDNAMES})

    return csv_path
