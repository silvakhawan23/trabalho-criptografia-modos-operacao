from __future__ import annotations

from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

from src import config


def plot_throughput() -> None:
    csv_path = config.RESULTS_DIR / "benchmarks.csv"
    if not csv_path.exists():
        return

    df = pd.read_csv(csv_path)
    df = df[df["notes"].fillna("") == ""]  # remove erros/skips

    fig_dir = config.RESULTS_DIR / "figures" / "throughput_vs_size"
    fig_dir.mkdir(parents=True, exist_ok=True)

    for metric in ["enc_throughput_mb_s", "dec_throughput_mb_s"]:
        d = df.dropna(subset=[metric])
        if d.empty:
            continue

        plt.figure(figsize=(10, 6))
        for (algo, mode), g in d.groupby(["algo", "mode"]):
            g2 = g.sort_values("size_bytes")
            plt.plot(g2["size_bytes"], g2[metric], marker="o", label=f"{algo}-{mode}")

        plt.xscale("log")
        plt.xlabel("Tamanho (bytes, escala log)")
        plt.ylabel("Throughput (MB/s)")
        plt.title(f"{metric} vs tamanho")
        plt.legend(fontsize=8, ncol=2)
        plt.tight_layout()
        out = fig_dir / f"{metric}.png"
        plt.savefig(out, dpi=150)
        plt.close()
