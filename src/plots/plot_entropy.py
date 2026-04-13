from __future__ import annotations

from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

from src import config


def plot_entropy() -> None:
    csv_path = config.RESULTS_DIR / "benchmarks.csv"
    if not csv_path.exists():
        return

    df = pd.read_csv(csv_path)
    df = df[df["notes"].fillna("") == ""]

    fig_dir = config.RESULTS_DIR / "figures" / "entropy_vs_mode"
    fig_dir.mkdir(parents=True, exist_ok=True)

    # média por (algo, mode)
    g = df.groupby(["algo", "mode"], as_index=False)["entropy"].mean()

    plt.figure(figsize=(10, 6))
    for algo, gg in g.groupby("algo"):
        gg2 = gg.sort_values("mode")
        plt.plot(gg2["mode"], gg2["entropy"], marker="o", label=algo)

    plt.xlabel("Modo")
    plt.ylabel("Entropia Shannon (bits/byte)")
    plt.ylim(0, 8.1)
    plt.title("Entropia média por algoritmo/modo")
    plt.legend()
    plt.tight_layout()
    out = fig_dir / "entropy_mean_by_algo_mode.png"
    plt.savefig(out, dpi=150)
    plt.close()
