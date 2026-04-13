from __future__ import annotations

from pathlib import Path

from src import config
from src.bench.timing import time_it, TimingStats
from src.bench.results_writer import append_row
from src.metrics.entropy import entropy_of_encrypted_file
from src.metrics.patterns import pattern_flag
from src.metrics.verify import verify_same_hash

from src.crypto_sym.aes_modes import encrypt_file_aes, decrypt_file_aes
from src.crypto_sym.des_modes import encrypt_file_des, decrypt_file_des
from src.crypto_sym.tdes_modes import encrypt_file_tdes, decrypt_file_tdes

from src.crypto_rsa.rsa_ecb import encrypt_file_rsa_ecb, decrypt_file_rsa_ecb
from src.crypto_rsa.rsa_cbc import encrypt_file_rsa_cbc, decrypt_file_rsa_cbc
from src.crypto_rsa.rsa_ctr import encrypt_file_rsa_ctr, decrypt_file_rsa_ctr


SYM_ALGOS = ["AES-128", "AES-256", "DES", "3DES"]
SYM_MODES = ["ECB", "CBC", "CFB", "OFB", "CTR"]

RSA_ALGOS = ["RSA-1024", "RSA-2048", "RSA-4096"]
RSA_MODES = ["ECB", "CBC", "CTR"]


def _list_inputs(file_type: str) -> list[Path]:
    d = config.INPUT_DIR / file_type
    if not d.exists():
        return []
    return sorted([p for p in d.iterdir() if p.is_file()])


def run_bench(sizes: list[str], types: list[str], reps: int = 10, rsa_max_bytes: int | None = None) -> None:
    config.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    rsa_max = rsa_max_bytes if rsa_max_bytes is not None else config.RSA_MAX_BYTES_DEFAULT

    # garante pastas
    config.ENCRYPTED_DIR.mkdir(parents=True, exist_ok=True)
    config.DECRYPTED_DIR.mkdir(parents=True, exist_ok=True)

    # seleciona só arquivos que batem os sufixos de size
    size_tags = set(sizes)

    for file_type in types:
        for in_path in _list_inputs(file_type):
            if not any(tag in in_path.name for tag in size_tags):
                continue

            size_bytes = in_path.stat().st_size

            # ---- Simétricos
            for algo in SYM_ALGOS:
                for mode in SYM_MODES:
                    enc_times, dec_times = [], []
                    notes = ""

                    def do_enc():
                        nonlocal enc_path
                        if algo.startswith("AES"):
                            enc_path = encrypt_file_aes(in_path, mode=mode, aes_variant=algo)
                        elif algo == "DES":
                            enc_path = encrypt_file_des(in_path, mode=mode)
                        else:
                            enc_path = encrypt_file_tdes(in_path, mode=mode)

                    def do_dec():
                        nonlocal dec_path
                        if algo.startswith("AES"):
                            dec_path = decrypt_file_aes(enc_path)
                        elif algo == "DES":
                            dec_path = decrypt_file_des(enc_path)
                        else:
                            dec_path = decrypt_file_tdes(enc_path)

                    # warm-up
                    enc_path = None
                    dec_path = None
                    do_enc()
                    do_dec()

                    for _ in range(reps):
                        enc_times.append(time_it(do_enc))
                        dec_times.append(time_it(do_dec))

                    ok = verify_same_hash(in_path, dec_path)
                    if not ok:
                        notes = "HASH_MISMATCH"

                    ent = entropy_of_encrypted_file(enc_path)
                    pflag = pattern_flag(enc_path, mode=mode)

                    enc_stats = TimingStats(enc_times)
                    dec_stats = TimingStats(dec_times)
                    size_mb = size_bytes / (1024 * 1024)
                    row = {
                        "algo": algo,
                        "mode": mode,
                        "file_type": file_type,
                        "file_name": in_path.name,
                        "size_bytes": size_bytes,
                        "enc_mean_s": enc_stats.mean,
                        "enc_stdev_s": enc_stats.stdev,
                        "dec_mean_s": dec_stats.mean,
                        "dec_stdev_s": dec_stats.stdev,
                        "enc_throughput_mb_s": (size_mb / enc_stats.mean) if enc_stats.mean > 0 else "",
                        "dec_throughput_mb_s": (size_mb / dec_stats.mean) if dec_stats.mean > 0 else "",
                        "entropy": ent,
                        "pattern_flag": pflag,
                        "notes": notes,
                    }
                    append_row(row)

            # ---- RSA (limitado)
            for algo in RSA_ALGOS:
                bits = int(algo.split("-")[1])
                for mode in RSA_MODES:
                    if size_bytes > rsa_max:
                        append_row({
                            "algo": algo, "mode": mode, "file_type": file_type, "file_name": in_path.name,
                            "size_bytes": size_bytes, "notes": f"SKIPPED_RSA_SIZE>{rsa_max}"
                        })
                        continue

                    enc_times, dec_times = [], []
                    notes = ""

                    def do_enc():
                        nonlocal enc_path
                        if mode == "ECB":
                            enc_path = encrypt_file_rsa_ecb(in_path, rsa_bits=bits)
                        elif mode == "CBC":
                            enc_path = encrypt_file_rsa_cbc(in_path, rsa_bits=bits)
                        else:
                            enc_path = encrypt_file_rsa_ctr(in_path, rsa_bits=bits)

                    def do_dec():
                        nonlocal dec_path
                        if mode == "ECB":
                            dec_path = decrypt_file_rsa_ecb(enc_path)
                        elif mode == "CBC":
                            dec_path = decrypt_file_rsa_cbc(enc_path)
                        else:
                            dec_path = decrypt_file_rsa_ctr(enc_path)

                    enc_path = None
                    dec_path = None
                    do_enc()
                    do_dec()

                    for _ in range(reps):
                        enc_times.append(time_it(do_enc))
                        dec_times.append(time_it(do_dec))

                    ok = verify_same_hash(in_path, dec_path)
                    if not ok:
                        notes = "HASH_MISMATCH"

                    ent = entropy_of_encrypted_file(enc_path)
                    pflag = pattern_flag(enc_path, mode=mode)

                    enc_stats = TimingStats(enc_times)
                    dec_stats = TimingStats(dec_times)
                    size_mb = size_bytes / (1024 * 1024)

                    append_row({
                        "algo": algo,
                        "mode": mode,
                        "file_type": file_type,
                        "file_name": in_path.name,
                        "size_bytes": size_bytes,
                        "enc_mean_s": enc_stats.mean,
                        "enc_stdev_s": enc_stats.stdev,
                        "dec_mean_s": dec_stats.mean,
                        "dec_stdev_s": dec_stats.stdev,
                        "enc_throughput_mb_s": (size_mb / enc_stats.mean) if enc_stats.mean > 0 else "",
                        "dec_throughput_mb_s": (size_mb / dec_stats.mean) if dec_stats.mean > 0 else "",
                        "entropy": ent,
                        "pattern_flag": pflag,
                        "notes": notes,
                    })

    print(f"BENCH DONE -> {config.RESULTS_DIR / 'benchmarks.csv'}")
