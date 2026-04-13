
import sys
import argparse
from pathlib import Path

# Adiciona src ao path
sys.path.insert(0, str(Path(__file__).parent))

from src.bench.runner import run_bench
from src.generators.txt_generator import generate_txt_set
from src.generators.csv_generator import generate_csv_set
from src.generators.json_generator import generate_json_set
from src.generators.xml_generator import generate_xml_set
from src.generators.bmp_generator import generate_bmp_set
from src.plots.plot_entropy import plot_entropy
from src.plots.plot_throughput import plot_throughput
from src.plots.plot_matrix_images import plot_bmp_matrices
from src.crypto_sym.aes_modes import encrypt_file_aes, decrypt_file_aes
from src.crypto_sym.des_modes import encrypt_file_des, decrypt_file_des
from src.crypto_sym.tdes_modes import encrypt_file_tdes, decrypt_file_tdes
from src.crypto_rsa.rsa_ecb import encrypt_file_rsa_ecb, decrypt_file_rsa_ecb
from src.crypto_rsa.rsa_cbc import encrypt_file_rsa_cbc, decrypt_file_rsa_cbc
from src.crypto_rsa.rsa_ctr import encrypt_file_rsa_ctr, decrypt_file_rsa_ctr
from src.metrics.verify import verify_same_hash


def cmd_generate(args: argparse.Namespace) -> None:
    sizes = args.sizes
    types_ = set(args.types)

    if "txt" in types_:
        generate_txt_set(sizes)
    if "csv" in types_:
        generate_csv_set(sizes)
    if "json" in types_:
        generate_json_set(sizes)
    if "xml" in types_:
        generate_xml_set(sizes)
    if "bmp" in types_:
        generate_bmp_set(sizes)


def cmd_encrypt(args: argparse.Namespace) -> None:
    in_path = Path(args.infile)
    algo = args.algo.upper()
    mode = args.mode.upper()

    if algo.startswith("AES"):
        out_path = encrypt_file_aes(in_path, mode=mode, aes_variant=algo)
    elif algo == "DES":
        out_path = encrypt_file_des(in_path, mode=mode)
    elif algo in {"3DES", "TDES"}:
        out_path = encrypt_file_tdes(in_path, mode=mode)
    elif algo.startswith("RSA"):
        bits = int(algo.split("-")[1])
        if mode == "ECB":
            out_path = encrypt_file_rsa_ecb(in_path, rsa_bits=bits)
        elif mode == "CBC":
            out_path = encrypt_file_rsa_cbc(in_path, rsa_bits=bits)
        elif mode == "CTR":
            out_path = encrypt_file_rsa_ctr(in_path, rsa_bits=bits)
        else:
            raise ValueError("RSA suporta apenas ECB/CBC/CTR (adaptados)")
    else:
        raise ValueError(f"Algoritmo desconhecido: {algo}")

    print(f"ENCRYPTED -> {out_path}")


def cmd_decrypt(args: argparse.Namespace) -> None:
    in_path = Path(args.infile)
    # O header diz qual algoritmo foi usado, então a decifragem é "auto".
    # Para simplicidade: tentamos cada família com detecção pelo header.
    from src.crypto_sym.aes_modes import decrypt_auto as sym_decrypt_auto
    from src.crypto_rsa.rsa_core import decrypt_auto as rsa_decrypt_auto

    out_path = None
    try:
        out_path = sym_decrypt_auto(in_path)
    except Exception:
        out_path = rsa_decrypt_auto(in_path)

    print(f"DECRYPTED -> {out_path}")

    if args.verify:
        ok = verify_same_hash(Path(args.verify), out_path)
        print(f"VERIFY (hash) -> {ok}")


def cmd_bench(args: argparse.Namespace) -> None:
    run_bench(
        sizes=args.sizes,
        types=args.types,
        reps=args.reps,
        rsa_max_bytes=args.rsa_max_bytes,
    )


def cmd_plot(_: argparse.Namespace) -> None:
    plot_throughput()
    plot_entropy()
    plot_bmp_matrices()
    print("PLOTS -> results/figures/")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="trabalho-seguranca")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate")
    g.add_argument("--types", nargs="+", default=["txt", "csv", "json", "xml", "bmp"])
    g.add_argument("--sizes", nargs="+", default=["1KB", "10KB", "100KB", "1MB"])
    g.set_defaults(func=cmd_generate)

    e = sub.add_parser("encrypt")
    e.add_argument("--algo", required=True, help="AES-128 | AES-256 | DES | 3DES | RSA-2048 etc.")
    e.add_argument("--mode", required=True, help="ECB|CBC|CFB|OFB|CTR (RSA: ECB|CBC|CTR)")
    e.add_argument("--in", dest="infile", required=True)
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt")
    d.add_argument("--in", dest="infile", required=True)
    d.add_argument("--verify", default=None, help="caminho do arquivo original para comparar hash")
    d.set_defaults(func=cmd_decrypt)

    b = sub.add_parser("bench")
    b.add_argument("--sizes", nargs="+", default=["1KB", "10KB", "100KB", "1MB"])
    b.add_argument("--types", nargs="+", default=["txt", "csv", "json", "xml", "bmp"])
    b.add_argument("--reps", type=int, default=10)
    b.add_argument("--rsa-max-bytes", type=int, default=None)
    b.set_defaults(func=cmd_bench)

    pl = sub.add_parser("plot")
    pl.set_defaults(func=cmd_plot)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main() 
