import argparse
from pathlib import Path
from .codegen_bpf import generate_bpf_artifacts, parse_policy_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AegisBPF: Compile ptMTL flight safety policies to verifier-safe eBPF C."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    comp = sub.add_parser("compile", help="Compile a .mtl policy file")
    comp.add_argument("policy", type=Path, help="Input .mtl specification file")
    comp.add_argument("-o", "--outdir", type=Path, required=True, help="Output directory")

    args = parser.parse_args()
    if args.command == "compile":
        rules = parse_policy_file(args.policy.read_text(encoding="utf-8"))
        header_code, bpf_code = generate_bpf_artifacts(rules)
        args.outdir.mkdir(parents=True, exist_ok=True)
        (args.outdir / "aegis_policy.h").write_text(header_code, encoding="utf-8")
        (args.outdir / "aegis_monitor.bpf.c").write_text(bpf_code, encoding="utf-8")
        print(f"[AegisBPF] Compiled {len(rules)} rules into {args.outdir}")


if __name__ == "__main__":
    main()
