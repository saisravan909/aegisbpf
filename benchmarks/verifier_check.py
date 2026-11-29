import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def main() -> None:
    bpf_c = Path("build/aegis_monitor.bpf.c")
    bpf_o = Path("build/aegis_monitor.bpf.o")
    out_json = Path("benchmarks/plots/verifier_report.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)

    clang_bin = shutil.which("clang")
    bpftool_bin = shutil.which("bpftool")
    report = {
        "source_exists": bpf_c.exists(),
        "clang_available": bool(clang_bin),
        "bpftool_available": bool(bpftool_bin),
        "compiled_object": False,
        "object_size_bytes": 0,
    }

    if bpf_c.exists() and clang_bin:
        cmd = [
            clang_bin,
            "-O2",
            "-g",
            "-target",
            "bpf",
            "-Ibuild",
            "-c",
            str(bpf_c),
            "-o",
            str(bpf_o),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        report["compiled_object"] = (res.returncode == 0) and bpf_o.exists()
        if bpf_o.exists():
            report["object_size_bytes"] = bpf_o.stat().st_size
        if res.stderr:
            report["clang_stderr_tail"] = res.stderr.splitlines()[-10:]

    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[VerifierCheck] Wrote {out_json}: compiled={report['compiled_object']}")


if __name__ == "__main__":
    main()
