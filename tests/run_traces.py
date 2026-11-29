import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from compiler.codegen_bpf import parse_policy_file
from oracle.reference_monitor import FlightFrame, ReferencePtMTLMonitor


def main() -> None:
    rules = parse_policy_file(
        Path("policies/spacecraft_thruster.mtl").read_text(encoding="utf-8")
    )
    traces_dir = Path("tests/traces")
    trace_files = sorted(traces_dir.glob("*.json"))
    assert trace_files, "No golden trace JSON files found in tests/traces/"

    total_steps = 0
    for trace_file in trace_files:
        monitor = ReferencePtMTLMonitor(rules)
        steps = json.loads(trace_file.read_text(encoding="utf-8"))
        for idx, item in enumerate(steps):
            frame = FlightFrame(
                ts_ns=item["ts_ns"],
                cmd_id=item["cmd_id"],
                mode=item["mode"],
                thrust_ms=item["thrust_ms"],
                seq_num=idx,
            )
            verdict, _ = monitor.step(frame)
            expected = item["expected"]
            assert verdict == expected, (
                f"{trace_file.name} step {idx}: got {verdict}, expected {expected}"
            )
            total_steps += 1

    print(f"[TraceCheck] Verified {len(trace_files)} golden traces ({total_steps} steps) with 0 mismatches")


if __name__ == "__main__":
    main()
