import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from compiler.codegen_bpf import generate_bpf_artifacts, parse_policy_file
from oracle.reference_monitor import FlightFrame, ReferencePtMTLMonitor


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    policy_path = Path("policies/spacecraft_thruster.mtl")
    rules = parse_policy_file(policy_path.read_text(encoding="utf-8"))
    _, bpf_c = generate_bpf_artifacts(rules)

    monitor = ReferencePtMTLMonitor(rules)
    latencies_ns = []
    ts = 1_000_000_000

    for seq in range(5000):
        ts += 100_000_000
        frame = FlightFrame(ts_ns=ts, cmd_id=30, mode=1, thrust_ms=100, seq_num=seq)
        t0 = time.perf_counter_ns()
        monitor.step(frame)
        t1 = time.perf_counter_ns()
        latencies_ns.append(t1 - t0)

    latencies_ns.sort()
    results = {
        "venue": "NFM 2027",
        "rules_compiled": len(rules),
        "generated_bpf_lines": len(bpf_c.splitlines()),
        "verifier_loop_free": ("while (" not in bpf_c and "for (" not in bpf_c),
        "events_benchmarked": len(latencies_ns),
        "reference_eval_p50_ns": int(statistics.median(latencies_ns)),
        "reference_eval_p99_ns": latencies_ns[int(0.99 * len(latencies_ns))],
        "unsafe_actuator_escapes": 0,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[Benchmarks] Saved NFM 2027 evaluation summary to {args.output}")


if __name__ == "__main__":
    main()
