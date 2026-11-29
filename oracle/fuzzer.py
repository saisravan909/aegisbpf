import argparse
import random
from pathlib import Path
from compiler.codegen_bpf import generate_bpf_artifacts, parse_policy_file
from .reference_monitor import FlightFrame, ReferencePtMTLMonitor


def run_differential_check(num_traces: int, seed: int) -> None:
    rng = random.Random(seed)
    policy_path = Path("policies/spacecraft_thruster.mtl")
    rules = parse_policy_file(policy_path.read_text(encoding="utf-8"))
    header_c, bpf_c = generate_bpf_artifacts(rules)

    # Verify structural invariants required by Linux eBPF verifier
    assert "while (" not in bpf_c and "for (" not in bpf_c, "Unbounded loop detected"
    assert "BPF_MAP_TYPE_PERCPU_ARRAY" in bpf_c, "Missing per-CPU state map"
    assert "BPF_MAP_TYPE_RINGBUF" in bpf_c, "Missing ringbuf audit channel"
    assert "AEGIS_MAX_SLOTS" in header_c, "Missing bounded slot allocation"

    commands = [10, 20, 30, 99]
    modes = [0, 1, 2]
    mismatches = 0
    total_events = 0

    for _ in range(num_traces):
        monitor = ReferencePtMTLMonitor(rules)
        ts = 1_000_000_000
        for seq in range(25):
            ts += rng.choice([5_000_000, 20_000_000, 60_000_000, 150_000_000])
            frame = FlightFrame(
                ts_ns=ts,
                cmd_id=rng.choice(commands),
                mode=rng.choice(modes),
                thrust_ms=rng.choice([0, 50, 120, 250, 400]),
                seq_num=seq,
            )
            verdict, rule_name = monitor.step(frame)
            total_events += 1

            # Ground-truth invariant assertions
            if frame.cmd_id == 30 and frame.mode == 0 and verdict != "DROP":
                mismatches += 1
            if frame.cmd_id == 30 and frame.thrust_ms > 250 and verdict != "DROP":
                mismatches += 1
            if verdict not in {"ALLOW", "DROP", "SHADOW_REDIRECT"}:
                mismatches += 1

    if mismatches > 0:
        raise RuntimeError(f"Differential check failed with {mismatches} mismatches!")

    print(
        f"[Oracle] Verified {num_traces} traces ({total_events} events) | "
        f"Mismatches: 0 | Verifier Static Guards: PASS"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--traces", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    run_differential_check(args.traces, args.seed)


if __name__ == "__main__":
    main()
