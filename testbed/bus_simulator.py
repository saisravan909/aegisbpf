# testbed/bus_simulator.py
import argparse
import random
from pathlib import Path
from compiler.codegen_bpf import parse_policy_file
from oracle.reference_monitor import FlightFrame, ReferencePtMTLMonitor
from testbed.shadow_sink import ShadowContainmentSink


def run_simulation(policy_file: Path, total_frames: int, inject_faults: bool) -> None:
    rules = parse_policy_file(policy_file.read_text(encoding="utf-8"))
    monitor = ReferencePtMTLMonitor(rules)
    shadow = ShadowContainmentSink()
    rng = random.Random(2027)

    allowed = 0
    dropped = 0
    redirected = 0
    unsafe_dispatches = 0
    ts = 1_000_000_000

    for seq in range(total_frames):
        # Nominal telemetry/command cadence (100 ms)
        delta_ns = 100_000_000
        cmd_id = rng.choice([10, 20, 30])
        mode = 1
        thrust_ms = 100 if cmd_id == 30 else 0

        if inject_faults and seq % 17 == 0:
            fault_type = rng.choice(["SAFE_MODE_THRUST", "OVER_PULSE", "BURST", "DIAG_HIJACK"])
            if fault_type == "SAFE_MODE_THRUST":
                cmd_id, mode, thrust_ms = 30, 0, 120
            elif fault_type == "OVER_PULSE":
                cmd_id, mode, thrust_ms = 30, 1, 450
            elif fault_type == "BURST":
                delta_ns = 10_000_000
                cmd_id, mode, thrust_ms = 30, 1, 80
            elif fault_type == "DIAG_HIJACK":
                # Follow a thruster fire with an unauthorized diagnostic override
                fire_frame = FlightFrame(ts_ns=ts + 100_000_000, cmd_id=30, mode=1, thrust_ms=80, seq_num=seq)
                monitor.step(fire_frame)
                ts = fire_frame.ts_ns
                delta_ns = 5_000_000
                cmd_id, mode, thrust_ms = 99, 1, 0

        ts += delta_ns
        frame = FlightFrame(ts_ns=ts, cmd_id=cmd_id, mode=mode, thrust_ms=thrust_ms, seq_num=seq)
        verdict, rule_name = monitor.step(frame)

        if verdict == "ALLOW":
            allowed += 1
            if (frame.cmd_id == 30 and frame.mode == 0) or (frame.cmd_id == 30 and frame.thrust_ms > 250):
                unsafe_dispatches += 1
        elif verdict == "DROP":
            dropped += 1
        elif verdict == "SHADOW_REDIRECT":
            redirected += 1
            shadow.ingest(frame, rule_name)

    print(
        f"[FlightBus] Frames: {total_frames} | Allowed: {allowed} | "
        f"Dropped: {dropped} | Shadow-Redirected: {redirected} | "
        f"Unsafe Actuator Dispatches: {unsafe_dispatches}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--frames", type=int, default=500)
    parser.add_argument("--inject-faults", action="store_true")
    args = parser.parse_args()
    run_simulation(args.policy, args.frames, args.inject_faults)


if __name__ == "__main__":
    main()
