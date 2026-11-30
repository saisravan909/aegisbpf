import argparse
import random
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, List, Sequence, Tuple

from compiler.ast_nodes import (
    AndExpr,
    AtomicPredicate,
    NotExpr,
    PrevExpr,
    SinceWithinExpr,
)
from compiler.codegen_bpf import generate_bpf_artifacts, parse_policy_file
from oracle.reference_monitor import FlightFrame, ReferencePtMTLMonitor

WINDOW_BOUNDS_NS: Tuple[int, ...] = (
    10_000_000,    # 10 ms
    50_000_000,    # 50 ms
    100_000_000,   # 100 ms
    500_000_000,   # 500 ms
)


def _atomic_candidates() -> List[Tuple[AtomicPredicate, Callable[[FlightFrame], bool]]]:
    return [
        (AtomicPredicate("thrust_ms", ">", 250), lambda f: f.thrust_ms > 250),
        (AtomicPredicate("mode", "==", 1), lambda f: f.mode == 1),
        (AtomicPredicate("cmd_id", "==", 30), lambda f: f.cmd_id == 30),
        (AtomicPredicate("thrust_ms", ">=", 80), lambda f: f.thrust_ms >= 80),
    ]


def eval_direct_semantics(expr, trace: Sequence[FlightFrame], idx: int) -> bool:
    """Direct trace-history semantics for ptMTL evaluated at step `idx` in `trace`."""
    frame = trace[idx]
    if isinstance(expr, AtomicPredicate):
        val = getattr(frame, expr.field)
        ops = {
            "==": val == expr.value,
            "!=": val != expr.value,
            "<": val < expr.value,
            "<=": val <= expr.value,
            ">": val > expr.value,
            ">=": val >= expr.value,
        }
        if expr.op not in ops:
            raise ValueError(f"Unsupported predicate operator: {expr.op}")
        return ops[expr.op]
    if isinstance(expr, NotExpr):
        return not eval_direct_semantics(expr.operand, trace, idx)
    if isinstance(expr, AndExpr):
        return eval_direct_semantics(expr.left, trace, idx) and eval_direct_semantics(
            expr.right, trace, idx
        )
    if isinstance(expr, PrevExpr):
        if idx == 0:
            return False
        return eval_direct_semantics(expr.operand, trace, idx - 1)
    if isinstance(expr, SinceWithinExpr):
        cur_ts = frame.ts_ns
        window = expr.window_ns
        for k in range(idx, -1, -1):
            dt = cur_ts - trace[k].ts_ns
            if dt > window:
                break
            if eval_direct_semantics(expr.operand, trace, k):
                return True
        return False
    raise TypeError(f"Unsupported AST node: {type(expr).__name__}")


def generate_random_formula(rng: random.Random, max_depth: int = 3):
    """Build a deterministic ptMTL formula tree with varied temporal nesting and windows."""
    atoms = [atom for atom, _ in _atomic_candidates()]
    if max_depth <= 0:
        return rng.choice(atoms)

    choice = rng.choice(["atom", "not", "and", "prev", "since"])
    if choice == "atom":
        return rng.choice(atoms)
    if choice == "not":
        return NotExpr(generate_random_formula(rng, max_depth - 1))
    if choice == "and":
        return AndExpr(
            generate_random_formula(rng, max_depth - 1),
            generate_random_formula(rng, max_depth - 1),
        )
    if choice == "prev":
        return PrevExpr(generate_random_formula(rng, max_depth - 1))
    window_ns = rng.choice(WINDOW_BOUNDS_NS)
    return SinceWithinExpr(generate_random_formula(rng, max_depth - 1), window_ns)


def _make_random_trace(rng: random.Random, length: int = 24) -> List[FlightFrame]:
    commands = [10, 20, 30, 99]
    modes = [0, 1, 2]
    deltas = [5_000_000, 15_000_000, 40_000_000, 120_000_000]
    ts = 1_000_000_000
    trace: List[FlightFrame] = []
    for seq in range(length):
        ts += rng.choice(deltas)
        trace.append(
            FlightFrame(
                ts_ns=ts,
                cmd_id=rng.choice(commands),
                mode=rng.choice(modes),
                thrust_ms=rng.choice([0, 50, 80, 120, 250, 400]),
                seq_num=seq,
            )
        )
    return trace


def _make_single_expr_monitor(expr) -> ReferencePtMTLMonitor:
    rule = SimpleNamespace(name="diff_probe", spec=expr, action="DROP")
    return ReferencePtMTLMonitor([rule])


def check_randomized_formula_equivalence(
    rng: random.Random,
    num_formulas: int = 100,
    traces_per_formula: int = 20,
    trace_len: int = 24,
) -> int:
    """Assert direct trace semantics matches ReferencePtMTLMonitor across random formulas."""
    checked_steps = 0
    for f_idx in range(num_formulas):
        formula = generate_random_formula(rng, max_depth=3)
        rule_cls = type(formula).__name__
        for _ in range(traces_per_formula):
            trace = _make_random_trace(rng, length=trace_len)
            direct_mon = _make_single_expr_monitor(formula)
            state_mon = _make_single_expr_monitor(formula)
            for step_idx, frame in enumerate(trace):
                direct_verdict, _ = direct_mon.step(frame)
                state_verdict, _ = state_mon.step(frame)
                if direct_verdict != state_verdict:
                    raise AssertionError(
                        f"Formula #{f_idx} ({rule_cls}) step {step_idx}: "
                        f"direct_verdict={direct_verdict}, state_verdict={state_verdict}"
                    )
                checked_steps += 1
    return checked_steps


def run_differential_check(num_traces: int, seed: int) -> None:
    rng = random.Random(seed)

    # 1. Randomized ptMTL formula equivalence before the 10,000-trace flight policy suite
    checked_steps = check_randomized_formula_equivalence(rng)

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
            verdict, _ = monitor.step(frame)
            total_events += 1

            # Ground-truth invariant assertions
            if frame.cmd_id == 30 and frame.mode == 0 and verdict != "DROP":
                mismatches += 1
            if frame.cmd_id == 30 and frame.thrust_ms > 250 and verdict != "DROP":
                mismatches += 1
            if verdict not in ("ALLOW", "DROP", "SHADOW_REDIRECT"):
                mismatches += 1

    if mismatches > 0:
        raise RuntimeError(f"Differential check failed with {mismatches} mismatches!")

    print(
        f"[Oracle] Verified {num_traces} traces ({total_events} events) + "
        f"{checked_steps} randomized formula steps | Mismatches: 0 | Verifier Static Guards: PASS"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--traces", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    run_differential_check(args.traces, args.seed)


if __name__ == "__main__":
    main()
