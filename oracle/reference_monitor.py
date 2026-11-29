from dataclasses import dataclass
from typing import Dict, List, Tuple
from compiler.ast_nodes import (
    AndExpr,
    AtomicPredicate,
    Expr,
    NotExpr,
    PolicyRule,
    PrevExpr,
    SinceWithinExpr,
)


@dataclass
class FlightFrame:
    ts_ns: int
    cmd_id: int
    mode: int
    thrust_ms: int
    seq_num: int = 0


class ReferencePtMTLMonitor:
    """Formal semantics reference oracle matching compiled eBPF state transitions."""

    def __init__(self, rules: List[PolicyRule]) -> None:
        self.rules = rules
        self.prev_flags: Dict[int, bool] = {}
        self.last_match_ts: Dict[int, int] = {}

    def _eval_expr(self, expr: Expr, frame: FlightFrame, slot_cursor: List[int]) -> bool:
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
            return ops[expr.op]
        if isinstance(expr, NotExpr):
            return not self._eval_expr(expr.operand, frame, slot_cursor)
        if isinstance(expr, AndExpr):
            return self._eval_expr(expr.left, frame, slot_cursor) and self._eval_expr(
                expr.right, frame, slot_cursor
            )
        if isinstance(expr, PrevExpr):
            slot = slot_cursor[0]
            slot_cursor[0] += 1
            prev_val = self.prev_flags.get(slot, False)
            curr_val = self._eval_expr(expr.operand, frame, slot_cursor)
            self.prev_flags[slot] = curr_val
            return prev_val
        if isinstance(expr, SinceWithinExpr):
            slot = slot_cursor[0]
            slot_cursor[0] += 1
            last_ts = self.last_match_ts.get(slot, 0)
            within = (
                last_ts > 0
                and frame.ts_ns >= last_ts
                and (frame.ts_ns - last_ts) <= expr.window_ns
            )
            curr_val = self._eval_expr(expr.operand, frame, slot_cursor)
            if curr_val:
                self.last_match_ts[slot] = frame.ts_ns
            return within
        raise TypeError(f"Unsupported AST node: {expr}")

    def step(self, frame: FlightFrame) -> Tuple[str, str]:
        slot_cursor = [0]
        # Advance temporal state across all rules consistently with generated C code
        rule_results: List[Tuple[PolicyRule, bool]] = []
        for rule in self.rules:
            satisfied = self._eval_expr(rule.spec, frame, slot_cursor)
            rule_results.append((rule, satisfied))

        for rule, satisfied in rule_results:
            if not satisfied:
                return rule.action, rule.name
        return "ALLOW", "NONE"
