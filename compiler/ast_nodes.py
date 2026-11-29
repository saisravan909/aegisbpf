from dataclasses import dataclass
from typing import Literal

ActionType = Literal["ALLOW", "DROP", "SHADOW_REDIRECT"]


@dataclass(frozen=True)
class Expr:
    pass


@dataclass(frozen=True)
class AtomicPredicate(Expr):
    field: str
    op: Literal["==", "!=", "<", "<=", ">", ">="]
    value: int


@dataclass(frozen=True)
class NotExpr(Expr):
    operand: Expr


@dataclass(frozen=True)
class AndExpr(Expr):
    left: Expr
    right: Expr


@dataclass(frozen=True)
class PrevExpr(Expr):
    operand: Expr


@dataclass(frozen=True)
class SinceWithinExpr(Expr):
    operand: Expr
    window_ns: int


@dataclass(frozen=True)
class PolicyRule:
    name: str
    spec: Expr
    action: ActionType
    rationale: str
