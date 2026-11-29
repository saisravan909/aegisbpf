from dataclasses import dataclass

@dataclass(frozen=True)
class Expr:
    pass

@dataclass(frozen=True)
class Atomic(Expr):
    name: str

