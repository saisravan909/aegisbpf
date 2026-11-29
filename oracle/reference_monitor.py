from dataclasses import dataclass

@dataclass(frozen=True)
class Event:
    timestamp_ms: int
    signal: str
    value: float

