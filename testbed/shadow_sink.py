# testbed/shadow_sink.py
from dataclasses import dataclass, field
from typing import List
from oracle.reference_monitor import FlightFrame


@dataclass
class ShadowContainmentSink:
    """Isolated shadow state machine absorbing diverted/adversarial command flows."""

    captured_frames: List[FlightFrame] = field(default_factory=list)
    captured_rules: List[str] = field(default_factory=list)

    def ingest(self, frame: FlightFrame, triggered_rule: str) -> dict:
        self.captured_frames.append(frame)
        self.captured_rules.append(triggered_rule)
        # Emit synthetic telemetry ACK to deceive adversary while isolating hardware bus
        return {
            "ack": True,
            "shadow_state": "ISOLATED_DECOY_NOMINAL",
            "seq_num": frame.seq_num,
        }
