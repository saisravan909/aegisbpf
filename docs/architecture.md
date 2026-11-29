# AegisBPF System Architecture

AegisBPF enforces formal safety invariants on flight software message buses by compiling bounded past-time Metric Temporal Logic ($\text{ptMTL}$) rules into verified Linux eBPF programs.

## Execution Pipeline

1. **Specification Parsing (`compiler/ast_nodes.py`, `compiler/codegen_bpf.py`):** Reads `.mtl` policy files defining safety predicates and enforcement actions (`ALLOW`, `DROP`, `SHADOW_REDIRECT`).
2. **Static State Allocation (`aegis_policy.h`):** Maps each temporal operator (`PREV`, `SINCE_WITHIN`) to a fixed index inside a per-CPU eBPF array map (`BPF_MAP_TYPE_PERCPU_ARRAY`), eliminating dynamic memory allocation and lock contention.
3. **Kernel Hook Enforcement (`aegis_monitor.bpf.c`):** Attaches at the socket message boundary (`SEC("sk_msg")`), inspects fixed-layout `flight_cmd_frame` payloads, emits violation records over `BPF_MAP_TYPE_RINGBUF`, and drops or diverts violating frames before they reach actuator drivers.
4. **Shadow Containment (`testbed/shadow_sink.py`):** Diverted command flows are absorbed by an isolated shadow state machine that returns synthetic telemetry acknowledgments while keeping primary flight hardware isolated.
## Paper-to-Code Traceability (NFM 2027)

| LNCS Paper Section | Artifact Files | Role |
| :--- | :--- | :--- |
| Section 2 (Flight Scenario & Threat/Fault Model) | `policies/spacecraft_thruster.mtl`, `testbed/bus_simulator.py` | Thruster mode/pulse/cooldown rules and fault/intrusion injection |
| Section 3 (ptMTL Syntax & Synthesis Pipeline) | `compiler/ast_nodes.py`, `compiler/codegen_bpf.py`, `docs/formal-semantics.md` | Bounded temporal lowering and verifier-safe C code generation |
| Section 4 (Kernel Hook & Shadow Containment) | `testbed/shadow_sink.py`, `build/aegis_monitor.bpf.c` | `sk_msg` enforcement gate and shadow containment sink |
| Section 5 (Evaluation & Reproducibility) | `oracle/fuzzer.py`, `benchmarks/run_benchmarks.py`, `benchmarks/verifier_check.py`, `ARTIFACT.md` | Differential checks, timing summary, and bytecode verification report |
