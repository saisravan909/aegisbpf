# Artifact Evaluation Guide: AegisBPF

This document maps the claims in the NFM 2027 tool paper (*AegisBPF: Synthesizing Verifier-Safe Kernel-Level Runtime Enforcement and Shadow-Containment Interlocks from Temporal Logic for Flight Software*) to concrete commands, scripts, and outputs in this repository.

## Claims-to-Artifact Mapping

| Paper Claim / Research Question | Artifact Component | Verification Command | Expected Output |
| :--- | :--- | :--- | :--- |
| **Policy Compilation & Codegen:** Translates bounded past-time Metric Temporal Logic ($\text{ptMTL}$) and containment actions into verifier-safe eBPF C and shared headers. | `compiler/` (`cli.py`, `codegen_bpf.py`), `policies/spacecraft_thruster.mtl` | `make compile` | Generates `build/aegis_policy.h` and `build/aegis_monitor.bpf.c` with bounded slots and static helpers. |
| **Bytecode & Verifier Guards:** Generated eBPF C compiles with `clang -target bpf` and satisfies structural verifier guards (no unbounded loops, bounded map/slot structures). | `benchmarks/verifier_check.py`, `oracle/fuzzer.py`, `.github/workflows/ci-artifact.yml` | `make verifier-check` | Produces `build/aegis_monitor.bpf.o` and `benchmarks/plots/verifier_report.json` on a Linux host with `clang`. |
| **RQ1 (Differential Soundness):** Monitor verdicts match the formal $\text{ptMTL}$ reference semantics across randomized formulas and adversarial command/telemetry traces. | `oracle/` (`reference_monitor.py`, `fuzzer.py`), `tests/` (`run_traces.py`, `traces/`) | `make test` | Reports `Mismatches: 0` across randomized formula checks, 10,000 multi-step traces (250,000 events), golden regression traces, and static guards. |
| **RQ2 (Latency & Footprint):** Measures per-event evaluation timing and compiled artifact size across repeated runs. | `benchmarks/run_benchmarks.py` | `make reproduce` | Writes `benchmarks/plots/nfm2027_results.json` with event count, P50/P99 latency metrics, and structural checks. |
| **RQ3 (Containment & Deception):** Blocks unsafe thruster commands (`DROP`) and diverts suspicious sequences/bursts to a shadow sink (`SHADOW_REDIRECT`) with zero unsafe actuator dispatches. | `testbed/` (`bus_simulator.py`, `shadow_sink.py`) | `make demo` | Prints frame counts for `Allowed`, `Dropped`, `Shadow-Redirected`, and `Unsafe Actuator Dispatches: 0`. |


## Containerized Evaluation (`Docker`)

* Build image: `docker build -t aegisbpf:nfm27 .`
* Run reproducible evaluation: `docker run --rm aegisbpf:nfm27`

## Environment Requirements and Expected Runtime

* **Python Environment (Any Host):** Python 3.11 or newer with standard library modules only. All `make compile`, `make test`, `make demo`, `make verifier-check`, and `make reproduce` targets complete in a few seconds.
* **eBPF / Linux Kernel Toolchain:** Compiling `build/aegis_monitor.bpf.c` to `build/aegis_monitor.bpf.o` requires `clang`, `llvm`, `libbpf-dev`, and kernel headers (`linux-libc-dev`). Loading `sk_msg` programs into a live kernel requires root or `CAP_BPF` / `CAP_NET_ADMIN` on a supported Linux kernel.

## Scope and Known Limitations

* **Reference Oracle vs. Live Kernel Hook:** `oracle/fuzzer.py`, `testbed/bus_simulator.py`, and `benchmarks/run_benchmarks.py` evaluate policies against the formal $\text{ptMTL}$ reference semantics while generating full `sk_msg` eBPF C code for kernel compilation. Live kernel `bpftool` verifier logs and ring-buffer telemetry collection on a target kernel remain a separate hardware/VM measurement step.
* **Shadow Containment Model:** `testbed/shadow_sink.py` models shadow-state capture and synthetic acknowledgment responses in software; full socket-map redirection (`BPF_MAP_TYPE_SOCKMAP`) depends on target transport wiring.
* **Specification Subset:** The current parser supports atomic integer comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`), negation (`!`), conjunction (`&&`), `PREV(...)`, and bounded `SINCE_WITHIN(expr, window_ns)`.


