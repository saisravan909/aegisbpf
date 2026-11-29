# AegisBPF

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Venue](https://img.shields.io/badge/Venue-NASA_NFM_2027-0B3D91.svg)](https://nfm2027.uhcl.edu/)
[![Artifact](https://img.shields.io/badge/Artifact-Reproducible-2E7D32.svg)](#reproducing-nfm-2027-results)
[![CI](https://img.shields.io/github/actions/workflow/status/saisravan909/aegisbpf/ci-artifact.yml?label=Verification_CI)](.github/workflows/ci-artifact.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![eBPF](https://img.shields.io/badge/Target-Linux_eBPF_%2F_XDP_%2F_sk__msg-111111.svg)](docs/architecture.md)

**Synthesizing Verified Kernel-Level Runtime Enforcement and Shadow-Containment Interlocks from Past-Time Metric Temporal Logic ($\text{ptMTL}$) for Flight Software.**

AegisBPF compiles bounded past-time Metric Temporal Logic ($\text{ptMTL}$) safety specifications and containment policies into verifier-safe Linux eBPF C programs and static BPF map schemas. Deployed at kernel socket/packet boundaries (`sk_msg` / `XDP`) beneath distributed flight software buses (such as NASA cFS or ROS 2), AegisBPF enforces deterministic temporal invariants in $O(1)$ per-event memory and diverts violating or adversarial command sequences into an isolated shadow-containment sink without disrupting primary control loops.

---

## Architecture Overview

```mermaid
flowchart LR
    A[Policy Spec: policy.mtl] --> B[ptMTL AST & Sliding-Window Lowering]
    B --> C[Verifier-Safe eBPF C Codegen]
    C --> D[clang -target bpf + bpftool Verifier]
    D --> E{Kernel Runtime Hook}
    E -->|Invariant Holds| F[Primary Flight Software Bus / Actuators]
    E -->|Invariant Violated| G[DROP or SHADOW_REDIRECT Sink]
    B -.-> H[Differential ptMTL Oracle]
    H -.->|10,000+ Traces| E
