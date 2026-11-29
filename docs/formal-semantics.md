# Formal Specification Semantics ($\text{ptMTL}$)

AegisBPF evaluates discrete-time, timestamped event traces $\sigma = (e_0, e_1, \dots, e_t)$, where each event $e_k$ carries a monotonic nanosecond timestamp $\tau_k$ and integer command/telemetry fields.

## Syntax

$$\varphi ::= p \mid \neg \varphi \mid \varphi_1 \wedge \varphi_2 \mid \mathbf{Y}\,\varphi \mid \mathbf{S}_{\le W}\,\varphi$$

* **Atomic Predicate ($p$):** Compares a frame field against a constant integer (`==`, `!=`, `<`, `<=`, `>`, `>=`).
* **Previous ($\mathbf{Y}\,\varphi$, `PREV`):** Holds at step $t > 0$ iff $\varphi$ held at step $t - 1$ (and evaluates to $\bot$ at $t = 0$).
* **Bounded Past Occurrence ($\mathbf{S}_{\le W}\,\varphi$, `SINCE_WITHIN`):** Holds at step $t$ iff there exists $k < t$ where $\varphi$ held and $0 \le \tau_t - \tau_k \le W$.

## Soundness & Boundedness Invariants

* **$O(1)$ Per-Event Space and Time:** Each temporal subformula maintains at most one boolean flag (`prev_flags[i]`) or one 64-bit timestamp (`last_match_ts[i]`).
* **Loop-Free Bytecode:** Generated C functions contain zero loops and statically bounded array accesses (`slot < AEGIS_MAX_SLOTS`), ensuring acceptance by the Linux eBPF static verifier.
