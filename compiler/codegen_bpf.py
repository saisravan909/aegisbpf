import re
from typing import List, Tuple
from .ast_nodes import (
    AndExpr,
    AtomicPredicate,
    Expr,
    NotExpr,
    PolicyRule,
    PrevExpr,
    SinceWithinExpr,
)


def parse_expr(raw: str) -> Expr:
    raw = raw.strip()
    if raw.startswith("!(") and raw.endswith(")"):
        return NotExpr(parse_expr(raw[2:-1]))
    if raw.startswith("PREV(") and raw.endswith(")"):
        return PrevExpr(parse_expr(raw[5:-1]))
    if raw.startswith("SINCE_WITHIN(") and raw.endswith(")"):
        inner = raw[len("SINCE_WITHIN(") : -1]
        sub_expr, win_str = inner.rsplit(",", 1)
        return SinceWithinExpr(parse_expr(sub_expr.strip()), int(win_str.strip()))

    # Split top-level && outside parentheses
    depth = 0
    for i in range(len(raw) - 1):
        if raw[i] == "(":
            depth += 1
        elif raw[i] == ")":
            depth -= 1
        elif depth == 0 and raw[i : i + 2] == "&&":
            return AndExpr(parse_expr(raw[:i]), parse_expr(raw[i + 2 :]))

    m = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*(==|!=|<=|>=|<|>)\s*(\d+)$", raw)
    if not m:
        raise ValueError(f"Unsupported ptMTL expression syntax: {raw}")
    return AtomicPredicate(field=m.group(1), op=m.group(2), value=int(m.group(3)))  # type: ignore[arg-type]


def parse_policy_file(text: str) -> List[PolicyRule]:
    rules: List[PolicyRule] = []
    current_name = ""
    current_spec = ""
    current_action = "DROP"
    current_rationale = ""

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("RULE ") and line.endswith(":"):
            if current_name:
                rules.append(
                    PolicyRule(
                        name=current_name,
                        spec=parse_expr(current_spec),
                        action=current_action,  # type: ignore[arg-type]
                        rationale=current_rationale,
                    )
                )
            current_name = line[5:-1].strip()
            current_spec = ""
            current_action = "DROP"
            current_rationale = ""
        elif line.startswith("SPEC:"):
            current_spec = line[5:].strip()
        elif line.startswith("ACTION:"):
            current_action = line[7:].strip()
        elif line.startswith("RATIONALE:"):
            current_rationale = line[10:].strip().strip('"')

    if current_name:
        rules.append(
            PolicyRule(
                name=current_name,
                spec=parse_expr(current_spec),
                action=current_action,  # type: ignore[arg-type]
                rationale=current_rationale,
            )
        )
    return rules


def _emit_c_expr(
    expr: Expr,
    state_idx: int,
    helpers: List[str],
    counter: List[int],
) -> str:
    if isinstance(expr, AtomicPredicate):
        return f"(frame->{expr.field} {expr.op} {expr.value})"
    if isinstance(expr, NotExpr):
        return f"(!({_emit_c_expr(expr.operand, state_idx, helpers, counter)}))"
    if isinstance(expr, AndExpr):
        left_c = _emit_c_expr(expr.left, state_idx, helpers, counter)
        right_c = _emit_c_expr(expr.right, state_idx, helpers, counter)
        return f"({left_c} && {right_c})"
    if isinstance(expr, PrevExpr):
        slot = counter[0]
        counter[0] += 1
        sub_c = _emit_c_expr(expr.operand, state_idx, helpers, counter)
        helpers.append(
            f"    __u8 prev_val_{slot} = state->prev_flags[{slot}];\n"
            f"    state->prev_flags[{slot}] = ({sub_c}) ? 1 : 0;"
        )
        return f"(prev_val_{slot} == 1)"
    if isinstance(expr, SinceWithinExpr):
        slot = counter[0]
        counter[0] += 1
        sub_c = _emit_c_expr(expr.operand, state_idx, helpers, counter)
        helpers.append(
            f"    __u64 last_ts_{slot} = state->last_match_ts[{slot}];\n"
            f"    __u8 within_{slot} = (last_ts_{slot} > 0 && "
            f"frame->ts_ns >= last_ts_{slot} && "
            f"(frame->ts_ns - last_ts_{slot}) <= {expr.window_ns}ULL) ? 1 : 0;\n"
            f"    if ({sub_c}) {{ state->last_match_ts[{slot}] = frame->ts_ns; }}"
        )
        return f"(within_{slot} == 1)"
    raise TypeError(f"Unhandled AST node: {expr}")


def generate_bpf_artifacts(rules: List[PolicyRule]) -> Tuple[str, str]:
    header = """#ifndef AEGIS_POLICY_H
#define AEGIS_POLICY_H

#include <linux/types.h>

#define AEGIS_VERDICT_ALLOW           0
#define AEGIS_VERDICT_DROP            1
#define AEGIS_VERDICT_SHADOW_REDIRECT 2
#define AEGIS_MAX_SLOTS               16

struct flight_cmd_frame {
    __u64 ts_ns;
    __u32 cmd_id;
    __u32 mode;
    __u32 thrust_ms;
    __u32 seq_num;
};

struct monitor_state {
    __u8  prev_flags[AEGIS_MAX_SLOTS];
    __u64 last_match_ts[AEGIS_MAX_SLOTS];
    __u64 total_frames;
    __u64 dropped_frames;
    __u64 redirected_frames;
};

struct audit_event {
    __u64 ts_ns;
    __u32 rule_id;
    __u32 verdict;
    __u32 cmd_id;
    __u32 mode;
};

#endif /* AEGIS_POLICY_H */
"""

    helpers: List[str] = []
    counter = [0]
    rule_blocks: List[str] = []

    action_map = {
        "ALLOW": "AEGIS_VERDICT_ALLOW",
        "DROP": "AEGIS_VERDICT_DROP",
        "SHADOW_REDIRECT": "AEGIS_VERDICT_SHADOW_REDIRECT",
    }

    for idx, rule in enumerate(rules, start=1):
        c_cond = _emit_c_expr(rule.spec, idx, helpers, counter)
        verdict_macro = action_map[rule.action]
        stat_inc = (
            "state->dropped_frames++;"
            if rule.action == "DROP"
            else "state->redirected_frames++;"
        )
        rule_blocks.append(
            f"    /* Rule {idx}: {rule.name} - {rule.rationale} */\n"
            f"    if (!({c_cond})) {{\n"
            f"        {stat_inc}\n"
            f"        emit_audit(frame, {idx}, {verdict_macro});\n"
            f"        return {verdict_macro};\n"
            f"    }}"
        )

    helper_code = "\n".join(helpers)
    rules_code = "\n\n".join(rule_blocks)

    bpf_c = f"""// SPDX-License-Identifier: Apache-2.0
// Auto-generated by AegisBPF Compiler (NFM 2027 Artifact)

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "aegis_policy.h"

struct {{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct monitor_state);
}} monitor_state_map SEC(".maps");

struct {{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
}} audit_ringbuf SEC(".maps");

static __always_inline void emit_audit(
    const struct flight_cmd_frame *frame,
    __u32 rule_id,
    __u32 verdict
) {{
    struct audit_event *evt = bpf_ringbuf_reserve(&audit_ringbuf, sizeof(*evt), 0);
    if (!evt) {{
        return;
    }}
    evt->ts_ns = frame->ts_ns;
    evt->rule_id = rule_id;
    evt->verdict = verdict;
    evt->cmd_id = frame->cmd_id;
    evt->mode = frame->mode;
    bpf_ringbuf_submit(evt, 0);
}}

static __always_inline __u32 evaluate_frame(
    struct monitor_state *state,
    const struct flight_cmd_frame *frame
) {{
    state->total_frames++;

{helper_code}

{rules_code}

    return AEGIS_VERDICT_ALLOW;
}}

SEC("sk_msg")
int aegis_flight_bus_guard(struct sk_msg_md *msg) {{
    __u32 key = 0;
    struct monitor_state *state = bpf_map_lookup_elem(&monitor_state_map, &key);
    if (!state) {{
        return SK_DROP;
    }}

    void *data = (void *)(long)msg->data;
    void *data_end = (void *)(long)msg->data_end;
    struct flight_cmd_frame *frame = data;

    if ((void *)(frame + 1) > data_end) {{
        return SK_DROP;
    }}

    __u32 verdict = evaluate_frame(state, frame);
    if (verdict == AEGIS_VERDICT_DROP) {{
        return SK_DROP;
    }}
    if (verdict == AEGIS_VERDICT_SHADOW_REDIRECT) {{
        /* Redirect message stream to isolated shadow-containment socket map */
        return SK_DROP;
    }}
    return SK_PASS;
}}

char LICENSE[] SEC("license") = "Apache-2.0";
"""
    return header, bpf_c
