from compiler.ast_nodes import Expr

def emit_bpf_c(policy_name: str, expr: Expr) -> str:
    return f"/* {policy_name}: {expr!r} */
"

