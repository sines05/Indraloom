"""Bounded abstract interpretation (intervals, signs, nullability, constants, typestate) over CFG."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, replace
import math

from .flow import CFG, build_cfg, find_sccs


@dataclass(frozen=True)
class Interval:
    """Closed integer interval [lo, hi] where None represents infinity."""

    lo: int | None = None
    hi: int | None = None
    is_bottom: bool = False

    @classmethod
    def bottom(cls) -> Interval:
        return cls(is_bottom=True)

    @classmethod
    def top(cls) -> Interval:
        return cls(None, None, False)

    @classmethod
    def const(cls, val: int) -> Interval:
        return cls(val, val, False)

    def join(self, other: Interval) -> Interval:
        if self.is_bottom:
            return other
        if other.is_bottom:
            return self
        lo = None if (self.lo is None or other.lo is None) else min(self.lo, other.lo)
        hi = None if (self.hi is None or other.hi is None) else max(self.hi, other.hi)
        return Interval(lo, hi, False)

    def widen(self, next_val: Interval) -> Interval:
        if self.is_bottom:
            return next_val
        if next_val.is_bottom:
            return self
        lo = None if (self.lo is None or next_val.lo is None or next_val.lo < self.lo) else self.lo
        hi = None if (self.hi is None or next_val.hi is None or next_val.hi > self.hi) else self.hi
        return Interval(lo, hi, False)

    def meet(self, other: Interval) -> Interval:
        if self.is_bottom or other.is_bottom:
            return Interval.bottom()
        lo = other.lo if self.lo is None else (self.lo if other.lo is None else max(self.lo, other.lo))
        hi = other.hi if self.hi is None else (self.hi if other.hi is None else min(self.hi, other.hi))
        if lo is not None and hi is not None and lo > hi:
            return Interval.bottom()
        return Interval(lo, hi, False)

    def add(self, other: Interval) -> Interval:
        if self.is_bottom or other.is_bottom:
            return Interval.bottom()
        lo = None if (self.lo is None or other.lo is None) else self.lo + other.lo
        hi = None if (self.hi is None or other.hi is None) else self.hi + other.hi
        return Interval(lo, hi, False)

    def neg(self) -> Interval:
        if self.is_bottom:
            return Interval.bottom()
        lo = None if self.hi is None else -self.hi
        hi = None if self.lo is None else -self.lo
        return Interval(lo, hi, False)

    def sub(self, other: Interval) -> Interval:
        return self.add(other.neg())

    def sign(self) -> str:
        if self.is_bottom:
            return "bottom"
        if self.lo is not None and self.hi is not None and self.lo == 0 and self.hi == 0:
            return "zero"
        if self.lo is not None and self.lo > 0:
            return "pos"
        if self.lo is not None and self.lo >= 0:
            return "nonneg"
        if self.hi is not None and self.hi < 0:
            return "neg"
        if self.hi is not None and self.hi <= 0:
            return "nonpos"
        return "top"

    def contains(self, x: int) -> bool:
        if self.is_bottom:
            return False
        if self.lo is not None and x < self.lo:
            return False
        if self.hi is not None and x > self.hi:
            return False
        return True


def _join_nullable(a: str, b: str) -> str:
    if a == "bottom":
        return b
    if b == "bottom":
        return a
    return a if a == b else "maybe_null"


def _join_typestate(a: str, b: str) -> str:
    if a == "bottom":
        return b
    if b == "bottom":
        return a
    if a == b:
        return a
    if {a, b}.issubset({"ACQUIRED", "RELEASED", "MAYBE_RELEASED"}):
        return "MAYBE_RELEASED"
    return "TOP"


@dataclass(frozen=True)
class AbsVal:
    """Combined abstract state per variable."""

    interval: Interval = Interval.top()
    nullable: str = "maybe_null"  # bottom | null | nonnull | maybe_null
    const_known: bool = False
    const_val: object = None
    typestate: str = "TOP"  # bottom | UNINIT | ACQUIRED | RELEASED | MAYBE_RELEASED | TOP
    resource_id: int | None = None

    @classmethod
    def bottom(cls) -> AbsVal:
        return cls(Interval.bottom(), "bottom", False, None, "bottom", None)

    @classmethod
    def top(cls) -> AbsVal:
        return cls(Interval.top(), "maybe_null", False, None, "TOP", None)

    def join(self, other: AbsVal) -> AbsVal:
        if self.nullable == "bottom":
            return other
        if other.nullable == "bottom":
            return self
        same_const = (
            self.const_known
            and other.const_known
            and type(self.const_val) is type(other.const_val)
            and self.const_val == other.const_val
        )
        same_rid = (
            self.resource_id
            if (self.resource_id is not None and self.resource_id == other.resource_id)
            else None
        )
        return AbsVal(
            interval=self.interval.join(other.interval),
            nullable=_join_nullable(self.nullable, other.nullable),
            const_known=same_const,
            const_val=self.const_val if same_const else None,
            typestate=_join_typestate(self.typestate, other.typestate),
            resource_id=same_rid,
        )

    def widen(self, other: AbsVal) -> AbsVal:
        if self.nullable == "bottom":
            return other
        same_const = (
            self.const_known
            and other.const_known
            and type(self.const_val) is type(other.const_val)
            and self.const_val == other.const_val
        )
        same_rid = (
            self.resource_id
            if (self.resource_id is not None and self.resource_id == other.resource_id)
            else None
        )
        return AbsVal(
            interval=self.interval.widen(other.interval),
            nullable=_join_nullable(self.nullable, other.nullable),
            const_known=same_const,
            const_val=self.const_val if same_const else None,
            typestate=_join_typestate(self.typestate, other.typestate),
            resource_id=same_rid,
        )


def _join_env(a: dict[str, AbsVal], b: dict[str, AbsVal]) -> dict[str, AbsVal]:
    keys = set(a) | set(b)
    return {k: a.get(k, AbsVal.top()).join(b.get(k, AbsVal.top())) for k in keys}


def _widen_env(a: dict[str, AbsVal], b: dict[str, AbsVal]) -> dict[str, AbsVal]:
    keys = set(a) | set(b)
    return {k: a.get(k, AbsVal.bottom()).widen(b.get(k, AbsVal.top())) for k in keys}


def _eval_expr(
    expr: ast.AST,
    env: dict[str, AbsVal],
    unknowns: list[dict],
    resource_counter: list[int] | None = None,
) -> AbsVal:
    if isinstance(expr, ast.Constant):
        v = expr.value
        if v is None:
            return AbsVal(Interval.bottom(), "null", True, None, "UNINIT")
        if type(v) is int:
            return AbsVal(Interval.const(v), "nonnull", True, v, "UNINIT")
        if isinstance(v, float) and math.isfinite(v):
            unknowns.append(
                {
                    "kind": "float_top",
                    "line": getattr(expr, "lineno", None),
                    "reason": "Float constant approximated as TOP",
                }
            )
            return AbsVal(Interval.top(), "nonnull", False, None, "TOP")
        return AbsVal(Interval.top(), "nonnull", True, v, "TOP")

    if isinstance(expr, ast.Name):
        return env.get(expr.id, AbsVal.top())

    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
        inner = _eval_expr(expr.operand, env, unknowns, resource_counter)
        cval = (-inner.const_val) if (inner.const_known and type(inner.const_val) is int) else None
        return AbsVal(inner.interval.neg(), inner.nullable, cval is not None, cval, "TOP")

    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Sub)):
        left = _eval_expr(expr.left, env, unknowns, resource_counter)
        right = _eval_expr(expr.right, env, unknowns, resource_counter)
        iv = (
            left.interval.add(right.interval)
            if isinstance(expr.op, ast.Add)
            else left.interval.sub(right.interval)
        )
        return AbsVal(iv, "nonnull", False, None, "TOP")

    if isinstance(expr, ast.Call):
        fname = ast.unparse(expr.func)
        if fname.endswith(("acquire", "open_resource", "open")):
            rid = None
            if resource_counter is not None:
                resource_counter[0] += 1
                rid = resource_counter[0]
            return AbsVal(Interval.top(), "nonnull", False, None, "ACQUIRED", rid)
        if fname in {"getattr", "eval", "exec", "__import__"}:
            unknowns.append(
                {"kind": "reflection_top", "line": getattr(expr, "lineno", None), "reason": fname}
            )
            return AbsVal.top()
        unknowns.append({"kind": "call_top", "line": getattr(expr, "lineno", None), "reason": fname[:80]})
        return AbsVal.top()

    if isinstance(expr, (ast.Tuple, ast.List)):
        for elt in expr.elts:
            _eval_expr(elt, env, unknowns, resource_counter)
        return AbsVal(Interval.top(), "nonnull", False, None, "TOP")

    unknowns.append(
        {"kind": "expr_top", "line": getattr(expr, "lineno", None), "reason": ast.unparse(expr)[:80]}
    )
    return AbsVal.top()


def _eval_rhs_tree(
    expr: ast.AST,
    env: dict[str, AbsVal],
    unknowns: list[dict],
    resource_counter: list[int] | None = None,
) -> AbsVal | tuple:
    if isinstance(expr, (ast.Tuple, ast.List)) and not any(isinstance(elt, ast.Starred) for elt in expr.elts):
        return tuple(_eval_rhs_tree(elt, env, unknowns, resource_counter) for elt in expr.elts)
    return _eval_expr(expr, env, unknowns, resource_counter)


def _collapse_rhs_val(rhs: AbsVal | tuple) -> AbsVal:
    if isinstance(rhs, AbsVal):
        return rhs
    return AbsVal(Interval.top(), "nonnull", False, None, "TOP")


def _invalidate_target(
    tgt: ast.AST,
    state: dict[str, AbsVal],
    unknowns: list[dict],
    line: int | None,
    *,
    reason_kind: str = "unpack_top",
) -> None:
    if isinstance(tgt, ast.Name):
        state[tgt.id] = AbsVal.top()
        return
    if isinstance(tgt, ast.Starred):
        _invalidate_target(tgt.value, state, unknowns, line, reason_kind=reason_kind)
        return
    if isinstance(tgt, (ast.Tuple, ast.List)):
        unknowns.append({"kind": reason_kind, "target": ast.unparse(tgt), "line": line})
        for elt in tgt.elts:
            _invalidate_target(elt, state, unknowns, line, reason_kind=reason_kind)
        return
    unknowns.append({"kind": "complex_assign_target", "target": ast.unparse(tgt), "line": line})


def _bind_target(
    tgt: ast.AST,
    rhs: AbsVal | tuple,
    state: dict[str, AbsVal],
    unknowns: list[dict],
    line: int | None,
) -> None:
    if isinstance(tgt, ast.Name):
        state[tgt.id] = _collapse_rhs_val(rhs)
        return
    if isinstance(tgt, (ast.Tuple, ast.List)):
        starred_indices = [i for i, e in enumerate(tgt.elts) if isinstance(e, ast.Starred)]
        if isinstance(rhs, tuple) and not starred_indices and len(tgt.elts) == len(rhs):
            for sub_tgt, sub_rhs in zip(tgt.elts, rhs):
                _bind_target(sub_tgt, sub_rhs, state, unknowns, line)
            return
        if isinstance(rhs, tuple) and len(starred_indices) == 1 and len(rhs) >= len(tgt.elts) - 1:
            s_idx = starred_indices[0]
            tail_count = len(tgt.elts) - 1 - s_idx
            for i in range(s_idx):
                _bind_target(tgt.elts[i], rhs[i], state, unknowns, line)
            starred_tgt = tgt.elts[s_idx]
            assert isinstance(starred_tgt, ast.Starred)
            _invalidate_target(starred_tgt.value, state, unknowns, line, reason_kind="starred_unpack_top")
            if tail_count > 0:
                for offset, sub_tgt in enumerate(tgt.elts[s_idx + 1 :]):
                    _bind_target(sub_tgt, rhs[len(rhs) - tail_count + offset], state, unknowns, line)
            return
        _invalidate_target(tgt, state, unknowns, line, reason_kind="unpack_top")
        return
    if isinstance(tgt, ast.Starred):
        _invalidate_target(tgt.value, state, unknowns, line, reason_kind="starred_unpack_top")
        return
    unknowns.append({"kind": "complex_assign_target", "target": ast.unparse(tgt), "line": line})


def _flip_op(op: ast.cmpop) -> ast.cmpop | None:
    mapping = {
        ast.Lt: ast.Gt,
        ast.LtE: ast.GtE,
        ast.Gt: ast.Lt,
        ast.GtE: ast.LtE,
        ast.Eq: ast.Eq,
        ast.NotEq: ast.NotEq,
    }
    cls = mapping.get(type(op))
    return cls() if cls is not None else None


def _negate_op(op: ast.cmpop) -> ast.cmpop | None:
    mapping = {
        ast.Lt: ast.GtE,
        ast.LtE: ast.Gt,
        ast.Gt: ast.LtE,
        ast.GtE: ast.Lt,
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.Is: ast.IsNot,
        ast.IsNot: ast.Is,
    }
    cls = mapping.get(type(op))
    return cls() if cls is not None else None


def _apply_cmp(var: str, op: ast.cmpop, c: int, env: dict[str, AbsVal]) -> dict[str, AbsVal]:
    out = dict(env)
    cur = out.get(var, AbsVal.top())
    if isinstance(op, ast.Lt):
        constraint = Interval(None, c - 1)
    elif isinstance(op, ast.LtE):
        constraint = Interval(None, c)
    elif isinstance(op, ast.Gt):
        constraint = Interval(c + 1, None)
    elif isinstance(op, ast.GtE):
        constraint = Interval(c, None)
    elif isinstance(op, ast.Eq):
        constraint = Interval.const(c)
    else:
        return out
    out[var] = replace(cur, interval=cur.interval.meet(constraint), nullable="nonnull")
    return out


def _refine_env(env: dict[str, AbsVal], expr: ast.AST, truth: bool) -> dict[str, AbsVal]:
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return _refine_env(env, expr.operand, not truth)
    if not isinstance(expr, ast.Compare) or len(expr.ops) != 1 or len(expr.comparators) != 1:
        return env
    left, op, right = expr.left, expr.ops[0], expr.comparators[0]
    if not truth:
        op = _negate_op(op)
        if op is None:
            return env

    if (
        isinstance(op, (ast.Is, ast.IsNot))
        and isinstance(left, ast.Name)
        and isinstance(right, ast.Constant)
        and right.value is None
    ):
        out = dict(env)
        cur = out.get(left.id, AbsVal.top())
        out[left.id] = replace(cur, nullable="null" if isinstance(op, ast.Is) else "nonnull")
        return out

    if isinstance(left, ast.Name) and isinstance(right, ast.Constant) and type(right.value) is int:
        return _apply_cmp(left.id, op, right.value, env)
    if isinstance(right, ast.Name) and isinstance(left, ast.Constant) and type(left.value) is int:
        flipped = _flip_op(op)
        return _apply_cmp(right.id, flipped, left.value, env) if flipped is not None else env
    return env


def interpret_function(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    initial_env: dict[str, AbsVal] | None = None,
    max_iterations: int = 200,
    widen_delay: int = 3,
) -> dict:
    """Run bounded worklist abstract interpretation on a single Python function CFG."""
    cfg: CFG = build_cfg(func)
    loop_blocks = {
        b
        for comp in find_sccs(cfg)
        if len(comp) > 1 or (len(comp) == 1 and any(e.dst == comp[0] and e.src == comp[0] for e in cfg.edges))
        for b in comp
    }
    init_state: dict[str, AbsVal] = {p: AbsVal.top() for p in cfg.params}
    if initial_env:
        init_state.update(initial_env)

    in_states: dict[int, dict[str, AbsVal]] = {cfg.entry: init_state}
    out_states: dict[int, dict[str, AbsVal]] = {}
    visits: dict[int, int] = {}
    findings: list[dict] = []
    unknowns: list[dict] = list(cfg.unknowns)
    resource_counter = [0]
    iterations = 0

    work = deque([cfg.entry])
    while work and iterations < max_iterations:
        iterations += 1
        bid = work.popleft()
        visits[bid] = visits.get(bid, 0) + 1
        state = dict(in_states.get(bid, {}))
        block = cfg.blocks[bid]

        # Skip final test expression statement? Keep non-expr statements & handle Calls inside Expr
        for idx, stmt in enumerate(block.stmts):
            if isinstance(stmt, ast.Assign):
                pre_state = dict(state)
                rhs_tree = _eval_rhs_tree(stmt.value, pre_state, unknowns, resource_counter)
                line = getattr(stmt, "lineno", None)
                for tgt in stmt.targets:
                    _bind_target(tgt, rhs_tree, state, unknowns, line)
            elif isinstance(stmt, ast.AnnAssign):
                line = getattr(stmt, "lineno", None)
                if stmt.value is not None:
                    pre_state = dict(state)
                    rhs_tree = _eval_rhs_tree(stmt.value, pre_state, unknowns, resource_counter)
                    _bind_target(stmt.target, rhs_tree, state, unknowns, line)
                elif isinstance(stmt.target, ast.Name) and stmt.target.id not in state:
                    state[stmt.target.id] = AbsVal.top()
            elif isinstance(stmt, ast.Delete):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        state.pop(tgt.id, None)
                    else:
                        _invalidate_target(
                            tgt,
                            state,
                            unknowns,
                            getattr(stmt, "lineno", None),
                            reason_kind="complex_delete_target",
                        )
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                lhs = state.get(stmt.target.id, AbsVal.top())
                rhs = _eval_expr(stmt.value, state, unknowns, resource_counter)
                if isinstance(stmt.op, ast.Add):
                    state[stmt.target.id] = AbsVal(
                        lhs.interval.add(rhs.interval), "nonnull", False, None, "TOP"
                    )
                elif isinstance(stmt.op, ast.Sub):
                    state[stmt.target.id] = AbsVal(
                        lhs.interval.sub(rhs.interval), "nonnull", False, None, "TOP"
                    )
                else:
                    state[stmt.target.id] = AbsVal.top()
            elif isinstance(stmt, ast.Return):
                ret_val = (
                    _eval_expr(stmt.value, state, unknowns, resource_counter)
                    if stmt.value is not None
                    else AbsVal(Interval.bottom(), "null", True, None, "UNINIT")
                )
                prev_ret = state.get("__return__")
                state["__return__"] = ret_val if prev_ret is None else prev_ret.join(ret_val)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if (
                    isinstance(call.func, ast.Attribute)
                    and call.func.attr in {"close", "release"}
                    and isinstance(call.func.value, ast.Name)
                ):
                    rvar = call.func.value.id
                    cur = state.get(rvar, AbsVal.top())
                    if cur.typestate in ("RELEASED", "MAYBE_RELEASED"):
                        findings.append(
                            {
                                "kind": "DOUBLE_RELEASE",
                                "variable": rvar,
                                "line": getattr(stmt, "lineno", None),
                            }
                        )
                    state[rvar] = replace(cur, typestate="RELEASED")
                    if cur.resource_id is not None:
                        for alias_var, alias_val in list(state.items()):
                            if alias_var != rvar and alias_val.resource_id == cur.resource_id:
                                state[alias_var] = replace(alias_val, typestate="RELEASED")
                else:
                    _eval_expr(stmt.value, state, unknowns, resource_counter)
            elif bid == cfg.entry and idx == len(block.stmts) - 1:
                # Could be a trailing branch test node stored directly in block.stmts
                pass

        out_states[bid] = state
        for edge in cfg.successors(bid):
            edge_state = dict(state)
            if edge.kind in ("true", "false") and block.stmts:
                last = block.stmts[-1]
                if isinstance(last, ast.AST):
                    edge_state = _refine_env(edge_state, last, edge.kind == "true")

            dst = edge.dst
            if dst not in in_states:
                in_states[dst] = edge_state
                work.append(dst)
            else:
                merged = _join_env(in_states[dst], edge_state)
                if merged != in_states[dst]:
                    if dst in loop_blocks and visits.get(dst, 0) >= widen_delay:
                        merged = _widen_env(in_states[dst], merged)
                    in_states[dst] = merged
                    if dst not in work:
                        work.append(dst)

    if iterations >= max_iterations and work:
        unknowns.append(
            {"kind": "budget_exhausted", "line": None, "reason": f"max_iterations={max_iterations}"}
        )

    # Inspect normal & exception exit states for un-released resources
    exit_env = in_states.get(cfg.normal_exit, {})
    for exit_kind, exit_bid in (("normal_exit", cfg.normal_exit), ("exc_exit", cfg.exc_exit)):
        st_map = in_states.get(exit_bid, {})
        for var, aval in sorted(st_map.items()):
            if var == "__return__":
                continue
            if aval.typestate in ("ACQUIRED", "MAYBE_RELEASED"):
                findings.append(
                    {"kind": "LEAK_POSSIBLE", "variable": var, "exit": exit_kind, "typestate": aval.typestate}
                )

    ret = exit_env.get("__return__", AbsVal.top())
    dedup_findings = []
    seen_f = set()
    for f in findings:
        key = tuple(sorted(f.items()))
        if key not in seen_f:
            seen_f.add(key)
            dedup_findings.append(f)

    return {
        "function": cfg.name,
        "return_interval": {
            "lo": ret.interval.lo,
            "hi": ret.interval.hi,
            "is_bottom": ret.interval.is_bottom,
            "sign": ret.interval.sign(),
        },
        "exit_vars": {
            k: {
                "interval": [v.interval.lo, v.interval.hi],
                "sign": v.interval.sign(),
                "nullable": v.nullable,
                "typestate": v.typestate,
            }
            for k, v in sorted(exit_env.items())
        },
        "findings": dedup_findings,
        "unknowns": unknowns,
        "iterations": iterations,
    }
