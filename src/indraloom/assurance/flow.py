"""Demand-driven function CFG, SCCs, dominators/postdominators, def-use, and minimal PDG slicing."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class CFGBlock:
    """Single basic block inside a function control-flow graph."""

    id: int
    label: str
    stmts: list[ast.AST] = field(default_factory=list)
    lineno: int | None = None


@dataclass(frozen=True)
class CFGEdge:
    """Directed typed edge between two CFG basic blocks."""

    src: int
    dst: int
    kind: str
    condition: str | None = None


@dataclass
class CFG:
    """Control-flow graph for a single Python function."""

    name: str
    entry: int
    normal_exit: int
    exc_exit: int
    blocks: dict[int, CFGBlock]
    edges: list[CFGEdge]
    params: list[str]
    truncated: bool = False
    unknowns: list[dict] = field(default_factory=list)

    def successors(self, block_id: int) -> list[CFGEdge]:
        return [e for e in self.edges if e.src == block_id]

    def predecessors(self, block_id: int) -> list[CFGEdge]:
        return [e for e in self.edges if e.dst == block_id]


class _CFGBuilder:
    def __init__(self, func: ast.FunctionDef | ast.AsyncFunctionDef, max_blocks: int):
        self.func = func
        self.max_blocks = max_blocks
        self.blocks: dict[int, CFGBlock] = {}
        self.edges: list[CFGEdge] = []
        self.unknowns: list[dict] = []
        self.truncated = False
        self._next_id = 0

        self.params = [a.arg for a in (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs)]
        if func.args.vararg:
            self.params.append(func.args.vararg.arg)
        if func.args.kwarg:
            self.params.append(func.args.kwarg.arg)

        self.entry = self._new_block("entry", getattr(func, "lineno", 1))
        self.normal_exit = self._new_block("exit_normal")
        self.exc_exit = self._new_block("exit_exception")

        self.loop_stack: list[tuple[int, int]] = []  # (continue_target, break_target)
        self.try_stack: list[tuple[int, list[int]]] = []  # (finally_entry_or_-1, handler_entries)

        if isinstance(func, ast.AsyncFunctionDef):
            self.unknowns.append(
                {
                    "kind": "async_interleaving",
                    "line": getattr(func, "lineno", 1),
                    "reason": "async function interleaving not modeled",
                }
            )

    def _new_block(self, label: str, lineno: int | None = None) -> int:
        if len(self.blocks) >= self.max_blocks:
            self.truncated = True
            self.unknowns.append(
                {"kind": "budget_truncated", "line": lineno, "reason": f"max_blocks={self.max_blocks}"}
            )
            return self.normal_exit
        bid = self._next_id
        self._next_id += 1
        self.blocks[bid] = CFGBlock(id=bid, label=label, lineno=lineno)
        return bid

    def _edge(self, src: int, dst: int, kind: str = "fallthrough", condition: str | None = None) -> None:
        if src == dst and kind == "fallthrough":
            return
        edge = CFGEdge(src=src, dst=dst, kind=kind, condition=condition)
        if edge not in self.edges:
            self.edges.append(edge)

    def _current_exc_target(self) -> int:
        if self.try_stack:
            fin, handlers = self.try_stack[-1]
            if handlers:
                return handlers[0]
            if fin >= 0:
                return fin
        return self.exc_exit

    def _route_return(self, src: int) -> None:
        target = self.normal_exit
        for fin, _ in reversed(self.try_stack):
            if fin >= 0:
                target = fin
                break
        self._edge(src, target, "return")

    def _inspect_unknowns(self, stmt: ast.AST) -> None:
        for node in ast.walk(stmt):
            if isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom)):
                self.unknowns.append(
                    {
                        "kind": "async_interleaving",
                        "line": getattr(node, "lineno", None),
                        "reason": ast.unparse(node)[:80],
                    }
                )
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and (
                    node.func.id in {"getattr", "eval", "exec", "__import__"} or node.func.id in self.params
                ):
                    self.unknowns.append(
                        {
                            "kind": "dynamic_dispatch",
                            "line": getattr(node, "lineno", None),
                            "reason": ast.unparse(node)[:80],
                        }
                    )
                elif not isinstance(node.func, (ast.Name, ast.Attribute)):
                    self.unknowns.append(
                        {
                            "kind": "dynamic_dispatch",
                            "line": getattr(node, "lineno", None),
                            "reason": ast.unparse(node)[:80],
                        }
                    )

    def build_seq(self, stmts: list[ast.AST], cur: int) -> int | None:
        for stmt in stmts:
            if cur is None or self.truncated:
                break
            cur = self.build_stmt(stmt, cur)
        return cur

    def build_stmt(self, stmt: ast.AST, cur: int) -> int | None:
        if self.truncated:
            return None
        line = getattr(stmt, "lineno", None)
        if isinstance(stmt, ast.If):
            cond = ast.unparse(stmt.test)[:100]
            self.blocks[cur].stmts.append(stmt.test)
            self._inspect_unknowns(stmt.test)
            then_entry = self._new_block("if_then", line)
            join = self._new_block("if_join", line)
            self._edge(cur, then_entry, "true", cond)
            then_out = self.build_seq(stmt.body, then_entry)
            if then_out is not None:
                self._edge(then_out, join, "fallthrough")
            if stmt.orelse:
                else_entry = self._new_block("if_else", getattr(stmt.orelse[0], "lineno", line))
                self._edge(cur, else_entry, "false", f"not ({cond})")
                else_out = self.build_seq(stmt.orelse, else_entry)
                if else_out is not None:
                    self._edge(else_out, join, "fallthrough")
            else:
                self._edge(cur, join, "false", f"not ({cond})")
            return join

        if isinstance(stmt, (ast.For, ast.While)):
            hdr = self._new_block("loop_hdr", line)
            self._edge(cur, hdr, "fallthrough")
            cond = ast.unparse(stmt.test if isinstance(stmt, ast.While) else stmt.iter)[:100]
            if isinstance(stmt, ast.While):
                self.blocks[hdr].stmts.append(stmt.test)
            else:
                self.blocks[hdr].stmts.append(
                    ast.Assign(targets=[stmt.target], value=stmt.iter, lineno=stmt.lineno)
                )
            body_entry = self._new_block("loop_body", line)
            after = self._new_block("loop_after", line)
            self._edge(hdr, body_entry, "true", cond)
            if stmt.orelse:
                orelse_entry = self._new_block("loop_else", line)
                self._edge(hdr, orelse_entry, "false", f"not ({cond})")
                orelse_out = self.build_seq(stmt.orelse, orelse_entry)
                if orelse_out is not None:
                    self._edge(orelse_out, after, "fallthrough")
            else:
                self._edge(hdr, after, "false", f"not ({cond})")
            self.loop_stack.append((hdr, after))
            body_out = self.build_seq(stmt.body, body_entry)
            self.loop_stack.pop()
            if body_out is not None:
                self._edge(body_out, hdr, "loop_back")
            return after

        if isinstance(stmt, ast.Break):
            self.blocks[cur].stmts.append(stmt)
            if self.loop_stack:
                self._edge(cur, self.loop_stack[-1][1], "break")
            return None

        if isinstance(stmt, ast.Continue):
            self.blocks[cur].stmts.append(stmt)
            if self.loop_stack:
                self._edge(cur, self.loop_stack[-1][0], "continue")
            return None

        if isinstance(stmt, ast.Return):
            self.blocks[cur].stmts.append(stmt)
            self._inspect_unknowns(stmt)
            self._route_return(cur)
            return None

        if isinstance(stmt, ast.Raise):
            self.blocks[cur].stmts.append(stmt)
            self._inspect_unknowns(stmt)
            in_handler = False
            if self.try_stack:
                fin, handlers = self.try_stack[-1]
                # If raising inside an except handler (handlers empty on inner marker) -> reraise
                in_handler = not handlers
            if in_handler:
                fin_target = self.try_stack[-1][0] if self.try_stack[-1][0] >= 0 else self.exc_exit
                self._edge(cur, fin_target, "reraise")
            else:
                self._edge(cur, self._current_exc_target(), "exception")
            return None

        if isinstance(stmt, ast.Try):
            fin_entry = self._new_block("finally_entry", line) if stmt.finalbody else -1
            handler_entries = [self._new_block(f"except_{i}", h.lineno) for i, h in enumerate(stmt.handlers)]
            after = self._new_block("try_after", line)

            self.try_stack.append((fin_entry, handler_entries))
            try_entry = self._new_block("try_body", line)
            self._edge(cur, try_entry, "fallthrough")
            try_out = self.build_seq(stmt.body, try_entry)
            self.try_stack.pop()

            # Normal completion -> optional else -> normal post-try
            norm_out = try_out
            if norm_out is not None and stmt.orelse:
                else_entry = self._new_block("try_else", stmt.orelse[0].lineno)
                self._edge(norm_out, else_entry, "fallthrough")
                norm_out = self.build_seq(stmt.orelse, else_entry)

            # Every block created inside try_body can transition via exception edge to handlers (or finally)
            for h_idx, (h, h_entry) in enumerate(zip(stmt.handlers, handler_entries)):
                exc_cond = ast.unparse(h.type) if h.type else "BaseException"
                self._edge(try_entry, h_entry, "exception", exc_cond)
                if h.name:
                    self.blocks[h_entry].stmts.append(ast.Name(id=h.name, ctx=ast.Store(), lineno=h.lineno))
                self.try_stack.append((fin_entry, []))
                h_out = self.build_seq(h.body, h_entry)
                self.try_stack.pop()
                if h_out is not None:
                    self._edge(
                        h_out,
                        fin_entry if fin_entry >= 0 else after,
                        "finally" if fin_entry >= 0 else "fallthrough",
                    )

            if norm_out is not None:
                self._edge(
                    norm_out,
                    fin_entry if fin_entry >= 0 else after,
                    "finally" if fin_entry >= 0 else "fallthrough",
                )

            if fin_entry >= 0:
                if not handler_entries:
                    self._edge(try_entry, fin_entry, "exception", "unhandled")
                fin_out = self.build_seq(stmt.finalbody, fin_entry)
                if fin_out is not None:
                    self._edge(fin_out, after, "fallthrough")
                    self._edge(fin_out, self.exc_exit, "reraise", "if_exception")
            return after

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            self.unknowns.append(
                {
                    "kind": "context_manager",
                    "line": line,
                    "reason": ast.unparse(stmt.items[0].context_expr)[:80],
                }
            )
            self.blocks[cur].stmts.append(stmt.items[0].context_expr)
            if stmt.items[0].optional_vars:
                self.blocks[cur].stmts.append(
                    ast.Assign(
                        targets=[stmt.items[0].optional_vars],
                        value=stmt.items[0].context_expr,
                        lineno=stmt.lineno,
                    )
                )
            body_entry = self._new_block("with_body", line)
            self._edge(cur, body_entry, "fallthrough")
            out = self.build_seq(stmt.body, body_entry)
            return out

        self.blocks[cur].stmts.append(stmt)
        self._inspect_unknowns(stmt)
        if self.try_stack:
            _, handlers = self.try_stack[-1]
            for h_entry in handlers:
                self._edge(cur, h_entry, "exception")
        return cur


def build_cfg(func: ast.FunctionDef | ast.AsyncFunctionDef, *, max_blocks: int = 500) -> CFG:
    """Build a control-flow graph for a single Python function."""
    builder = _CFGBuilder(func, max_blocks=max_blocks)
    end_block = builder.build_seq(list(func.body), builder.entry)
    if end_block is not None and not builder.truncated:
        builder._edge(end_block, builder.normal_exit, "return")
    return CFG(
        name=func.name,
        entry=builder.entry,
        normal_exit=builder.normal_exit,
        exc_exit=builder.exc_exit,
        blocks=builder.blocks,
        edges=builder.edges,
        params=builder.params,
        truncated=builder.truncated,
        unknowns=builder.unknowns,
    )


def find_sccs(cfg: CFG) -> list[list[int]]:
    """Tarjan strongly connected components over CFG blocks."""
    index = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    stack: list[int] = []
    on_stack: set[int] = set()
    sccs: list[list[int]] = []

    adj: dict[int, list[int]] = {b: [] for b in cfg.blocks}
    for e in cfg.edges:
        if e.src in adj and e.dst in adj:
            adj[e.src].append(e.dst)

    def strongconnect(v: int) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in adj[v]:
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(sorted(comp))

    for node in sorted(cfg.blocks):
        if node not in indices:
            strongconnect(node)
    return sccs


def compute_dominators(cfg: CFG) -> dict[int, set[int]]:
    """Compute dominator sets for reachable blocks from cfg.entry."""
    reachable: set[int] = set()
    q = deque([cfg.entry])
    while q:
        cur = q.popleft()
        if cur in reachable:
            continue
        reachable.add(cur)
        for e in cfg.successors(cur):
            if e.dst not in reachable:
                q.append(e.dst)

    preds: dict[int, list[int]] = {b: [] for b in reachable}
    for e in cfg.edges:
        if e.src in reachable and e.dst in reachable:
            preds[e.dst].append(e.src)

    dom = {b: (set(reachable) if b != cfg.entry else {cfg.entry}) for b in reachable}
    changed = True
    while changed:
        changed = False
        for b in sorted(reachable):
            if b == cfg.entry or not preds[b]:
                continue
            new_dom = set.intersection(*(dom[p] for p in preds[b])) | {b}
            if new_dom != dom[b]:
                dom[b] = new_dom
                changed = True
    return dom


def compute_postdominators(cfg: CFG) -> dict[int, set[int]]:
    """Compute postdominator sets relative to normal_exit (or unified exits)."""
    all_nodes = set(cfg.blocks)
    succs: dict[int, list[int]] = {b: [] for b in all_nodes}
    for e in cfg.edges:
        if e.src in all_nodes and e.dst in all_nodes:
            succs[e.src].append(e.dst)

    # Reverse reachability from exit nodes
    exits = {cfg.normal_exit, cfg.exc_exit} & all_nodes
    pdom = {b: (set(all_nodes) if b not in exits else {b}) for b in all_nodes}
    changed = True
    while changed:
        changed = False
        for b in sorted(all_nodes):
            if b in exits or not succs[b]:
                continue
            new_pdom = set.intersection(*(pdom[s] for s in succs[b])) | {b}
            if new_pdom != pdom[b]:
                pdom[b] = new_pdom
                changed = True
    return pdom


def _extract_defs_uses(stmts: list[ast.AST]) -> tuple[set[str], set[str]]:
    defs: set[str] = set()
    uses: set[str] = set()
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Store):
                    defs.add(node.id)
                elif isinstance(node.ctx, ast.Load):
                    uses.add(node.id)
    return defs, uses


def compute_def_use(cfg: CFG) -> dict:
    """Compute per-block defs/uses and reaching-definition chains across the CFG."""
    block_defs: dict[int, set[str]] = {}
    block_uses: dict[int, set[str]] = {}
    for bid, block in cfg.blocks.items():
        d, u = _extract_defs_uses(block.stmts)
        if bid == cfg.entry:
            d |= set(cfg.params)
        block_defs[bid] = d
        block_uses[bid] = u

    preds: dict[int, list[int]] = {b: [] for b in cfg.blocks}
    for e in cfg.edges:
        if e.src in preds and e.dst in preds:
            preds[e.dst].append(e.src)

    # Reaching definitions: map var -> set of defining block IDs
    reach_in: dict[int, dict[str, set[int]]] = {b: {} for b in cfg.blocks}
    reach_out: dict[int, dict[str, set[int]]] = {b: {} for b in cfg.blocks}
    changed = True
    while changed:
        changed = False
        for b in sorted(cfg.blocks):
            in_map: dict[str, set[int]] = {}
            for p in preds[b]:
                for var, srcs in reach_out[p].items():
                    in_map.setdefault(var, set()).update(srcs)
            out_map = {k: set(v) for k, v in in_map.items()}
            for var in block_defs[b]:
                out_map[var] = {b}
            if in_map != reach_in[b] or out_map != reach_out[b]:
                reach_in[b] = in_map
                reach_out[b] = out_map
                changed = True

    chains: dict[int, dict[str, list[int]]] = {}
    for b, uses in block_uses.items():
        chains[b] = {}
        for u in sorted(uses):
            if u in reach_in[b]:
                chains[b][u] = sorted(reach_in[b][u])
    return {
        "defs": {b: sorted(v) for b, v in block_defs.items()},
        "uses": {b: sorted(v) for b, v in block_uses.items()},
        "reaching_chains": chains,
    }


def explain_paths(
    cfg: CFG, target_block: int, *, max_paths: int = 8, max_depth: int = 24
) -> list[list[dict]]:
    """Return bounded simple paths from cfg.entry to target_block with edge labels."""
    paths: list[list[dict]] = []

    def dfs(cur: int, trail: list[dict], visited: set[int]) -> None:
        if len(paths) >= max_paths or len(trail) >= max_depth:
            return
        if cur == target_block:
            paths.append(list(trail))
            return
        for edge in cfg.successors(cur):
            if edge.dst in visited and edge.kind != "loop_back":
                continue
            if len([step for step in trail if step["dst"] == edge.dst]) >= 1 and edge.kind == "loop_back":
                continue
            visited.add(edge.dst)
            trail.append(
                {
                    "src": edge.src,
                    "dst": edge.dst,
                    "kind": edge.kind,
                    "condition": edge.condition,
                    "label": cfg.blocks[edge.dst].label,
                }
            )
            dfs(edge.dst, trail, visited)
            trail.pop()
            visited.discard(edge.dst)

    dfs(cfg.entry, [], {cfg.entry})
    return paths


_PURE_BUILTINS = frozenset(
    {
        "abs",
        "all",
        "any",
        "bool",
        "dict",
        "enumerate",
        "float",
        "frozenset",
        "int",
        "isinstance",
        "issubclass",
        "len",
        "list",
        "max",
        "min",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "slice",
        "sorted",
        "str",
        "sum",
        "tuple",
        "type",
        "zip",
    }
)


def slice_side_effects(cfg: CFG, target_pred: Callable[[ast.AST], bool] | None = None) -> dict:
    """Compute backward PDG-style slice around side-effect blocks and explain reachability."""

    def _default_effect(node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                name = ast.unparse(sub.func)
                if any(
                    tok in name
                    for tok in (
                        "save",
                        "post",
                        "put",
                        "patch",
                        "delete",
                        "remove",
                        "unlink",
                        "send",
                        "execute",
                        "commit",
                        "write",
                        "close",
                    )
                ):
                    return True
        return False

    pred = target_pred or _default_effect
    effect_blocks = [bid for bid, blk in sorted(cfg.blocks.items()) if any(pred(stmt) for stmt in blk.stmts)]
    shadowed_names: set[str] = set(cfg.params)
    for blk in cfg.blocks.values():
        for stmt in blk.stmts:
            defs, _ = _extract_defs_uses([stmt])
            shadowed_names.update(defs)
    unclassified_calls: list[dict] = []
    for bid, blk in sorted(cfg.blocks.items()):
        for stmt in blk.stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    cname = ast.unparse(sub.func)
                    has_callback = (
                        cname in {"sorted", "min", "max"} and any(kw.arg == "key" for kw in sub.keywords)
                    ) or (cname in {"map", "filter"} and bool(sub.args))
                    if not pred(sub) and (
                        cname not in _PURE_BUILTINS or cname in shadowed_names or has_callback
                    ):
                        unclassified_calls.append(
                            {
                                "kind": "callback_or_higher_order" if has_callback else "unclassified_call",
                                "call": cname,
                                "block": bid,
                                "line": getattr(sub, "lineno", None),
                            }
                        )
    all_unknowns = list(cfg.unknowns) + unclassified_calls
    du = compute_def_use(cfg)
    preds: dict[int, list[int]] = {b: [] for b in cfg.blocks}
    for e in cfg.edges:
        if e.src in preds and e.dst in preds:
            preds[e.dst].append(e.src)

    slice_blocks: set[int] = set(effect_blocks)
    q = deque(effect_blocks)
    while q:
        cur = q.popleft()
        # Data dependencies via reaching definitions
        for dep_list in du["reaching_chains"].get(cur, {}).values():
            for dep in dep_list:
                if dep not in slice_blocks:
                    slice_blocks.add(dep)
                    q.append(dep)
        # Control predecessors
        for p in preds.get(cur, []):
            if p not in slice_blocks:
                slice_blocks.add(p)
                q.append(p)

    paths = {bid: explain_paths(cfg, bid) for bid in effect_blocks}
    no_effect_proven = (not effect_blocks) and (not cfg.truncated) and (not all_unknowns)
    return {
        "function": cfg.name,
        "effect_blocks": effect_blocks,
        "slice_blocks": sorted(slice_blocks),
        "paths": paths,
        "truncated": cfg.truncated,
        "unknowns": all_unknowns,
        "no_effect_proven": no_effect_proven,
    }
