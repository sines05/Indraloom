"""Tests for F04 demand-driven CFG, SCCs, dominators/postdominators, def-use, and PDG slices."""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

from indraloom.assurance.flow import (
    build_cfg,
    compute_def_use,
    compute_dominators,
    compute_postdominators,
    explain_paths,
    find_sccs,
    slice_side_effects,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "flow" / "samples.py"


def _load_funcs() -> dict[str, ast.FunctionDef]:
    tree = ast.parse(FIXTURE.read_text(encoding="utf-8"), filename=str(FIXTURE))
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.funcs = _load_funcs()

    def test_timeout_skips_save_and_postdominators(self):
        cfg = build_cfg(self.funcs["timeout_skips_save"])
        sl = slice_side_effects(cfg)
        self.assertEqual(len(sl["effect_blocks"]), 1)
        eff_bid = sl["effect_blocks"][0]
        paths = sl["paths"][eff_bid]
        self.assertTrue(paths)
        # Path to save block must follow the false branch of `if timed_out`
        self.assertTrue(any(any(step["kind"] == "false" for step in path) for path in paths))

        dom = compute_dominators(cfg)
        self.assertIn(cfg.entry, dom[eff_bid])
        # Normal exit is reachable without passing through save block (timeout skips save)
        pdom = compute_postdominators(cfg)
        self.assertNotIn(eff_bid, pdom[cfg.entry])

    def test_finally_cleanup_and_handler_reraise(self):
        cfg = build_cfg(self.funcs["finally_cleanup"])
        sl = slice_side_effects(cfg)
        # Both save(res) and res.close() are detected in effect blocks
        self.assertGreaterEqual(len(sl["effect_blocks"]), 2)
        close_blocks = [
            bid
            for bid in sl["effect_blocks"]
            if any("close" in ast.unparse(s) for s in cfg.blocks[bid].stmts)
        ]
        self.assertTrue(close_blocks)
        close_bid = close_blocks[0]
        # Cleanup finally block postdominates try body
        pdom = compute_postdominators(cfg)
        try_bodies = [bid for bid, blk in cfg.blocks.items() if blk.label == "try_body"]
        self.assertTrue(try_bodies)
        self.assertIn(close_bid, pdom[try_bodies[0]])

    def test_retry_loop_scc_reraise_and_def_use(self):
        cfg = build_cfg(self.funcs["bounded_retry"])
        sccs = find_sccs(cfg)
        self.assertTrue(any(len(comp) >= 2 for comp in sccs), f"Expected loop SCC, got {sccs}")
        self.assertTrue(any(e.kind == "reraise" for e in cfg.edges))
        du = compute_def_use(cfg)
        self.assertTrue(du["reaching_chains"])
        # Path to reraise / exc_exit passes through exception edge
        exc_paths = explain_paths(cfg, cfg.exc_exit)
        self.assertTrue(any(any(s["kind"] in ("exception", "reraise") for s in p) for p in exc_paths))

    def test_budget_truncation_and_dynamic_dispatch_never_claim_no_effect(self):
        cfg_dyn = build_cfg(self.funcs["unknown_dynamic_dispatch"])
        sl_dyn = slice_side_effects(cfg_dyn)
        self.assertTrue(sl_dyn["unknowns"])
        self.assertFalse(sl_dyn["no_effect_proven"])

        cfg_trunc = build_cfg(self.funcs["bounded_retry"], max_blocks=3)
        sl_trunc = slice_side_effects(cfg_trunc)
        self.assertTrue(sl_trunc["truncated"])
        self.assertFalse(sl_trunc["no_effect_proven"])


if __name__ == "__main__":
    unittest.main()
