# Invariants throughout development

An invariant is a claim that must hold across the allowed states or effects of a system. A guard in the implementation is a clue, not the source of the rule. Start with the user's intent and domain decisions. Where a counterexample would change a consequential outcome, ask for that decision rather than registering a guess.

## Design around the claim

- **Domain.** Name the actors, rights, state, exceptions and observable outcome. Look for two individually valid actions whose combination violates the rule.
- **System.** Identify the source of truth and the component responsible for each invariant. Trace every writer, including imports, retries, recovery jobs and administrative paths.
- **Detail.** Specify the interface, transaction boundary and what must remain unchanged on rejection. Ask what other callers can observe during partial failure.
- **Delivery.** Change one behavior at a time. Revisit the affected rules and their neighbors during implementation, review and repair. Keep stable IDs in the existing specification and verification plan. There is no required test-first sequence or extra workflow stage.

## Find and register a new rule

From the project root, set `T` to the existing task ID. `task next` and its MCP equivalent include candidate guidance when applicable, subject to the response budget. Run the read-only scan directly for more detail:

```sh
indraloom task next "$T"
indraloom invariants scan --task-id "$T"
```

The scan looks for Python guards, assertions and multiple methods writing a shared field, selected JavaScript/TypeScript checks, explicit markers such as `@invariant`, SQL constraints and JSON Schema bounds. It reads changed files relative to the task's baseline. A `removed` hint refers to the **old** line and requires a matching baseline Git blob. A `current` hint can include context around an edit. A hint ID is not a durable requirement ID.

This is a bounded heuristic, not a watcher or an exhaustive static analyzer. It visits up to 2,000 directory entries, reads up to 128 KiB per file and 4 MiB total source, checks at most 24 historical paths and returns at most 20 suggestions. Hidden, linked, generated and binary files may be skipped. No hints does not mean no risks. Inspect indirect effects manually and use [project analyzers](dynamic-capabilities.md) for domain-specific discovery.

When a new rule is established, add it to the task with a concrete plan. The following example assumes the task requires an integer fee to stay within the nonnegative input amount. Use an authorized project file with `--file path`, a task-bound `store://` reference, or stdin as below. Do not export an internal draft into a repository in external mode.

```sh
indraloom invariants register --task-id "$T" --file - <<'JSON'
{
  "invariant": {"id": "I-FEE", "claim": "For each nonnegative integer amount, the fee lies between zero and the amount inclusive."},
  "plan_entry": {
    "requirement_id": "R-FEE",
    "invariant_id": "I-FEE",
    "obligation_ids": ["O-FEE"],
    "risk": "high",
    "required_methods": ["property"],
    "independent_oracle": "Compare the returned integer to the mathematical interval [0, input] independently of the pricing algorithm.",
    "tool_spec": {"tool": "property", "fixture": "isolated fee calculator", "data": "integer amounts", "seed": 2, "bounds": [0, 1, 19, 20, 1000]},
    "positive_controls": ["zero input yields zero fee"],
    "negative_controls": ["a deliberately excessive fee is detected"],
    "artifact_kind": "property report",
    "exit_criteria": "All generated fees lie within bounds and the excessive-fee control is rejected."
  }
}
JSON
```

Registration adds an obligation. It neither approves the rule in the invariant catalog nor supplies evidence. Existing claims cannot be silently reworded or dropped. Add methods and controls as stronger checks become available. New obligations invalidate affected verification and delivery checkpoints and old completion receipts. An unchanged duplicate is not a new discovery.

## Verify the actual behavior

Use the v2 assurance manifest to bind `I-FEE` to `O-FEE` with method `property` and the ID of a real property check. A plan alone cannot do this. Preserve existing obligations. Inspect the active task, not a different task's latest green run:

```sh
indraloom obligations --task-id "$T"
indraloom plan --task-id "$T"
indraloom verify --task-id "$T"
indraloom explain I-FEE --invariant --task-id "$T"
```

Use the strongest applicable **complementary** methods. For a balance, compare a reference calculation against generated inputs and test boundaries. For state transitions, observe the real effect after every action, including rejected transitions. For shared state, race writers and inject interruptions. Challenge the checker with known-good and known-bad cases. Relate formal models back to the actual implementation using replay or differential checks. A model proof is not an implementation proof.

Inspect `discovered_invariants.bindings` and `issues` in the plan, then the `decision.discovered_invariants` results. Every required method must be guaranteed by that entry's bound obligations. For a high or critical claim, examples, review or verifier calibration alone are insufficient. Use a strong behavioral check, formal check or recognized independent custom checker. An unrelated passing command, waiver, or optional method branch does not establish the claim. Even in observe mode a registered claim needs its own evidence. A v1 policy cannot bind it; use a reviewed v2 manifest. Submit a fresh full passing task report through the existing verification checkpoint.

These checks establish execution and binding, not that an arbitrary oracle expresses the intended rule. Report the actual inputs, seeds, controls and bounds exercised. Keep counterexamples, repair the owning behavior, and repeat discovery and verification after the fix.
