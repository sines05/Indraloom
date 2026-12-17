# Living Specification

A Living Specification is the editable source for **what the change must do, why, and how to tell whether it worked**. It is a writing convention, not a replacement for workflow stages. Follow `indraloom task next <id>` for required artifacts, approvals, independent reviews and verification.

## Start small, then edit in place

1. **Write the promise.** Start with the user’s goal and an observed example. Link to the source of each rule: a user decision, an existing test, documented behavior, or a reproduction. State what remains out of scope. Label an assumption as an assumption rather than as a user decision.
2. **Challenge the risky part.** Try a counterexample that would distinguish competing interpretations. Record the expected outcome and make it a regression case. Ask the user only about consequential choices the project cannot settle. Record decisions and authorization through the task commands, not just in the spec.
3. **Make the promises checkable.** Bring forward all `route.required_evidence` IDs and inspect `indraloom obligations --task-id <id>`. Map each required obligation and critical requirement to a checkable invariant, suitable methods, an oracle independent of the implementation, fixtures and seed or bounds, controls, an artifact kind, and exit criteria. Under `## Verification Plan`, put a single fenced JSON object using `indraloom.verification_plan/v1`. Keep **Alternatives and tradeoffs**, **Assumptions and constraints**, **Invariants and failure modes**, and **Rollback plan** as nonempty headings beside it. When reusing the spec across discovery, scope and planning, include `## Lifecycle Scope` and `## Lifecycle Plan` with substantive content. Meet the scope and review conditions shown by `task next`.
4. **Keep references stable.** Use IDs such as `R-EXPORT-NEWLINE`, `I-EXPORT-TEXT`, and `VP-EXPORT-TEXT`, not row numbers. Respect existing IDs: `REQ-` and `INV-` are policy markers in repository Markdown and can require additional verification. Keep an ID when clarifying the same promise; add a new one for a distinct promise. Update just the affected requirements, mappings, and checks. Do not delete a failing claim or change its oracle to get a pass. Resubmit affected checkpoints and regenerate stale evidence as directed by `task next`; a changed promise does not inherit old approval or verification.

Keep the source in plain Markdown so it can be read, edited, and reviewed without Indraloom. If the repository should carry the spec, use `docs/SPEC.md` or an existing project document rather than creating a per-stage copy. For `external` mode, keep the editable source outside the checkout. Submit a task-bound `store://` snapshot, not the draft’s absolute path. Publish a new snapshot for each submitted revision; do not edit stored blobs or export the draft into the repo just to pass a checkpoint. See the [external runbook](company-repo-guide.md) for storage and integration boundaries. If your host does not publish snapshots, call `ExternalArtifactStore(root).put(task_id=task_id, kind="living_spec", name="SPEC.md", data=draft.read_bytes())` from `indraloom.storage` in the Indraloom Python environment and use the returned `ref`. Here `root` is the project root and `draft` is the `Path` to the external Markdown file.

## Worked example: preserve the export's final newline

This example assumes a low-risk `bugfix` with `failure_fingerprint_repro`, `regression_test`, and `verification_report` as its only required route obligations. Use the actual IDs and applicable methods for your task; a small example cannot cover a different manifest or risk profile.

The editable Markdown could look like this:

````markdown
# Export text

## Goal and sources
- R-EXPORT-NEWLINE: A nonempty text export ends with one LF after the last record.
- `docs/export-format.md` shows the expected bytes. Reproduction: export the record `alpha`; the current CLI writes `alpha` without the LF.
- Out of scope: the file encoding, record order, and the empty-export contract do not change.

## Alternatives and tradeoffs
- Fix the text writer (chosen): all callers get the same output bytes.
- Append LF in the CLI wrapper (rejected): library callers would still get different output.

## Assumptions and constraints
- The export is line-oriented and records have no embedded line breaks.
- The empty export stays zero bytes; only the text export path is in scope.

## Invariants and failure modes
- I-EXPORT-TEXT: Empty input writes no bytes. One or more records are separated by LF and the last record is followed by one LF, not a blank line.
- Check the easy-to-miss counterexample: an unconditional append turns an empty export into a blank line.

## Rollback plan
Revert the text writer patch and its corresponding expectation change. No stored data changes; regenerate any affected export with the intended version.

## Verification Plan
```json
{
  "schema": "indraloom.verification_plan/v1",
  "stage": "pre_code",
  "entries": [
    {
      "id": "VP-EXPORT-TEXT",
      "requirement_id": "R-EXPORT-NEWLINE",
      "invariant_id": "I-EXPORT-TEXT",
      "risk": "low",
      "obligation_ids": ["failure_fingerprint_repro", "regression_test", "verification_report"],
      "required_methods": ["integration", "regression", "boundary"],
      "independent_oracle": "Compare complete CLI output bytes to literal byte strings derived from the documented export format.",
      "tool_spec": {
        "tool": "pytest via JUnit",
        "fixture": "tests/test_export.py with the real export CLI and a temporary output file",
        "data": "No records; alpha; alpha and beta",
        "bounds": "0, 1, and 2 records"
      },
      "positive_controls": ["The checker accepts empty bytes, alpha followed by LF, and two records separated and terminated by LF."],
      "negative_controls": ["Before the fix, the single-record case fails at the exact byte comparison; the proposed unconditional append also fails the empty case."],
      "artifact_kind": "JUnit execution evidence in the task-bound verification report",
      "exit_criteria": "The old writer reproduces the missing LF, and all three CLI fixtures pass with no runner errors after the fix."
    }
  ]
}
```
````

When `plan` is ready, submit the spec with `indraloom workflow complete <workflow> --task-id <id> --step plan --artifact <spec-ref>`. At `implement`, record the real change to the writer and regression test. Before relying on the execution evidence, make sure the task’s active policy selects the check. A project using the JUnit adapter could configure the following check and bind `export-text` to its applicable manifest obligations:

```toml
[[checks]]
id = "export-text"
kind = "junit"
argv = ["python", "-m", "pytest", "tests/test_export.py", "--junitxml={junit}"]
min_count = 3
```

Check the selection with `indraloom plan --task-id <id>`. A JUnit check records executed assertions; it is not calibration, mutation, or formal proof. Use those methods where required, with their own adapters. Submit explicit artifact references for each required checkpoint. For implementation, document the actual change and its tests. For verification, run `indraloom verify --task-id <id>` and submit the fresh full report, not a summary. Follow `task next` through review and approval, then use `task finish` and `task audit` for the current snapshot.
