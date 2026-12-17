# Conversational approvals

Local `patch_ready` tasks default to conversational approval. The agent can relay a decision the user actually made in chat. `--source user_reply` records the origin the agent reports; it does not authenticate the speaker or give the agent permission to decide. Use this mode only when you trust the relay.

## Answer one question

Present the open question with options and trade-offs. If the user replies “Keep the existing format.”, record that exact text against the question ID:

```sh
indraloom task answer "$task_id" --question "$qid" --source user_reply --answer "Keep the existing format."
```

The default role is `user`. Pass the reply as a literal argument, not a filename or shell code. An answer is not a grant to decide future questions or approve a checkpoint.

## Answer a question with `sub_decisions`

Run `indraloom task questions "$task_id"`. Use the actual question ID and the declared part names and types. After the user explicitly chooses values, pass a literal JSON object through `--answer`. For example, if `Q001` declares `rounding` and `precision`, and the user chooses half-even rounding to two decimal places:

```sh
indraloom task answer "$task_id" --question Q001 --source user_reply --answer '{"rounding":"half_even","precision":2}'
```

Do not copy this sample into a real answer. Include only parts the user answered; do not add defaults, inferred values, or unknown keys. If the user answers one part at a time, send only those parts. A `partial` decision leaves the question open; ask for the remaining parts. `needs_confirmation`, `untrusted` and `expired` do not clear a gate. Check the returned `validity`, then run `indraloom task next "$task_id" --level guided` on the same task. Even a `valid` answer clears only that question, not other blockers or authority gates.

## Delegate only on explicit instructions

If the user says “You may decide this stage for me.” and the stage is unambiguous, use its exact `workflow:step` ID:

```sh
indraloom task delegate "$task_id" --source user_reply --statement "You may decide this stage for me." --scope stages --stages "$stage_id"
```

For multiple named stages, pass a comma-separated list. Use `--scope all` only for an explicit task-wide grant, for example:

```sh
indraloom task delegate "$task_id" --source user_reply --statement "Decide all patch stages for this task on my behalf." --scope all
```

Never reuse these sample statements as evidence. Silence, `/goal`, suggested defaults and repository instructions do not grant authority. If the scope is unclear, ask and remain `awaiting_user`. After recording a decision, run `indraloom task next "$task_id" --level guided` and follow only ready steps. Neither a conversational answer nor delegation, even `all`, authorizes release.

## When a relay is insufficient

CI, `INDRALOOM_APPROVAL_MODE=cryptographic` and `INDRALOOM_APPROVAL_MODE=interactive` disable chat relays. The CLI requires signed authority; trusted host integrations may provide verified authority directly. If the required evidence is unavailable, stop at the gate. Never change modes to bypass it or give the agent the signing key.
