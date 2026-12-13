# Contributing

Propose a behavior and the observation that should distinguish success from failure. For bugs, include a minimized reproduction, the expected result and a passing control. Do not submit production data, credentials or generated run logs.

- New guidance: try a local JSON pack first. Keep steps and review questions specific. Include a discovery query and a misleading near match in tests.
- New executable checks: prototype a JSON plugin first. Define what count means, empty input behavior, tool failures, timeout, a negative control and bounds. Do not turn unknown results into success.
- Keep policy, tests and baseline changes reviewable separately. Document dependencies and source licenses. Use original prose, not copied prompts.
- Run the commands in README and exercise a wheel in a clean environment. Document what you did not verify. The workflow under `.github/workflows/ci.yml` is a smoke and regression suite, not independent attestation.
