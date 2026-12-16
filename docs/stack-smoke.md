# Five-stack CLI smoke test

From the checkout, run `uv run --no-sync python scripts/smoke_stacks.py` in an existing environment, or use `.venv/bin/python scripts/smoke_stacks.py`. Use a Linux host with an executable temporary filesystem, Python 3.11+, and the tools below on an absolute `PATH`. The script does not install tools or skip missing stacks. It resolves the installed `rustc` with `rustup which rustc` if rustup is present.

The script runs the checkout's `python -m indraloom --json verify` in ten disposable non-Git projects with separate policies and run state, sharing a temporary home and tool cache. Each stack computes `40 + 2` and then `40 + 1` in a second project. Both programs must run successfully. The script checks that Indraloom accepts 42 (`pass`, exit 0) and rejects 41 (`fail`, exit 1) in both evidence and decision. A missing executable, compiler failure, or inconclusive result is not a successful negative test.

| Stack | Tool used on Linux x86-64 | Integration | Observed for 42 / 41 |
| --- | --- | --- | --- |
| Java | OpenJDK 21.0.13.1 | `java Main.java` source launcher | pass / fail |
| Go | Go 1.22.2 | `go run main.go` | pass / fail |
| Rust | rustc 1.94.1 | Script compiles first; Indraloom runs `./main` | pass / fail |
| Python | CPython 3.12.13 | Same interpreter runs `main.py` and the CLI | pass / fail |
| TypeScript | Node.js 22.23.2 | `node --experimental-strip-types main.mts` JSON plugin | pass / fail |

The first four use a [command check](process.md) with `require = "^42$"`. The script also verifies the child's zero exit code and stdout digest for the expected number and newline. The TypeScript [plugin](runtime.md#plugin-protocol) reads the versioned JSON request, returns its check ID, reports one result and includes the computed value in `details`. The plugin exits zero even for a reported failure. Node strips erasable type annotations; this does **not** run `tsc` or check types.

This checks generic process and plugin integration, not language-specific adapters, test discovery, package managers, build systems such as Maven or Cargo, JUnit XML, formal verification, or release approval. The versions above are observations, not minimum versions or a compatibility guarantee. Temporary directories isolate files, not untrusted code.
