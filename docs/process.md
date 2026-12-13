# Commands and JUnit

Add these tables to `indraloom.toml` (`version = 1` at the top). Use an executable available on your PATH. The second example assumes your project already has pytest installed.

```toml
[[checks]]
id = "echo"
kind = "command"
argv = ["python", "-c", "import os; print(os.environ['LABEL'], input())"]
env = { LABEL = "received" }
stdin = "42"
require = '^received 42$'
timeout = 10

[[checks]]
id = "unit"
kind = "junit"
argv = ["python", "-m", "pytest", "tests", "--junitxml={junit}"]
expected_ids = ["tests.test_parser.test_empty"]
```

Both use an argument list, project root as working directory, inherited environment with optional string overrides, optional UTF-8 stdin (default EOF), and a timeout in seconds (default 60). No shell expansion is requested. Missing executables and timeouts are inconclusive. Nonzero exits fail otherwise.

* `command` counts one completed invocation, **not** the number of tests. Exit zero suffices unless `require` specifies a Python regular expression searched on stdout. A mismatch fails; an empty match, invalid pattern or truncated capture makes this assertion inconclusive. Prefer JUnit for discovery-based suites: a test runner may exit zero without executing anything.
* `junit` requires `{junit}` in an argument. It expands to the absolute path of a fresh `junit.xml` in the check output directory. Use standard `testsuite` or `testsuites` XML with named `testcase` elements. Counts come from non-skipped cases, not advertised totals. `expected_ids` optionally lists required `classname.name` values (just `name` without a class). Additional cases are allowed. Failure or error markers fail the check; otherwise skips, missing IDs, no executed cases or an unreadable report are inconclusive. This checks reported results, not whether assertions are meaningful.

Each `execute` call saves raw `stdout.log` and `stderr.log` under its own `process-*` directory, retaining the first 1 MiB per stream and draining excess output. Returned text uses UTF-8 with replacement. Logs and XML may contain secrets. Run only trusted commands, regexes and report producers: XML parsing and matching are not sandboxed or covered by the child timeout. On timeout the runner kills the POSIX process group or requests tree termination with Windows `taskkill /T /F`; detached or reparented descendants may escape. Windows cleanup has not been tested here.
