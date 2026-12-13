# Command behavior checks

These examples run as written with `python3` on PATH. Each command is an argument
array executed in the project root. Use trusted, deterministic programs: paired
commands share the same working tree and run in the order shown. No newline is
added to `stdin`. Comparisons use captured text, including whitespace, on stdout
and stderr. Use UTF-8 text, not binary data.

```toml
version = 1

[[checks]]
id = "uppercase"
kind = "differential"
reference = ["python3", "-c", "print(input().upper())"]
candidate = ["python3", "-c", "print(str.upper(input()))"]
timeout = 5
cases = [{stdin = "hello\n"}, {stdin = "42\n"}]

[[checks]]
id = "parse-number"
kind = "golden"
argv = ["python3", "-c", "import sys; s=input(); print(int(s)) if s.isdigit() else sys.exit('invalid')"]
cases = [
  {stdin = "001\n", stdout = "1\n"},
  {stdin = "x\n", stdout = "", stderr = "invalid\n", code = 1},
]

[[checks]]
id = "detect-off-by-one"
kind = "mutation"
baseline = ["python3", "-c", "import sys; sys.exit(0 if int(input())+1 == 3 else 'bad increment')"]
mutated = ["python3", "-c", "import sys; sys.exit(0 if int(input())+2 == 3 else 'bad increment')"]
stdin = "2\n"
fingerprint = "bad increment"
```

- **Differential:** supply at least one case with `stdin`. Both commands must exit
  zero with identical outputs. Matching failures do not count as agreement.
- **Golden:** supply at least one case with `stdin` and `stdout`. `stderr` defaults
  to empty and `code` to zero (integer 0–255). Specify negative test cases here.
- **Mutation:** supply one pair of commands. `stdin` defaults to empty. The baseline
  must exit zero without the required nonblank `fingerprint`. The mutated command
  must exit with code 1–255 and include that case-sensitive literal in either
  output stream. Choose a specific assertion message, not a generic error.
  Indraloom does not modify files or verify how the mutant was constructed.

`timeout` is per command (default 60 seconds). `count` is the number of attempted
cases, one for a mutation pair. Process errors, timeouts and truncated output
make a case inconclusive. Any failed case takes precedence over inconclusive
cases. Results include one-based case numbers, reasons and exit codes; command
artifacts live under `<case>-<command field>` in the check's output directory.
