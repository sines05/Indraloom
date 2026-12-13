# Hypothesis checks

Install `indraloom[property]` in the interpreter running Indraloom. See
[the example](../examples/hypothesis/indraloom.toml) for a complete configuration.
Use `kind = "hypothesis"`, a project-relative `.py` `driver`, and a nonempty
`domains` table. Each field is either a nonempty list of finite JSON choices
or `{ min = 0, max = 100 }` with inclusive integer bounds. `cases` defaults
to 100 (positive integer), `seed` to 0 (integer), and `timeout` to 60 seconds.

Define `property(data)` in the driver. It receives a dictionary with one value
per field. Return `True` to accept it or `False` to report a violation. Keep
the function deterministic. The interpreter runs separately with the project
as working directory; this is **not a sandbox**. Only use trusted drivers.

A pass means no violation was found, not a proof. Hypothesis can exhaust a
small domain before reaching `cases`. On failure, Hypothesis shrinks the input
and Indraloom rechecks it before reporting `details.counterexample`. Shrinking
is best effort, not a guarantee of a global minimum. `count` counts boolean
calls including shrinking and replay, so it may exceed `cases`. To repeat a
search, keep the seed, driver, domains and Hypothesis version unchanged.
Exceptions (including assertions), non-boolean results, missing dependencies,
timeouts and failed replay are inconclusive, not counterexamples.
