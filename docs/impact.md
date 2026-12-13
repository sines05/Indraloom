# Python change impact

Run `indraloom impact --base HEAD` for a static estimate. The Python API
`indraloom.impact.impact(root, changed)` accepts a trusted repository directory
and repository-relative POSIX paths. It does not execute project code.

`changed` and `affected` are sorted unique path lists. `affected` includes every
input path, even deleted or unmapped ones. Follow `reasons[path]` backwards
for one shortest chain of imports ending at a changed path. Treat paths as
report text, not validated filesystem inputs.

The scan indexes UTF-8 `.py` files under the root and recognizes `src/` as a
second import root. It follows absolute and relative imports, including parent
package initializers, even in conditional or uncalled code. A name imported
from a package may also denote a submodule; both possibilities count. Hidden
paths, symlinks, common vendor, build, cache and virtual environment directories
are excluded.

**If `uncertain` is true, run the full checks.** `warnings` lists known gaps:
unmapped changes (including non-Python files), ambiguous module names, scan or
parse failures, invalid relative imports, wildcard imports and possible dynamic
imports. Even with no warnings this is a hint, not proof. External modules are
not resolved. Custom import paths, runtime loading through aliases, test
fixtures, plugins, generated code and non-import dependencies can escape the
graph. Do not use this estimate alone to waive required checks.
