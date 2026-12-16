# Full setup and recovery

Choose one installation path (Python 3.11+). For pip or source installs use a dedicated active virtual environment, not the application’s production environment.

```sh
uv tool install 'indraloom[full]' && indraloom setup --apply
# or
python -m pip install 'indraloom[full]' && indraloom setup --apply
# or from a checkout
uv pip install -e '.[full]' && indraloom setup --apply
```

Package installation does not download external runtimes at build or import time. `indraloom setup` alone shows a read-only **full** plan. `--apply` runs it and requires fresh behavioral checks for Hypothesis, Pillow, mutation, Chromium DOM interaction and screenshot, Z3, TLC, Lean 4.16.0 and the project’s declared requirements. A completed installer command does not establish readiness. Use `indraloom --json setup --apply` to inspect `executed`, `unverified`, `manual_required` and `doctor.probes`. `indraloom doctor --deep` inspects the environment; its exit status is project-specific unless `--strict` is supplied. `--strict` also requires optional tools such as bubblewrap.

`indraloom setup --minimal` explicitly selects the standard-library profile. `setup browser`, `setup --for-project` and `setup --all` are narrower repairs, not full verification. Do not switch profiles to work around a failure.

## Runtimes and trust

* Python extras are installed as wheels into the running virtual environment. Playwright can use an existing working Chromium/Chrome. If a cached revision is missing, setup retries the browser installation once. For a deliberate reinstall use `indraloom setup --force-chromium --apply`.
* The managed TLC JAR is the official v1.8.0 release. Its SHA-256 must equal `60f4f0a3d591b159868005c3a00c76859b4cd709a8a7817a414b6e9380f0875f`, including when selected by `INDRALOOM_TLC_JAR`. Remove an invalid override before retrying. A standalone `tlc` on PATH is a separate user-provided executable and must pass live model controls.
* On Linux x86-64 with glibc, missing Java and elan can be bootstrapped from pinned official Temurin 21.0.13.1+2 and elan 4.5.0 archives. Setup verifies SHA-256 before extraction under `~/.local/share/indraloom/tools`. It does not edit PATH, shell profiles or elan defaults. Elan installs `leanprover/lean4:v4.16.0` in `ELAN_HOME` (default `~/.elan`). The resolver uses that toolchain directly. Other platforms need an existing Java runtime and elan or the pinned Lean toolchain; the generated plan provides OS-specific instructions. Do not run privileged commands automatically.
* Project-specific stack tools are listed separately. Install from the project’s approved lockfile in an isolated environment, not by rewriting production dependencies.

## Offline and interrupted installs

Use `indraloom setup --offline --cache-dir /path/to/cache --apply`, or set `INDRALOOM_OFFLINE=1` and `INDRALOOM_CACHE_DIR`. Supply wheels including transitive dependencies, `tla2tools.jar`, and any needed release archives under their original filenames. Preinstall Chromium and the pinned Lean toolchain before disconnecting. Missing network-only steps block the run. A bad digest fails instead of executing the artifact. Targeted repairs block network installation offline; use the full profile for cache-based recovery.

Correct the blocker and rerun the same command. Each run checks the actual environment; removed tools are reinstalled even if `setup-state.json` records an earlier success. `--no-resume` starts a new step history. Removing the Python package does not remove shared browsers, toolchains or user-managed caches.
