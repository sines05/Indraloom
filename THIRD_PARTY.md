# Third-party components in Indraloom 0.2

- [gstack `lib/port/parity-json.ts`](https://github.com/garrytan/gstack/blob/2359c0272d64f5286d106a4e3549d64f79a9cb73/lib/port/parity-json.ts) © 2026 Garry Tan, [MIT license](src/indraloom/vendor/gstack/LICENSE). Adapted as `vendor/gstack/parity.mts` with a local error class and erasable constructor syntax. `run.mjs` is our Node transport and validates scope and expiry. The upstream third-party notice does not list this file as a derivative.
- [vstack `scripts/check_anchors.py`](https://github.com/hao-ai-lab/vstack/blob/c1398e2668e30472699f1cce08dd367135b7bde7/scripts/check_anchors.py) © 2026 Hao AI Lab, [MIT license](src/indraloom/vendor/vstack/LICENSE). [Changes and source](src/indraloom/vendor/vstack/NOTICE). Reused helpers, not the upstream CLI.

Licenses and the relevant modifications are shipped with the vendored source inside the wheel. No upstream installers, bundled agent frameworks or rule collections are needed. Separate dependencies retain their own licenses.
