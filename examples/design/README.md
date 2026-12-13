# Open studio poster

Brief: give visitors the date, place and last arrival time at a glance. Use a quiet paper background, dark ink, rust accent and large serif type. On narrow screens stack the visit details above the invitation. Keep the access link visible when tabbing. The event and email address are fictional.

Open `index.html` directly in a browser. Resize between 375 and 1280 pixels, then press Tab to inspect focus. No network, fonts or server required.

For the dependency-free palette check, run from the repository root:

```sh
uv run indraloom --root examples/design verify
```

The example config compares the two three-pixel PPM samples, **not** the HTML. Change the final number in `candidate.ppm` from 27 to 28 and rerun: the example test should fail. Restore it to pass.

To inspect the actual page, append the `studio` browser table from [Design checks](../../docs/design.md) to this config and include `studio` in a contract's `require` list. Use `examples/design` as the project root. For a screenshot comparison, save an approved viewport PNG and a new capture under separate project filenames, then use the `poster` table from that guide.
