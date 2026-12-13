# Oracle calibration (`kind = "calibration"`)

Prove that a test harness, linter, or formal checker catches real defects rather than passing vacuously:

```toml
[[checks]]
id = "oracle-calibration"
kind = "calibration"
argv = ["python", "checker.py", "{target}"]
positive = "good.txt"
negative = "bad.txt"
fingerprint = "DEFECT_FOUND"
include = ["checker.py"]
min_count = 2
```

Calibration passes (`count = 2`) only when `positive` exits `0` without `fingerprint` AND `negative` exits nonzero (`1..255`) with `fingerprint`. If `negative` passes, calibration fails as a vacuous oracle. See [examples/calibration](../examples/calibration/).
