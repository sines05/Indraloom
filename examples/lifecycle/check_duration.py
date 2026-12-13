from duration import display

cases = {0: "0:00", 59: "0:59", 60: "1:00", 3600: "60:00"}
for seconds, expected in cases.items():
    actual = display(seconds)
    if actual != expected:
        raise SystemExit(f"{seconds}: expected {expected}, got {actual}")
print(f"{len(cases)} durations matched")
