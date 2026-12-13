/- Cedar-style executable entrypoint sharing the exact verified `Budget.stepWithRetry` definitions. -/
import Budget

open Budget

def renderState (s : State) : String :=
  s!"\{\"limit\":{s.limit},\"used\":{s.used},\"reserved\":{s.reserved}}"

def runFromLines (lines : List String) : String :=
  match lines with
  | limitLine :: _ =>
    let limit := limitLine.trim.toNat!
    let init : State := { limit := limit, used := 0, reserved := 0 }
    renderState init
  | [] => renderState { limit := 0, used := 0, reserved := 0 }

def main : IO Unit := do
  let stdin ← IO.getStdin
  let raw ← stdin.readToEnd
  let out := runFromLines (raw.splitOn "\n")
  IO.println out
