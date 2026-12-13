/- Cedar-style executable entrypoint sharing the verified `Budget.stepWithRetry` definitions.
   Reads line-oriented protocol from stdin:
     Line 1: "<limit> <used> <reserved>"
     Following lines: "<reserve|commit|release> <id> <amount>"
   Emits schema=1 JSON alignment observations on stdout. -/
import Budget

open Budget

def renderState (s : State) : String :=
  s!"\{\"limit\":{s.limit},\"used\":{s.used},\"reserved\":{s.reserved}}"

def parseAction? (op : String) (amt : Nat) : Option Action :=
  match op with
  | "reserve" => some (.reserve amt)
  | "commit" => some (.commit amt)
  | "release" => some (.release amt)
  | _ => none

def renderObs (id : String) (accepted : Bool) (err : Option String) (s : State) : String :=
  let accStr := if accepted then "true" else "false"
  let errJson := match err with
    | some msg => s!"\"{msg}\""
    | none => "null"
  s!"\{\"id\":\"{id}\",\"accepted\":{accStr},\"error\":{errJson},\"state\":{renderState s},\"effects\":[]}"

def stepLines (s : State) (seen : List (String × Action × Bool)) : List String → List String
  | [] => []
  | raw :: rest =>
    let line := raw.trim
    if line.isEmpty then
      stepLines s seen rest
    else
      match line.splitOn " " with
      | [op, stepId, opId, amtStr] =>
        match amtStr.toNat?, parseAction? op (amtStr.toNat?.getD 0) with
        | some _, some act =>
          let (s', accepted, err, seen') := stepWithRetry seen opId s act
          renderObs stepId accepted err s' :: stepLines s' seen' rest
        | _, _ =>
          renderObs stepId false (some "UNSUPPORTED_OR_INVALID_ACTION") s :: stepLines s seen rest
      | [op, id, amtStr] =>
        match amtStr.toNat?, parseAction? op (amtStr.toNat?.getD 0) with
        | some _, some act =>
          let (s', accepted, err, seen') := stepWithRetry seen id s act
          renderObs id accepted err s' :: stepLines s' seen' rest
        | _, _ =>
          renderObs id false (some "UNSUPPORTED_OR_INVALID_ACTION") s :: stepLines s seen rest
      | _ =>
        renderObs "malformed" false (some "MALFORMED_ACTION_LINE") s :: stepLines s seen rest

def runLines (lines : List String) : String :=
  match lines with
  | header :: actions =>
    let init : State := match header.trim.splitOn " " with
      | [l, u, r] => { limit := l.toNat?.getD 0, used := u.toNat?.getD 0, reserved := r.toNat?.getD 0 }
      | _ => { limit := 0, used := 0, reserved := 0 }
    let obsList := String.intercalate "," (stepLines init [] actions)
    s!"\{\"schema\":1,\"initial\":{renderState init},\"observations\":[{obsList}]}"
  | [] =>
    let zero : State := { limit := 0, used := 0, reserved := 0 }
    s!"\{\"schema\":1,\"initial\":{renderState zero},\"observations\":[]}"

partial def readAllLines (stdin : IO.FS.Stream) : IO (List String) := do
  let line ← stdin.getLine
  if line.isEmpty then
    return []
  else
    let rest ← readAllLines stdin
    return line :: rest

def main : IO Unit := do
  let stdin ← IO.getStdin
  let lines ← readAllLines stdin
  IO.println (runLines lines)
