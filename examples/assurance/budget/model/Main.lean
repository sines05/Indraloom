/- Cedar-style executable entrypoint sharing the verified `Budget.stepWithRetry` definitions.
   Reads JSON-line protocol from stdin (with legacy space-delimited fallback):
     Line 1: {"limit":<nat>,"used":<nat>,"reserved":<nat>}
     Following lines: {"op":"reserve|commit|release","step_id":"...","operation_id":"...","amount":<nat>}
   Supports spaces (e.g. "order 1") and full Unicode in step_id / operation_id.
   Emits schema=1 JSON alignment observations on stdout. -/
import Budget

open Budget

private inductive JsonField where
  | str (v : String)
  | nat (v : Nat)
  | other
  deriving Repr

private def hexDigit? (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def parseHex4 : List Char → Option (Nat × List Char)
  | a :: b :: c :: d :: rest => do
    let d1 ← hexDigit? a
    let d2 ← hexDigit? b
    let d3 ← hexDigit? c
    let d4 ← hexDigit? d
    some (((d1 * 16 + d2) * 16 + d3) * 16 + d4, rest)
  | _ => none

private def skipWs : List Char → List Char
  | c :: cs => if c == ' ' || c == '\t' || c == '\n' || c == '\r' then skipWs cs else c :: cs
  | [] => []

private partial def parseJsonStringChars (acc : List Char) : List Char → Option (String × List Char)
  | [] => none
  | '"' :: rest => some (String.mk acc.reverse, rest)
  | '\\' :: '"' :: rest => parseJsonStringChars ('"' :: acc) rest
  | '\\' :: '\\' :: rest => parseJsonStringChars ('\\' :: acc) rest
  | '\\' :: '/' :: rest => parseJsonStringChars ('/' :: acc) rest
  | '\\' :: 'b' :: rest => parseJsonStringChars ('\x08' :: acc) rest
  | '\\' :: 'f' :: rest => parseJsonStringChars ('\x0c' :: acc) rest
  | '\\' :: 'n' :: rest => parseJsonStringChars ('\n' :: acc) rest
  | '\\' :: 'r' :: rest => parseJsonStringChars ('\r' :: acc) rest
  | '\\' :: 't' :: rest => parseJsonStringChars ('\t' :: acc) rest
  | '\\' :: 'u' :: rest => do
    let (code1, rest1) ← parseHex4 rest
    if 0xD800 ≤ code1 ∧ code1 ≤ 0xDBFF then
      match rest1 with
      | '\\' :: 'u' :: rest2 =>
        let (code2, rest3) ← parseHex4 rest2
        if 0xDC00 ≤ code2 ∧ code2 ≤ 0xDFFF then
          let scalar := 0x10000 + ((code1 - 0xD800) * 1024) + (code2 - 0xDC00)
          parseJsonStringChars (Char.ofNat scalar :: acc) rest3
        else
          none
      | _ => none
    else
      parseJsonStringChars (Char.ofNat code1 :: acc) rest1
  | '\\' :: _ => none
  | c :: rest => parseJsonStringChars (c :: acc) rest

private def isDigitChar (c : Char) : Bool :=
  '0' ≤ c ∧ c ≤ '9'

private partial def skipBalanced (openCh closeCh : Char) (depth : Nat) : List Char → Option (List Char)
  | [] => none
  | '"' :: rest => do
    let (_, afterStr) ← parseJsonStringChars [] rest
    skipBalanced openCh closeCh depth afterStr
  | c :: rest =>
    if c == openCh then
      skipBalanced openCh closeCh (depth + 1) rest
    else if c == closeCh then
      if depth == 1 then some rest else skipBalanced openCh closeCh (depth - 1) rest
    else
      skipBalanced openCh closeCh depth rest

private def isNumStop (c : Char) : Bool :=
  c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r'

private partial def readTokenUntilStop (acc : List Char) : List Char → (String × List Char)
  | [] => (String.mk acc.reverse, [])
  | c :: rest =>
    if isNumStop c then (String.mk acc.reverse, c :: rest)
    else readTokenUntilStop (c :: acc) rest

private def parseJsonValue (cs : List Char) : Option (JsonField × List Char) :=
  match skipWs cs with
  | '"' :: rest => do
    let (s, tail) ← parseJsonStringChars [] rest
    some (.str s, tail)
  | '{' :: rest => do
    let tail ← skipBalanced '{' '}' 1 rest
    some (.other, tail)
  | '[' :: rest => do
    let tail ← skipBalanced '[' ']' 1 rest
    some (.other, tail)
  | c :: rest =>
    let (tok, tail) := readTokenUntilStop [] (c :: rest)
    if tok == "true" || tok == "false" || tok == "null" then
      some (.other, tail)
    else if !tok.isEmpty && tok.all isDigitChar then
      match tok.toNat? with
      | some n => some (.nat n, tail)
      | none => some (.other, tail)
    else if !tok.isEmpty then
      some (.other, tail)
    else
      none
  | [] => none

private partial def parseJsonPairs (acc : List (String × JsonField)) (cs : List Char) :
    Option (List (String × JsonField)) :=
  match skipWs cs with
  | '}' :: _ => some acc.reverse
  | '"' :: rest => do
    let (k, tail1) ← parseJsonStringChars [] rest
    match skipWs tail1 with
    | ':' :: tail2 => do
      let (v, tail3) ← parseJsonValue tail2
      match skipWs tail3 with
      | ',' :: tail4 => parseJsonPairs ((k, v) :: acc) tail4
      | '}' :: _ => some (((k, v) :: acc).reverse)
      | _ => none
    | _ => none
  | _ => none

private def parseJsonObj (line : String) : Option (List (String × JsonField)) :=
  match skipWs line.toList with
  | '{' :: rest => parseJsonPairs [] rest
  | _ => none

private def lookupField (fields : List (String × JsonField)) (k : String) : Option JsonField :=
  (fields.find? (fun p => p.1 == k)).map (fun p => p.2)

private def getStrField (fields : List (String × JsonField)) (k : String) : Option String :=
  match lookupField fields k with
  | some (.str s) => some s
  | _ => none

private def getNatField (fields : List (String × JsonField)) (k : String) : Option Nat :=
  match lookupField fields k with
  | some (.nat n) => some n
  | _ => none

private def hexChar (n : Nat) : Char :=
  if n < 10 then Char.ofNat ('0'.toNat + n) else Char.ofNat ('a'.toNat + (n - 10))

private def jsonEscapeChar (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else if c == '\n' then "\\n"
  else if c == '\r' then "\\r"
  else if c == '\t' then "\\t"
  else if c.toNat < 32 then
    let n := c.toNat
    s!"\\u00{hexChar (n / 16)}{hexChar (n % 16)}"
  else
    String.singleton c

def jsonEscape (s : String) : String :=
  String.join (s.toList.map jsonEscapeChar)

def jsonString (s : String) : String :=
  s!"\"{jsonEscape s}\""

def renderState (s : State) : String :=
  s!"\{\"limit\":{s.limit},\"used\":{s.used},\"reserved\":{s.reserved}}"

def parseAction? (op : String) (amt : Nat) : Option Action :=
  match op with
  | "reserve" => some (.reserve amt)
  | "commit" => some (.commit amt)
  | "release" => some (.release amt)
  | _ => none

def renderObs (id : String) (opId : String) (accepted : Bool) (err : Option String) (s : State) : String :=
  let accStr := if accepted then "true" else "false"
  let errJson := match err with
    | some msg => jsonString msg
    | none => "null"
  s!"\{\"id\":{jsonString id},\"operation_id\":{jsonString opId},\"accepted\":{accStr},\"error\":{errJson},\"state\":{renderState s},\"effects\":[]}"

def stepOne (s : State) (seen : List (String × Action × Bool))
    (op : String) (stepId : String) (opId : String) (amtOpt : Option Nat) :
    (String × State × List (String × Action × Bool)) :=
  if opId.trim.isEmpty then
    (renderObs stepId opId false (some "INVALID_OPERATION_ID") s, s, seen)
  else
    match amtOpt with
    | some amt =>
      match parseAction? op amt with
      | some act =>
        let (s', accepted, err, seen') := stepWithRetry seen opId s act
        (renderObs stepId opId accepted err s', s', seen')
      | none =>
        (renderObs stepId opId false (some "UNSUPPORTED_OR_INVALID_ACTION") s, s, seen)
    | none =>
      (renderObs stepId opId false (some "UNSUPPORTED_OR_INVALID_ACTION") s, s, seen)

def stepLines (s : State) (seen : List (String × Action × Bool)) : List String → List String
  | [] => []
  | raw :: rest =>
    let line := raw.trim
    if line.isEmpty then
      stepLines s seen rest
    else if line.startsWith "{" then
      match parseJsonObj line with
      | some fields =>
        let stepId := (getStrField fields "step_id").getD ((getStrField fields "id").getD "malformed")
        let opId := (getStrField fields "operation_id").getD stepId
        let op := (getStrField fields "op").getD ""
        let amtOpt := getNatField fields "amount"
        let (obs, s', seen') := stepOne s seen op stepId opId amtOpt
        obs :: stepLines s' seen' rest
      | none =>
        renderObs "malformed" "malformed" false (some "MALFORMED_ACTION_LINE") s :: stepLines s seen rest
    else
      match line.splitOn " " with
      | [op, stepId, opId, amtStr] =>
        let (obs, s', seen') := stepOne s seen op stepId opId amtStr.toNat?
        obs :: stepLines s' seen' rest
      | [op, id, amtStr] =>
        let (obs, s', seen') := stepOne s seen op id id amtStr.toNat?
        obs :: stepLines s' seen' rest
      | _ =>
        renderObs "malformed" "malformed" false (some "MALFORMED_ACTION_LINE") s :: stepLines s seen rest

def parseInitHeader (header : String) : State :=
  let trimmed := header.trim
  if trimmed.startsWith "{" then
    match parseJsonObj trimmed with
    | some fields =>
      { limit := (getNatField fields "limit").getD 0
        used := (getNatField fields "used").getD 0
        reserved := (getNatField fields "reserved").getD 0 }
    | none => { limit := 0, used := 0, reserved := 0 }
  else
    match trimmed.splitOn " " with
    | [l, u, r] => { limit := l.toNat?.getD 0, used := u.toNat?.getD 0, reserved := r.toNat?.getD 0 }
    | _ => { limit := 0, used := 0, reserved := 0 }

def runLines (lines : List String) : String :=
  match lines with
  | header :: actions =>
    let init := parseInitHeader header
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
