/- Executable Lean 4 reference oracle for `Verifier.decide` using pure JSON stdin.
   Zero external dependencies; supports arbitrary delimiters, all check kinds,
   `_valid()` fields, structured approvals, and unbound required obligations. -/
import Verifier

open Verifier

namespace JsonParser

inductive JVal where
  | null
  | bool (b : Bool)
  | int (i : Int)
  | str (s : String)
  | arr (xs : List JVal)
  | obj (kvs : List (String × JVal))
  deriving Repr

def skipWs (chars : List Char) : List Char :=
  match chars with
  | c :: cs => if c == ' ' || c == '\n' || c == '\r' || c == '\t' then skipWs cs else chars
  | [] => []

def hexVal (c : Char) : Nat :=
  if '0' <= c && c <= '9' then c.toNat - '0'.toNat
  else if 'a' <= c && c <= 'f' then 10 + (c.toNat - 'a'.toNat)
  else if 'A' <= c && c <= 'F' then 10 + (c.toNat - 'A'.toNat)
  else 0

partial def parseStringChars (acc : List Char) : List Char → Option (String × List Char)
  | '"' :: cs => some (String.mk acc.reverse, cs)
  | '\\' :: 'n' :: cs => parseStringChars ('\n' :: acc) cs
  | '\\' :: 'r' :: cs => parseStringChars ('\r' :: acc) cs
  | '\\' :: 't' :: cs => parseStringChars ('\t' :: acc) cs
  | '\\' :: 'b' :: cs => parseStringChars ('\x08' :: acc) cs
  | '\\' :: 'f' :: cs => parseStringChars ('\x0c' :: acc) cs
  | '\\' :: '"' :: cs => parseStringChars ('"' :: acc) cs
  | '\\' :: '\\' :: cs => parseStringChars ('\\' :: acc) cs
  | '\\' :: '/' :: cs => parseStringChars ('/' :: acc) cs
  | '\\' :: 'u' :: d1 :: d2 :: d3 :: d4 :: cs =>
    let cp := (((hexVal d1 * 16 + hexVal d2) * 16) + hexVal d3) * 16 + hexVal d4
    parseStringChars (Char.ofNat cp :: acc) cs
  | c :: cs => parseStringChars (c :: acc) cs
  | [] => none

partial def parseDigits (acc : Nat) : List Char → (Nat × List Char × Bool)
  | c :: cs =>
    if '0' <= c && c <= '9' then
      let (res, rest, _) := parseDigits (acc * 10 + (c.toNat - '0'.toNat)) cs
      (res, rest, true)
    else (acc, c :: cs, false)
  | [] => (acc, [], false)

def skipFracExp (cs : List Char) : List Char :=
  let cs1 := match cs with
    | '.' :: rest => let (_, r, _) := parseDigits 0 rest; r
    | _ => cs
  match cs1 with
  | 'e' :: '+' :: rest | 'E' :: '+' :: rest
  | 'e' :: '-' :: rest | 'E' :: '-' :: rest
  | 'e' :: rest | 'E' :: rest => let (_, r, _) := parseDigits 0 rest; r
  | _ => cs1

mutual
partial def parseVal (chars : List Char) : Option (JVal × List Char) :=
  match skipWs chars with
  | 'n' :: 'u' :: 'l' :: 'l' :: cs => some (.null, cs)
  | 't' :: 'r' :: 'u' :: 'e' :: cs => some (.bool true, cs)
  | 'f' :: 'a' :: 'l' :: 's' :: 'e' :: cs => some (.bool false, cs)
  | '"' :: cs =>
    match parseStringChars [] cs with
    | some (s, rest) => some (.str s, rest)
    | none => none
  | '[' :: cs => parseArray [] (skipWs cs)
  | '{' :: cs => parseObject [] (skipWs cs)
  | '-' :: cs =>
    let (n, rest, ok) := parseDigits 0 cs
    if ok then
      let rest2 := skipFracExp rest
      if rest2.length == rest.length then some (.int (- (Int.ofNat n)), rest)
      else some (.null, rest2)
    else none
  | cs =>
    let (n, rest, ok) := parseDigits 0 cs
    if ok then
      let rest2 := skipFracExp rest
      if rest2.length == rest.length then some (.int (Int.ofNat n), rest)
      else some (.null, rest2)
    else none

partial def parseArray (acc : List JVal) (chars : List Char) : Option (JVal × List Char) :=
  match chars with
  | ']' :: cs => some (.arr acc.reverse, cs)
  | _ =>
    match parseVal chars with
    | some (v, rest) =>
      match skipWs rest with
      | ',' :: cs2 => parseArray (v :: acc) (skipWs cs2)
      | ']' :: cs2 => some (.arr (v :: acc).reverse, cs2)
      | _ => none
    | none => none

partial def parseObject (acc : List (String × JVal)) (chars : List Char) : Option (JVal × List Char) :=
  match chars with
  | '}' :: cs => some (.obj acc.reverse, cs)
  | '"' :: cs =>
    match parseStringChars [] cs with
    | some (k, rest1) =>
      match skipWs rest1 with
      | ':' :: rest2 =>
        match parseVal rest2 with
        | some (v, rest3) =>
          match skipWs rest3 with
          | ',' :: cs2 => parseObject ((k, v) :: acc) (skipWs cs2)
          | '}' :: cs2 => some (.obj ((k, v) :: acc).reverse, cs2)
          | _ => none
        | none => none
      | _ => none
    | none => none
  | _ => none
end

def parse (s : String) : Option JVal :=
  match parseVal s.toList with
  | some (v, _) => some v
  | none => none

def getField (v : JVal) (k : String) : Option JVal :=
  match v with
  | .obj kvs => (kvs.find? (fun p => p.1 == k)).map (fun p => p.2)
  | _ => none

def asStr (v : JVal) (default : String := "") : String :=
  match v with
  | .str s => s
  | _ => default

def asOptStr (v : Option JVal) : Option String :=
  match v with
  | some (.str s) => some s
  | _ => none

def asBool (v : Option JVal) (default : Bool := false) : Bool :=
  match v with
  | some (.bool b) => b
  | _ => default

def asStrList (v : Option JVal) : List String :=
  match v with
  | some (.arr xs) => xs.filterMap (fun x => match x with | .str s => some s | _ => none)
  | _ => []

end JsonParser

open JsonParser

def parseVerdict (s : String) : Verdict :=
  match s with
  | "pass" => .pass
  | "fail" => .fail
  | _ => .inconclusive

def splitMethodTokens (s : String) : List String :=
  let replaced := s.map (fun c => if c == '+' || c == ',' || c == '/' || c == '|' || c == '\t' then ' ' else c)
  (replaced.splitOn " ").filterMap (fun tok =>
    let t := tok.trim.toLower
    if t.isEmpty then none else some t)

def decodeCheckSpec (v : JVal) : Option CheckSpec :=
  match getField v "id", getField v "kind" with
  | some (.str cid), some (.str kindS) =>
    let mc := match getField v "min_count" with
      | some (.int i) => if i ≥ 0 then i.toNat else 1
      | _ => 1
    some { id := cid, kind := kindS, minCount := mc }
  | _, _ => none

def decodeEvidence (v : JVal) : Option Evidence :=
  match v with
  | .obj _ =>
    match getField v "id" with
    | some (.str eid) =>
      let pd := match getField v "plan" with | some (.str s) => s | _ => ""
      let kindS := match getField v "kind" with | some (.str s) => s | _ => ""
      let status := match getField v "status" with | some (.str s) => parseVerdict s | _ => .inconclusive
      let (cnt, cntValid) := match getField v "count" with
        | some (.int i) => if i ≥ 0 then (i.toNat, true) else (0, false)
        | _ => (0, false)
      let sumOk := match getField v "summary" with
        | some (.str s) => !s.trim.isEmpty
        | _ => false
      let (detOk, witnesses, evType, certExec, leanRcptOk, tlcExh) :=
        match getField v "details" with
        | none => (true, [], "none", false, false, false)
        | some det@(.obj _) =>
          let ws := asStrList (getField det "witnesses")
          let et := asStr (getField det "evidence_type" |>.getD (.str "none")) "none"
          let ce := asBool (getField det "certified_execution") false
          let lOk := asBool (getField det "lean_receipt_ok") false
          let tExh := asStr (getField det "mode" |>.getD (.str "")) == "exhaustive_bfs"
          (true, ws, et, ce, lOk, tExh)
        | some _ => (false, [], "none", false, false, false)
      some {
        id := eid
        planDigest := pd
        kind := kindS
        status := status
        count := cnt
        countValid := cntValid
        summaryNonEmpty := sumOk
        detailsValid := detOk
        witnesses := witnesses
        evidenceType := evType
        certifiedExecution := certExec
        leanReceiptOk := leanRcptOk
        tlcExhaustive := tlcExh
      }
    | _ => none
  | _ => none

def decodeApproval (v : JVal) : Option ApprovalRecord :=
  match v with
  | .obj _ =>
    some {
      invId := match getField v "inv_id" with | some (.str s) => s | _ => ""
      author := match getField v "author" with | some (.str s) => s | _ => ""
      approver := match getField v "approver" with | some (.str s) => s | _ => ""
      expired := asBool (getField v "expired") true
      digestValid := asBool (getField v "digest_valid") false
      invariantPresent := asBool (getField v "invariant_present") false
      decisionApproved := asBool (getField v "decision_approved") false
    }
  | _ => none

def decodeObligation (v : JVal) : Option Obligation :=
  match getField v "id", getField v "invariant_id" with
  | some (.str oid), some (.str invId) =>
    let reqId := match getField v "requirement_id" with | some (.str s) => some s | _ => none
    let methodStr := match getField v "method" with | some (.str s) => s | _ => "verify"
    let mc := match getField v "min_count" with
      | some (.int i) => if i ≥ 0 then i.toNat else 1
      | _ => 1
    some {
      id := oid
      invariantId := invId
      requirementId := reqId
      methodTokens := splitMethodTokens methodStr
      checks := asStrList (getField v "checks")
      negativeControls := asStrList (getField v "negative_controls")
      witnesses := asStrList (getField v "witnesses")
      minCount := mc
      critical := asBool (getField v "critical") true
    }
  | _, _ => none

def decodeScenario (root : JVal) : Plan × List Evidence :=
  let planObj := (getField root "plan").getD .null
  let planDig := asStr ((getField planObj "digest").getD .null) ""
  let compDig := asStr ((getField root "computed_digest").getD (.str planDig)) planDig
  let subj := asStr ((getField planObj "subject").getD .null) ""
  let actSubj := asStr ((getField root "actual_subject").getD (.str subj)) subj
  let scopeS := asStr ((getField planObj "scope").getD (.str "full")) "full"
  let checks := match getField planObj "checks" with
    | some (.arr xs) => xs.filterMap decodeCheckSpec
    | _ => []
  let approvals := match getField root "approvals" with
    | some (.arr xs) => xs.filterMap decodeApproval
    | _ => []
  let ass? := match getField planObj "assurance" with
    | some ass@(.obj _) =>
      let enforced := asStr ((getField ass "mode").getD (.str "observe")) == "enforce"
      let declInvs := match getField ass "invariants" with
        | some a@(.arr _) => some (asStrList (some a))
        | _ => none
      let declReqs := match getField ass "requirements" with
        | some a@(.arr _) => some (asStrList (some a))
        | _ => none
      let appReq := match getField ass "approvals_dir" with | some (.str _) => true | _ => false
      let appDirOk := asBool (getField ass "approvals_dir_exists") false
      let obs := match getField ass "obligations" with
        | some (.arr xs) => xs.filterMap decodeObligation
        | _ => []
      let unb := asStrList (getField ass "unbound_required_obligations")
      some {
        enforced := enforced
        declaredInvs := declInvs
        declaredReqs := declReqs
        approvalsRequired := appReq
        approvalsDirOk := appDirOk
        approvals := approvals
        obligations := obs
        unboundRequiredObligations := unb
      }
    | _ => none
  let evs := match getField root "evidence" with
    | some (.arr xs) => xs.filterMap decodeEvidence
    | _ => []
  ({
    planDigest := planDig
    computedDigest := compDig
    subject := subj
    actualSubject := actSubj
    fullScope := (scopeS == "full")
    checks := checks
    assurance := ass?
  }, evs)

def verdictStr (v : Verdict) : String :=
  match v with
  | .pass => "pass"
  | .fail => "fail"
  | .inconclusive => "inconclusive"

partial def readAll (stdin : IO.FS.Stream) (acc : List String) : IO String := do
  let chunk ← stdin.getLine
  if chunk.isEmpty then
    return String.join acc.reverse
  else
    readAll stdin (chunk :: acc)

def main : IO Unit := do
  let stdin ← IO.getStdin
  let raw ← readAll stdin []
  match JsonParser.parse raw with
  | none => IO.println "{\"verdict\":\"inconclusive\"}"
  | some root =>
    let (p, evs) := decodeScenario root
    let v := decide p evs
    IO.println s!"\{\"verdict\":\"{verdictStr v}\"}"
