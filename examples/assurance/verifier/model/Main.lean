/- Executable Lean 4 reference oracle for `Verifier.decide` using strict JSON stdin.
   Zero external dependencies; supports UTF-16 surrogate pairs, Unicode whitespace,
   duplicate-key & trailing-garbage rejection, strict array element decoding, all
   check kinds, `_valid()` fields, structured approvals, and unbound required obligations. -/
import Verifier

open Verifier

namespace JsonParser

inductive JVal where
  | null
  | bool (b : Bool)
  | int (i : Int)
  | floatNum
  | str (s : String)
  | arr (xs : List JVal)
  | obj (kvs : List (String × JVal))
  deriving Repr

def skipWs (chars : List Char) : List Char :=
  match chars with
  | c :: cs => if c == ' ' || c == '\n' || c == '\r' || c == '\t' then skipWs cs else chars
  | [] => []

def hexVal? (c : Char) : Option Nat :=
  if '0' <= c && c <= '9' then some (c.toNat - '0'.toNat)
  else if 'a' <= c && c <= 'f' then some (10 + (c.toNat - 'a'.toNat))
  else if 'A' <= c && c <= 'F' then some (10 + (c.toNat - 'A'.toNat))
  else none

def decodeHex4 (d1 d2 d3 d4 : Char) : Option Nat := do
  let n1 ← hexVal? d1
  let n2 ← hexVal? d2
  let n3 ← hexVal? d3
  let n4 ← hexVal? d4
  pure (((n1 * 16 + n2) * 16 + n3) * 16 + n4)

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
    match decodeHex4 d1 d2 d3 d4 with
    | none => none
    | some cp1 =>
      if 0xD800 <= cp1 && cp1 <= 0xDBFF then
        match cs with
        | '\\' :: 'u' :: e1 :: e2 :: e3 :: e4 :: rest =>
          match decodeHex4 e1 e2 e3 e4 with
          | none => none
          | some cp2 =>
            if 0xDC00 <= cp2 && cp2 <= 0xDFFF then
              let combined := 0x10000 + ((cp1 - 0xD800) * 1024) + (cp2 - 0xDC00)
              parseStringChars (Char.ofNat combined :: acc) rest
            else
              none
        | _ => none
      else if 0xDC00 <= cp1 && cp1 <= 0xDFFF then
        none
      else
        parseStringChars (Char.ofNat cp1 :: acc) cs
  | '\\' :: _ => none
  | c :: cs =>
    if c.toNat < 32 then none
    else parseStringChars (c :: acc) cs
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
      else some (.floatNum, rest2)
    else none
  | cs =>
    let (n, rest, ok) := parseDigits 0 cs
    if ok then
      let rest2 := skipFracExp rest
      if rest2.length == rest.length then some (.int (Int.ofNat n), rest)
      else some (.floatNum, rest2)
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
      if acc.any (fun p => p.1 == k) then
        none
      else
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
  | some (v, rest) =>
    if (skipWs rest).isEmpty then some v else none
  | none => none

def getField (v : JVal) (k : String) : Option JVal :=
  match v with
  | .obj kvs => (kvs.find? (fun p => p.1 == k)).map (fun p => p.2)
  | _ => none

def asStr (v : JVal) (default : String := "") : String :=
  match v with
  | .str s => s
  | _ => default

def asBool (v : Option JVal) (default : Bool := false) : Bool :=
  match v with
  | some (.bool b) => b
  | _ => default

def asStrListStrict? (v : Option JVal) : Option (List String) :=
  match v with
  | none => some []
  | some (.arr xs) =>
    xs.foldr
      (fun x acc =>
        match x, acc with
        | .str s, some rest => some (s :: rest)
        | _, _ => none)
      (some [])
  | _ => none

def decodeListStrict {α : Type} (f : JVal → Option α) (v : Option JVal) : Option (List α) :=
  match v with
  | none => some []
  | some (.arr xs) =>
    xs.foldr
      (fun x acc =>
        match f x, acc with
        | some item, some rest => some (item :: rest)
        | _, _ => none)
      (some [])
  | _ => none

end JsonParser

open JsonParser

def isUnicodeWs (c : Char) : Bool :=
  let n := c.toNat
  c == ' ' || c == '\n' || c == '\r' || c == '\t' ||
  n == 0x000B || n == 0x000C || n == 0x001C || n == 0x001D || n == 0x001E || n == 0x001F ||
  n == 0x0085 || n == 0x00A0 || n == 0x1680 ||
  (0x2000 <= n && n <= 0x200A) ||
  n == 0x2028 || n == 0x2029 || n == 0x202F || n == 0x205F || n == 0x3000 || n == 0xFEFF

def hasNonUnicodeWs (s : String) : Bool :=
  s.toList.any (fun c => !isUnicodeWs c)

def trimUnicodeStr (s : String) : String :=
  let rec dropLeft : List Char → List Char
    | [] => []
    | c :: cs => if isUnicodeWs c then dropLeft cs else c :: cs
  let left := dropLeft s.toList
  let right := (dropLeft left.reverse).reverse
  String.mk right

def parseVerdict (s : String) : Verdict :=
  match s with
  | "pass" => .pass
  | "fail" => .fail
  | _ => .inconclusive

def splitMethodTokens (s : String) : List String :=
  let replaced := s.map (fun c =>
    if c == '+' || c == ',' || c == '/' || c == '|' || isUnicodeWs c then ' ' else c)
  (replaced.splitOn " ").filterMap (fun tok =>
    let t := (trimUnicodeStr tok).toLower
    if t.isEmpty then none else some t)

def decodeCheckSpec (v : JVal) : Option CheckSpec :=
  match v with
  | .obj _ =>
    match getField v "id", getField v "kind" with
    | some (.str cid), some (.str kindS) =>
      match getField v "min_count" with
      | none => some { id := cid, kind := kindS, minCount := 1 }
      | some (.int i) =>
        if i ≥ 0 then some { id := cid, kind := kindS, minCount := i.toNat } else none
      | _ => none
    | _, _ => none
  | _ => none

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
        | some (.str s) => hasNonUnicodeWs s
        | _ => false
      let (detOk, witnesses, evType, certExec, leanRcptOk, tlcExh) :=
        match getField v "details" with
        | none => (true, [], "none", false, false, false)
        | some det@(.obj _) =>
          match asStrListStrict? (getField det "witnesses") with
          | none => (false, [], "none", false, false, false)
          | some ws =>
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
      author := trimUnicodeStr (match getField v "author" with | some (.str s) => s | _ => "")
      approver := trimUnicodeStr (match getField v "approver" with | some (.str s) => s | _ => "")
      expired := asBool (getField v "expired") true
      digestValid := asBool (getField v "digest_valid") false
      invariantPresent := asBool (getField v "invariant_present") false
      decisionApproved := asBool (getField v "decision_approved") false
    }
  | _ => none

def decodeObligation (v : JVal) : Option Obligation :=
  match v with
  | .obj _ =>
    match getField v "id", getField v "invariant_id" with
    | some (.str oid), some (.str invId) =>
      if !(hasNonUnicodeWs oid) || !(hasNonUnicodeWs invId) then
        none
      else
        let reqOpt : Option (Option String) := match getField v "requirement_id" with
          | none => some none
          | some .null => some none
          | some (.str s) => some (some s)
          | _ => none
        let mcOpt : Option Nat := match getField v "min_count" with
          | none => some 1
          | some (.int i) => if i ≥ 1 then some i.toNat else none
          | _ => none
        match reqOpt, mcOpt,
              asStrListStrict? (getField v "checks"),
              asStrListStrict? (getField v "negative_controls"),
              asStrListStrict? (getField v "witnesses") with
        | some reqId, some mc, some chks, some negs, some wits =>
          let methodStr := match getField v "method" with | some (.str s) => s | _ => "verify"
          some {
            id := oid
            invariantId := invId
            requirementId := reqId
            methodTokens := splitMethodTokens methodStr
            checks := chks
            negativeControls := negs
            witnesses := wits
            minCount := mc
            critical := asBool (getField v "critical") true
          }
        | _, _, _, _, _ => none
    | _, _ => none
  | _ => none

def decodeScenario (root : JVal) : Option (Plan × List Evidence) :=
  match root with
  | .obj _ =>
    match getField root "plan" with
    | some planObj@(.obj _) =>
      let planDig := asStr ((getField planObj "digest").getD .null) ""
      let compDig := asStr ((getField root "computed_digest").getD (.str planDig)) planDig
      let subj := asStr ((getField planObj "subject").getD .null) ""
      let actSubj := asStr ((getField root "actual_subject").getD (.str subj)) subj
      let scopeS := asStr ((getField planObj "scope").getD (.str "full")) "full"
      match decodeListStrict decodeCheckSpec (getField planObj "checks"),
            decodeListStrict decodeApproval (getField root "approvals"),
            decodeListStrict decodeEvidence (getField root "evidence") with
      | some checks, some approvals, some evs =>
        let assOpt? : Option (Option AssurancePolicy) :=
          match getField planObj "assurance" with
          | none => some none
          | some .null => some none
          | some ass@(.obj _) =>
            let enforced := asStr ((getField ass "mode").getD (.str "observe")) == "enforce"
            let declInvsOpt : Option (Option (List String)) := match getField ass "invariants" with
              | none => some none
              | some a@(.arr _) => (asStrListStrict? (some a)).map some
              | _ => none
            let declReqsOpt : Option (Option (List String)) := match getField ass "requirements" with
              | none => some none
              | some a@(.arr _) => (asStrListStrict? (some a)).map some
              | _ => none
            let appReq := match getField ass "approvals_dir" with | some (.str _) => true | _ => false
            let appDirOk := asBool (getField ass "approvals_dir_exists") false
            match declInvsOpt, declReqsOpt,
                  decodeListStrict decodeObligation (getField ass "obligations"),
                  asStrListStrict? (getField ass "unbound_required_obligations") with
            | some declInvs, some declReqs, some obs, some unb =>
              some (some {
                enforced := enforced
                declaredInvs := declInvs
                declaredReqs := declReqs
                approvalsRequired := appReq
                approvalsDirOk := appDirOk
                approvals := approvals
                obligations := obs
                unboundRequiredObligations := unb
              })
            | _, _, _, _ => none
          | some _ => none
        match assOpt? with
        | none => none
        | some ass? =>
          some ({
            planDigest := planDig
            computedDigest := compDig
            subject := subj
            actualSubject := actSubj
            fullScope := (scopeS == "full")
            checks := checks
            assurance := ass?
          }, evs)
      | _, _, _ => none
    | _ => none
  | _ => none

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
    match decodeScenario root with
    | none => IO.println "{\"verdict\":\"inconclusive\"}"
    | some (p, evs) =>
      let v := decide p evs
      IO.println s!"\{\"verdict\":\"{verdictStr v}\"}"
