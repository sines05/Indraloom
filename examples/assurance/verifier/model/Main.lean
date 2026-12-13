/- Executable Lean 4 reference oracle for `Verifier.decide`.
   Reads line-oriented records from stdin:
     PLAN|<planDigest>|<computedDigest>|<subject>|<actualSubject>|<fullScope:0/1>|<enforced:none/0/1>|<declaredInvs:none/csv>|<declaredReqs:none/csv>|<approvalsReq:0/1>|<approvalsDirOk:0/1>
     CHECK|<id>|<kind>|<minCount>
     APPROVAL|<invId>|<status:valid/missing/selfApproved/invalid>
     EVIDENCE|<id>|<planDigest>|<kind>|<status:pass/fail/inconclusive>|<count>|<witnessesCsv>|<evidenceType>|<certified:0/1>
     OBLIGATION|<id>|<invId>|<reqIdOrEmpty>|<methodCsv>|<checksCsv>|<negCsv>|<witnessesCsv>|<minCount>|<critical:0/1>
   Emits {"verdict":"pass"|"fail"|"inconclusive"} on stdout. -/
import Verifier

open Verifier

def parseCsv (s : String) : List String :=
  if s.isEmpty then [] else s.splitOn ","

def parseOptList (s : String) : Option (List String) :=
  if s == "__NONE__" then none else some (parseCsv s)

def parseCheckKind (s : String) : CheckKind :=
  match s with
  | "command" => .command
  | "plugin" => .plugin
  | "property" => .property
  | "lean" => .lean
  | "tlc" => .tlc
  | "z3" => .z3
  | "alignment" => .alignment
  | "mutation" => .mutation
  | "fault" => .fault
  | "stateful" => .stateful
  | "metamorphic" => .metamorphic
  | "differential" => .differential
  | "hypothesis" => .hypothesis
  | "python_mutation" => .python_mutation
  | "calibration" => .calibration
  | _ => .other

def parseEvidenceType (s : String) : EvidenceType :=
  match s with
  | "lean_proof_receipt" => .lean_proof_receipt
  | "tlc_model_check" => .tlc_model_check
  | "z3_smt" => .z3_smt
  | "spec_quality" => .spec_quality
  | "none" => .none
  | "" => .none
  | _ => .other

def parseVerdict (s : String) : Verdict :=
  match s with
  | "pass" => .pass
  | "fail" => .fail
  | _ => .inconclusive

def parseApprovalStatus (s : String) : ApprovalStatus :=
  match s with
  | "valid" => .valid
  | "selfApproved" => .selfApproved
  | "invalid" => .invalid
  | _ => .missing

def parseBoolFlag (s : String) : Bool :=
  s == "1" || s == "true"

def parseAllLines (lines : List String) : Plan × List Evidence :=
  let initPlan : Plan := {
    planDigest := ""
    computedDigest := ""
    subject := ""
    actualSubject := ""
    fullScope := true
    checks := []
    assurance := none
  }
  let initAss : AssurancePolicy := {
    enforced := false
    declaredInvs := none
    declaredReqs := none
    approvalsRequired := false
    approvalsDirOk := true
    approvals := []
    obligations := []
  }
  let (hasAss, pBase, assBase, checksRev, appsRev, evsRev, obsRev) :=
    lines.foldl
      (fun (st : Bool × Plan × AssurancePolicy × List CheckSpec × List (String × ApprovalStatus) × List Evidence × List Obligation) raw =>
        let (ha, p, ap, cks, aps, evs, obs) := st
        let line := raw.trim
        if line.isEmpty then st
        else
          match line.splitOn "|" with
          | ["PLAN", pd, cd, subj, actSubj, fullS, enfS, invsS, reqsS, appReqS, appDirS] =>
            let p' : Plan := {
              p with
              planDigest := pd
              computedDigest := cd
              subject := subj
              actualSubject := actSubj
              fullScope := parseBoolFlag fullS
            }
            if enfS == "none" then
              (false, p', ap, cks, aps, evs, obs)
            else
              let ap' : AssurancePolicy := {
                ap with
                enforced := parseBoolFlag enfS
                declaredInvs := parseOptList invsS
                declaredReqs := parseOptList reqsS
                approvalsRequired := parseBoolFlag appReqS
                approvalsDirOk := parseBoolFlag appDirS
              }
              (true, p', ap', cks, aps, evs, obs)
          | ["CHECK", cid, kindS, mcS] =>
            let ck : CheckSpec := { id := cid, kind := parseCheckKind kindS, minCount := mcS.toNat?.getD 1 }
            (ha, p, ap, ck :: cks, aps, evs, obs)
          | ["APPROVAL", invId, stS] =>
            (ha, p, ap, cks, (invId, parseApprovalStatus stS) :: aps, evs, obs)
          | ["EVIDENCE", eid, pd, kindS, statusS, cntS, witS, evTypeS, certS] =>
            let ev : Evidence := {
              id := eid
              planDigest := pd
              kind := parseCheckKind kindS
              status := parseVerdict statusS
              count := cntS.toNat?.getD 0
              witnesses := parseCsv witS
              evidenceType := parseEvidenceType evTypeS
              certifiedExecution := parseBoolFlag certS
            }
            (ha, p, ap, cks, aps, ev :: evs, obs)
          | ["OBLIGATION", oid, invId, reqS, methS, chksS, negS, witS, mcS, critS] =>
            let ob : Obligation := {
              id := oid
              invariantId := invId
              requirementId := if reqS.isEmpty then none else some reqS
              methodTokens := parseCsv methS
              checks := parseCsv chksS
              negativeControls := parseCsv negS
              witnesses := parseCsv witS
              minCount := mcS.toNat?.getD 1
              critical := parseBoolFlag critS
            }
            (ha, p, ap, cks, aps, evs, ob :: obs)
          | _ => st)
      (false, initPlan, initAss, [], [], [], [])
  let pol? :=
    if hasAss then
      some { assBase with approvals := appsRev.reverse, obligations := obsRev.reverse }
    else none
  ({ pBase with checks := checksRev.reverse, assurance := pol? }, evsRev.reverse)

def verdictStr (v : Verdict) : String :=
  match v with
  | .pass => "pass"
  | .fail => "fail"
  | .inconclusive => "inconclusive"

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
  let (p, evs) := parseAllLines lines
  let v := decide p evs
  IO.println s!"\{\"verdict\":\"{verdictStr v}\"}"
