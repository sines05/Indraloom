/- Formal specification of Indraloom's core verification decision (`decide`) and
   v2 assurance obligation evaluator (`evaluate_obligations`), with 14 constructive
   theorems proving fail-closed behavior and monotonicity under Lean 4.16.0.

   Trusted Preprocessing Base (Python `core.py` / `obligations.py` / `Main.lean`):
   - Lean verifies decision closure, subject/digest matching, stale plan rejection,
     duplicate/empty/malformed evidence, method-kind alignment, contradictory/unbound
     obligations, and obligation monotonicity over the decoded model.
   - Python / JSON decoder boundaries precompute cryptographic hashes (`digestValid`),
     approval timestamps/revocation (`expired`), HMAC signatures, and live tool
     certification (`certifiedExecution`, `leanReceiptOk`, `tlcExhaustive`). -/

namespace Verifier

inductive Verdict where
  | pass
  | fail
  | inconclusive
  deriving Repr, DecidableEq, BEq

def combineVerdicts (a b : Verdict) : Verdict :=
  match a, b with
  | .fail, _ => .fail
  | _, .fail => .fail
  | .inconclusive, _ => .inconclusive
  | _, .inconclusive => .inconclusive
  | .pass, .pass => .pass

structure CheckSpec where
  id : String
  kind : String
  minCount : Nat
  deriving Repr, DecidableEq, BEq

structure Evidence where
  id : String
  planDigest : String
  kind : String
  status : Verdict
  count : Nat
  countValid : Bool
  summaryNonEmpty : Bool
  detailsValid : Bool
  witnesses : List String
  evidenceType : String
  certifiedExecution : Bool
  leanReceiptOk : Bool
  tlcExhaustive : Bool
  deriving Repr, DecidableEq, BEq

structure ApprovalRecord where
  invId : String
  author : String
  approver : String
  expired : Bool
  digestValid : Bool
  invariantPresent : Bool
  decisionApproved : Bool
  deriving Repr, DecidableEq, BEq

structure Obligation where
  id : String
  invariantId : String
  requirementId : Option String
  methodTokens : List String
  checks : List String
  negativeControls : List String
  witnesses : List String
  minCount : Nat
  critical : Bool
  deriving Repr, DecidableEq, BEq

structure AssurancePolicy where
  enforced : Bool
  declaredInvs : Option (List String)
  declaredReqs : Option (List String)
  approvalsRequired : Bool
  approvalsDirOk : Bool
  approvals : List ApprovalRecord
  obligations : List Obligation
  unboundRequiredObligations : List String
  deriving Repr, DecidableEq, BEq

structure Plan where
  planDigest : String
  computedDigest : String
  subject : String
  actualSubject : String
  fullScope : Bool
  checks : List CheckSpec
  assurance : Option AssurancePolicy
  deriving Repr, DecidableEq, BEq

def lookupCheck (checks : List CheckSpec) (cid : String) : Option CheckSpec :=
  checks.find? (fun c => c.id == cid)

def lookupEvidence (evList : List Evidence) (cid : String) : Option Evidence :=
  evList.find? (fun e => e.id == cid)

def isValidApproval (r : ApprovalRecord) : Bool :=
  r.decisionApproved &&
  r.invariantPresent &&
  r.digestValid &&
  !r.expired &&
  !(r.approver.trim.isEmpty) &&
  r.approver.trim == r.approver &&
  r.author.trim != r.approver.trim

def hasValidApproval (approvals : List ApprovalRecord) (invId : String) : Bool :=
  approvals.any (fun r => r.invId == invId && isValidApproval r)

def evalSingleEvidence (p : Plan) (ev : Evidence) (seen : List String) : Verdict × List String :=
  if seen.contains ev.id then
    (.inconclusive, seen)
  else
    match lookupCheck p.checks ev.id with
    | none => (.inconclusive, seen)
    | some spec =>
      let seen' := ev.id :: seen
      if ev.planDigest != p.planDigest || ev.kind != spec.kind ||
         !ev.summaryNonEmpty || !ev.detailsValid || !ev.countValid ||
         (ev.status == .pass && ev.count < spec.minCount) then
        (.inconclusive, seen')
      else
        match ev.status with
        | .fail => (.fail, seen')
        | .inconclusive => (.inconclusive, seen')
        | .pass => (.pass, seen')

def evalEvidenceList (p : Plan) (evList : List Evidence) : Verdict × List String :=
  evList.foldl
    (fun (acc : Verdict × List String) ev =>
      let (vStep, seen') := evalSingleEvidence p ev acc.2
      (combineVerdicts acc.1 vStep, seen'))
    (.pass, [])

def evalCore (p : Plan) (evList : List Evidence) : Verdict :=
  let vChecks := if p.checks.isEmpty then .inconclusive else .pass
  let vSubj := if p.subject == p.actualSubject then .pass else .inconclusive
  let vDig := if p.planDigest == p.computedDigest then .pass else .inconclusive
  let (vEv, seen) := evalEvidenceList p evList
  let vMissing :=
    if p.checks.all (fun c => seen.contains c.id) then .pass else .inconclusive
  combineVerdicts vChecks
    (combineVerdicts vSubj
      (combineVerdicts vDig
        (combineVerdicts vEv vMissing)))

def behavioralKinds : List String :=
  ["command", "plugin", "junit", "property", "hypothesis", "stateful", "fault",
   "alignment", "golden", "regression", "calibration", "mutation",
   "python_mutation", "semantic_mutation", "history", "custom", "metamorphic", "differential", "visual", "browser", "journey"]

def isFormalToken (tok : String) : Bool :=
  tok == "lean" || tok == "theorem_proving" ||
  tok == "tlc" || tok == "model_checking" ||
  tok == "z3" || tok == "smt"

def isBehavioralToken (tok : String) : Bool :=
  tok == "alignment" || tok == "property" || tok == "mutation" ||
  tok == "fault" || tok == "stateful" || tok == "metamorphic" ||
  tok == "differential" || tok == "browser" || tok == "journey" ||
  tok == "calibration" || tok == "schedule" || tok == "visual" ||
  tok == "boundary" || tok == "conservation" || tok == "idempotency" ||
  tok == "sqlite" || tok == "observer" || tok == "command" ||
  tok == "verify" || tok == "plugin" || tok == "unit" ||
  tok == "schema" || tok == "review" || tok == "links_schema" ||
  tok == "full_verify" || tok == "mutation_matrix" || tok == "history"

def isKnownMethodToken (tok : String) : Bool :=
  isFormalToken tok || isBehavioralToken tok

def checkSatisfiesMethod (tok : String) (ev : Evidence) : Bool :=
  if tok == "lean" || tok == "theorem_proving" then
    ev.kind == "lean" ||
      (ev.kind == "plugin" && ev.evidenceType == "lean_proof_receipt" &&
       ev.certifiedExecution && ev.leanReceiptOk)
  else if tok == "tlc" || tok == "model_checking" then
    ev.kind == "tlc" ||
      (ev.kind == "plugin" && ev.evidenceType == "tlc_model_check" &&
       ev.certifiedExecution && ev.tlcExhaustive)
  else if tok == "z3" || tok == "smt" then
    ev.kind == "z3" ||
      (ev.kind == "plugin" &&
       (ev.evidenceType == "z3_smt" || ev.evidenceType == "spec_quality") &&
       ev.certifiedExecution)
  else if tok == "history" then ev.kind == "history"
  else if tok == "alignment" then ev.kind == "alignment"
  else if tok == "property" then ev.kind == "property" || ev.kind == "hypothesis" || ev.kind == "plugin"
  else if tok == "mutation" then
    ev.kind == "mutation" || ev.kind == "python_mutation" || ev.kind == "semantic_mutation" ||
    ev.kind == "calibration" || ev.kind == "plugin"
  else if tok == "fault" then ev.kind == "fault" || ev.kind == "plugin"
  else if tok == "stateful" then ev.kind == "stateful" || ev.kind == "plugin"
  else if tok == "metamorphic" then ev.kind == "metamorphic" || ev.kind == "plugin"
  else if tok == "differential" then ev.kind == "differential" || ev.kind == "plugin"
  else if tok == "browser" then ev.kind == "browser" || ev.kind == "plugin"
  else if tok == "journey" then ev.kind == "journey" || ev.kind == "plugin"
  else if tok == "calibration" then ev.kind == "calibration" || ev.kind == "plugin"
  else if tok == "visual" then ev.kind == "visual" || ev.kind == "plugin"
  else if tok == "schedule" then ev.kind == "fault" || ev.kind == "stateful" || ev.kind == "plugin"
  else if tok == "review" then ev.kind == "plugin" || ev.kind == "calibration"
  else if tok == "approval" then ev.kind == "plugin"
  else if tok == "mutation_matrix" then
    ev.kind == "python_mutation" || ev.kind == "semantic_mutation" || ev.kind == "mutation" || ev.kind == "calibration" || ev.kind == "plugin"
  else if tok == "full_verify" then
    ev.kind == "command" || ev.kind == "junit" || ev.kind == "plugin" || ev.kind == "property" ||
    ev.kind == "hypothesis" || ev.kind == "stateful" || ev.kind == "fault" || ev.kind == "alignment" ||
    ev.kind == "calibration" || ev.kind == "python_mutation" || ev.kind == "mutation" || ev.kind == "regression"
  else if tok == "examples" || tok == "example" || tok == "unit" || tok == "command" then
    ev.kind == "command" || ev.kind == "junit" || ev.kind == "plugin" || ev.kind == "golden" ||
    ev.kind == "regression" || ev.kind == "hypothesis" || ev.kind == "property"
  else if isBehavioralToken tok then behavioralKinds.contains ev.kind
  else false

def foldVerdicts {α : Type} (f : α → Verdict) (xs : List α) : Verdict :=
  xs.foldl (fun acc x => combineVerdicts acc (f x)) .pass

def evalPositiveCheck (p : Plan) (evMap : List Evidence) (minCount : Nat) (cid : String) : Verdict :=
  match lookupEvidence evMap cid with
  | none => .inconclusive
  | some ev =>
    if ev.planDigest != p.planDigest then .inconclusive
    else if ev.status == .fail then .fail
    else if ev.status != .pass || ev.count < minCount then .inconclusive
    else .pass

def passingChecksFor (p : Plan) (evMap : List Evidence) (minCount : Nat) (cids : List String) : List Evidence :=
  cids.filterMap (fun cid =>
    match lookupEvidence evMap cid with
    | some ev =>
      if ev.planDigest == p.planDigest && ev.status == .pass && ev.count ≥ minCount then some ev else none
    | none => none)

def evalNegativeControl (p : Plan) (evMap : List Evidence) (ncid : String) : Verdict :=
  match lookupEvidence evMap ncid with
  | none => .inconclusive
  | some ev =>
    if ev.planDigest != p.planDigest then .inconclusive
    else if ev.status == .fail then .fail
    else if ev.status != .pass then .inconclusive
    else .pass

def evalObligation (p : Plan) (pol : AssurancePolicy) (evList : List Evidence) (ob : Obligation) : Verdict :=
  let evMap := evList.filter (fun ev => (lookupCheck p.checks ev.id).isSome)
  let vScope := if ob.critical && !p.fullScope then .inconclusive else .pass
  let vInv :=
    match pol.declaredInvs with
    | some invs => if invs.contains ob.invariantId then .pass else .inconclusive
    | none => .pass
  let vReq :=
    match ob.requirementId, pol.declaredReqs with
    | some reqId, some reqs => if reqs.contains reqId then .pass else .inconclusive
    | _, _ => .pass
  let vApp :=
    if !pol.approvalsRequired then .pass
    else if !pol.approvalsDirOk then .inconclusive
    else if hasValidApproval pol.approvals ob.invariantId then .pass else .inconclusive
  let vEmptyChecks := if ob.checks.isEmpty then .inconclusive else .pass
  let vOverlap :=
    if ob.checks.any (fun c => ob.negativeControls.contains c) then .inconclusive else .pass
  let vPos := foldVerdicts (evalPositiveCheck p evMap ob.minCount) ob.checks
  let passing := passingChecksFor p evMap ob.minCount ob.checks
  let vEmptyMethod := if ob.methodTokens.isEmpty then .inconclusive else .pass
  let vMethod :=
    foldVerdicts
      (fun tok =>
        if !isKnownMethodToken tok then .inconclusive
        else if passing.isEmpty then .pass
        else if passing.any (fun ev => checkSatisfiesMethod tok ev) then .pass
        else .inconclusive)
      ob.methodTokens
  let vNeg := foldVerdicts (evalNegativeControl p evMap) ob.negativeControls
  let observedWitnesses := passing.foldl (fun acc ev => acc ++ ev.witnesses) []
  let vWitness :=
    if ob.witnesses.all (fun w => observedWitnesses.contains w) then .pass else .inconclusive
  combineVerdicts vScope
    (combineVerdicts vInv
      (combineVerdicts vReq
        (combineVerdicts vApp
          (combineVerdicts vEmptyChecks
            (combineVerdicts vOverlap
              (combineVerdicts vPos
                (combineVerdicts vEmptyMethod
                  (combineVerdicts vMethod
                    (combineVerdicts vNeg vWitness)))))))))

def evalAllObligations (p : Plan) (pol : AssurancePolicy) (evList : List Evidence) : Verdict :=
  let vObs := foldVerdicts (evalObligation p pol evList) pol.obligations
  let vUnbound := if pol.unboundRequiredObligations.isEmpty then .pass else .inconclusive
  combineVerdicts vObs vUnbound

def decide (p : Plan) (evList : List Evidence) : Verdict :=
  let coreV := evalCore p evList
  match p.assurance with
  | none => coreV
  | some pol =>
    if pol.enforced then
      combineVerdicts coreV (evalAllObligations p pol evList)
    else
      coreV

-- Helper lemmas

theorem combineVerdicts_left_non_pass (a b : Verdict) (h : a ≠ .pass) :
    combineVerdicts a b ≠ .pass := by
  cases a <;> cases b <;> simp_all [combineVerdicts]

theorem combineVerdicts_right_non_pass (a b : Verdict) (h : b ≠ .pass) :
    combineVerdicts a b ≠ .pass := by
  cases a <;> cases b <;> simp_all [combineVerdicts]

theorem foldl_combine_acc_non_pass {α : Type} (f : α → Verdict) (xs : List α) (acc : Verdict)
    (h : acc ≠ .pass) :
    xs.foldl (fun a x => combineVerdicts a (f x)) acc ≠ .pass := by
  induction xs generalizing acc with
  | nil => exact h
  | cons x tl ih =>
    simp only [List.foldl_cons]
    exact ih (combineVerdicts acc (f x)) (combineVerdicts_left_non_pass acc (f x) h)

theorem foldVerdicts_mem_non_pass {α : Type} (f : α → Verdict) (xs : List α) (x : α)
    (hx : x ∈ xs) (hxnp : f x ≠ .pass) :
    foldVerdicts f xs ≠ .pass := by
  have hgen : ∀ (ys : List α) (acc : Verdict), x ∈ ys →
      ys.foldl (fun a y => combineVerdicts a (f y)) acc ≠ .pass := by
    intro ys
    induction ys with
    | nil =>
      intro acc hmem
      contradiction
    | cons y tl ih =>
      intro acc hmem
      simp only [List.foldl_cons]
      rcases List.mem_cons.mp hmem with rfl | htl
      · exact foldl_combine_acc_non_pass f tl (combineVerdicts acc (f x))
          (combineVerdicts_right_non_pass acc (f x) hxnp)
      · exact ih (combineVerdicts acc (f y)) htl
  exact hgen xs .pass hx

theorem evalEvidenceList_acc_non_pass (p : Plan) (evList : List Evidence) (acc : Verdict)
    (seen : List String) (h : acc ≠ .pass) :
    (evList.foldl
      (fun (st : Verdict × List String) ev =>
        let (vStep, seen') := evalSingleEvidence p ev st.2
        (combineVerdicts st.1 vStep, seen'))
      (acc, seen)).1 ≠ .pass := by
  induction evList generalizing acc seen with
  | nil => exact h
  | cons ev tl ih =>
    simp only [List.foldl_cons]
    exact ih (combineVerdicts acc (evalSingleEvidence p ev seen).1)
      (evalSingleEvidence p ev seen).2
      (combineVerdicts_left_non_pass acc _ h)

def filterEvidence (p : Plan) (evList : List Evidence) : List Evidence :=
  evList.filter (fun x => (lookupCheck p.checks x.id).isSome)

def AllMatchingAreCommand (evList : List Evidence) (cid : String) : Prop :=
  ∀ (e : Evidence), e ∈ evList → e.id = cid → e.kind = "command"

def AllApprovalsSelf (approvals : List ApprovalRecord) (invId : String) : Prop :=
  ∀ (r : ApprovalRecord), r ∈ approvals → r.invId = invId → r.author.trim = r.approver.trim

def withObligation (p : Plan) (pol : AssurancePolicy) (extra : Obligation) : Plan :=
  { p with assurance := some { pol with obligations := extra :: pol.obligations } }

-- 12 Core Verifier Safety & Monotonicity Theorems

theorem empty_checks_never_pass (p : Plan) (evList : List Evidence)
    (h : p.checks = []) :
    decide p evList ≠ Verdict.pass := by
  have hcore : evalCore p evList ≠ .pass := by
    simp [evalCore, h, List.isEmpty]
    exact combineVerdicts_left_non_pass .inconclusive _ (by decide)
  unfold decide
  cases hpol : p.assurance with
  | none => exact hcore
  | some pol =>
    by_cases henf : pol.enforced
    · simp only [henf, ite_true]
      exact combineVerdicts_left_non_pass _ _ hcore
    · simp only [henf, ite_false]
      exact hcore

theorem subject_mismatch_never_pass (p : Plan) (evList : List Evidence)
    (h : p.subject ≠ p.actualSubject) :
    decide p evList ≠ Verdict.pass := by
  have hbeq : (p.subject == p.actualSubject) = false := beq_false_of_ne h
  have hcore : evalCore p evList ≠ .pass := by
    simp only [evalCore, hbeq]
    exact combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass .inconclusive _ (by decide))
  unfold decide
  cases hpol : p.assurance with
  | none => exact hcore
  | some pol =>
    by_cases henf : pol.enforced
    · simp only [henf, ite_true]
      exact combineVerdicts_left_non_pass _ _ hcore
    · simp only [henf, ite_false]
      exact hcore

theorem invalid_plan_digest_never_pass (p : Plan) (evList : List Evidence)
    (h : p.planDigest ≠ p.computedDigest) :
    decide p evList ≠ Verdict.pass := by
  have hbeq : (p.planDigest == p.computedDigest) = false := beq_false_of_ne h
  have hcore : evalCore p evList ≠ .pass := by
    simp only [evalCore, hbeq]
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass .inconclusive _ (by decide)))
  unfold decide
  cases hpol : p.assurance with
  | none => exact hcore
  | some pol =>
    by_cases henf : pol.enforced
    · simp only [henf, ite_true]
      exact combineVerdicts_left_non_pass _ _ hcore
    · simp only [henf, ite_false]
      exact hcore

theorem stale_evidence_never_pass (p : Plan) (evList : List Evidence) (ev : Evidence)
    (hmem : ev ∈ evList) (hstale : ev.planDigest ≠ p.planDigest) :
    decide p evList ≠ Verdict.pass := by
  have hsingle : ∀ seen, (evalSingleEvidence p ev seen).1 ≠ .pass := by
    intro seen
    unfold evalSingleEvidence
    split
    · simp
    · split
      · simp
      · next spec _ =>
        have hpd : (ev.planDigest != p.planDigest) = true := by
          simp [bne, beq_false_of_ne hstale]
        simp [hpd]
  have hfold : ∀ (xs : List Evidence) (acc : Verdict) (seen : List String),
      ev ∈ xs →
      (xs.foldl
        (fun (st : Verdict × List String) e =>
          let (vStep, seen') := evalSingleEvidence p e st.2
          (combineVerdicts st.1 vStep, seen'))
        (acc, seen)).1 ≠ .pass := by
    intro xs
    induction xs with
    | nil =>
      intro _ _ hm
      contradiction
    | cons x tl ih =>
      intro acc seen hm
      simp only [List.foldl_cons]
      rcases List.mem_cons.mp hm with rfl | htl
      · exact evalEvidenceList_acc_non_pass p tl _ _ (combineVerdicts_right_non_pass acc _ (hsingle seen))
      · exact ih _ _ htl
  have hev : (evalEvidenceList p evList).1 ≠ .pass := hfold evList .pass [] hmem
  have hcore : evalCore p evList ≠ .pass := by
    unfold evalCore
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hev)))
  unfold decide
  cases hpol : p.assurance with
  | none => exact hcore
  | some pol =>
    by_cases henf : pol.enforced
    · simp only [henf, ite_true]
      exact combineVerdicts_left_non_pass _ _ hcore
    · simp only [henf, ite_false]
      exact hcore

theorem missing_approval_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hreq : pol.approvalsRequired = true) (hdir : pol.approvalsDirOk = true)
    (hob : ob ∈ pol.obligations)
    (hmiss : hasValidApproval pol.approvals ob.invariantId = false) :
    decide p evList ≠ Verdict.pass := by
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    have hvapp :
        (if !pol.approvalsRequired then Verdict.pass
         else if !pol.approvalsDirOk then Verdict.inconclusive
         else if hasValidApproval pol.approvals ob.invariantId then Verdict.pass else Verdict.inconclusive) ≠ .pass := by
      simp [hreq, hdir, hmiss]
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvapp)))
  have hall_obs : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    exact combineVerdicts_left_non_pass _ _ hall_obs
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem self_approval_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hreq : pol.approvalsRequired = true) (hdir : pol.approvalsDirOk = true)
    (hob : ob ∈ pol.obligations)
    (hself : AllApprovalsSelf pol.approvals ob.invariantId) :
    decide p evList ≠ Verdict.pass := by
  have hmiss : hasValidApproval pol.approvals ob.invariantId = false := by
    cases hval : hasValidApproval pol.approvals ob.invariantId with
    | false => rfl
    | true =>
      have ⟨r, hr_mem, hr_ok⟩ := List.any_eq_true.mp hval
      simp only [Bool.and_eq_true] at hr_ok
      have heq_id : r.invId = ob.invariantId := eq_of_beq hr_ok.1
      have hauth_eq : r.author.trim = r.approver.trim := hself r hr_mem heq_id
      have hisv : isValidApproval r = false := by
        simp [isValidApproval, hauth_eq]
      rw [hisv] at hr_ok
      cases hr_ok.2
  exact missing_approval_never_pass p pol ob evList hass henf hreq hdir hob hmiss

theorem negative_control_overlap_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (cid : String) (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hob : ob ∈ pol.obligations)
    (hc : cid ∈ ob.checks) (hn : cid ∈ ob.negativeControls) :
    decide p evList ≠ Verdict.pass := by
  have hany : ob.checks.any (fun c => ob.negativeControls.contains c) = true :=
    List.any_eq_true.mpr ⟨cid, hc, by simp [hn]⟩
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    unfold evalObligation
    simp only [hany, ite_true]
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _
          (combineVerdicts_right_non_pass _ _
            (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass .inconclusive _ (by decide))))))
  have hall_obs : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    exact combineVerdicts_left_non_pass _ _ hall_obs
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem method_mismatch_command_lean_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (cid : String) (ev : Evidence) (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hob : ob ∈ pol.obligations)
    (hlean : "lean" ∈ ob.methodTokens)
    (hchecks : ob.checks = [cid])
    (honly_cmd : AllMatchingAreCommand evList cid)
    (hlk : lookupEvidence (filterEvidence p evList) cid = some ev)
    (hpass : ev.planDigest = p.planDigest ∧ ev.status = Verdict.pass ∧ ev.count ≥ ob.minCount) :
    decide p evList ≠ Verdict.pass := by
  dsimp [filterEvidence] at hlk
  have hevid : ev.id = cid := by
    simp only [lookupEvidence] at hlk
    have hbeq := List.find?_some hlk
    exact eq_of_beq hbeq
  have hevcmd : ev.kind = "command" := by
    have hf := List.mem_filter.mp (List.mem_of_find?_eq_some hlk)
    exact honly_cmd ev hf.1 hevid
  have hpassing : passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks = [ev] := by
    have hpd : (ev.planDigest == p.planDigest) = true := beq_iff_eq.mpr hpass.1
    have hst : (ev.status == Verdict.pass) = true := by rw [hpass.2.1]; decide
    have hge : Decidable.decide (ob.minCount ≤ ev.count) = true := decide_eq_true hpass.2.2
    unfold passingChecksFor
    rw [hchecks]
    simp only [List.filterMap, hlk, hpd, hst, hge, Bool.and_self, ite_true]
  have hknown : isKnownMethodToken "lean" = true := by decide
  have hsat : checkSatisfiesMethod "lean" ev = false := by
    have ht1 : ("lean" == "lean") = true := by decide
    have hc1 : ("command" == "lean") = false := by decide
    have hc2 : ("command" == "plugin") = false := by decide
    simp only [checkSatisfiesMethod, hevcmd, ht1, hc1, hc2, Bool.true_or, ite_true,
      Bool.false_and, Bool.false_or]
  have htok_np :
      (if !isKnownMethodToken "lean" then Verdict.inconclusive
       else if ([ev] : List Evidence).isEmpty then Verdict.pass
       else if [ev].any (fun e => checkSatisfiesMethod "lean" e) then Verdict.pass
       else Verdict.inconclusive) ≠ .pass := by
    simp [hknown, hsat]
  have hvmethod_np :
      foldVerdicts
        (fun tok =>
          if !isKnownMethodToken tok then Verdict.inconclusive
          else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).isEmpty then Verdict.pass
          else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).any (fun e => checkSatisfiesMethod tok e) then Verdict.pass
          else Verdict.inconclusive)
        ob.methodTokens ≠ .pass := by
    rw [hpassing]
    exact foldVerdicts_mem_non_pass _ ob.methodTokens "lean" hlean htok_np
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _
          (combineVerdicts_right_non_pass _ _
            (combineVerdicts_right_non_pass _ _
              (combineVerdicts_right_non_pass _ _
                (combineVerdicts_right_non_pass _ _
                  (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvmethod_np))))))))
  have hall_obs : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    exact combineVerdicts_left_non_pass _ _ hall_obs
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem empty_obligation_checks_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hob : ob ∈ pol.obligations) (hempty : ob.checks = []) :
    decide p evList ≠ Verdict.pass := by
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    unfold evalObligation
    simp only [hempty, List.isEmpty_nil, ite_true]
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _
          (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass .inconclusive _ (by decide)))))
  have hall_obs : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    exact combineVerdicts_left_non_pass _ _ hall_obs
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem unknown_method_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (tok : String) (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hob : ob ∈ pol.obligations) (htok : tok ∈ ob.methodTokens)
    (hunk : isKnownMethodToken tok = false) :
    decide p evList ≠ Verdict.pass := by
  have htok_np :
      (if !isKnownMethodToken tok then Verdict.inconclusive
       else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).isEmpty then Verdict.pass
       else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).any (fun e => checkSatisfiesMethod tok e) then Verdict.pass
       else Verdict.inconclusive) ≠ .pass := by
    simp [hunk]
  have hvmethod_np :
      foldVerdicts
        (fun t =>
          if !isKnownMethodToken t then Verdict.inconclusive
          else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).isEmpty then Verdict.pass
          else if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).any (fun e => checkSatisfiesMethod t e) then Verdict.pass
          else Verdict.inconclusive)
        ob.methodTokens ≠ .pass :=
    foldVerdicts_mem_non_pass _ ob.methodTokens tok htok htok_np
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _
          (combineVerdicts_right_non_pass _ _
            (combineVerdicts_right_non_pass _ _
              (combineVerdicts_right_non_pass _ _
                (combineVerdicts_right_non_pass _ _
                  (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvmethod_np))))))))
  have hall_obs : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    exact combineVerdicts_left_non_pass _ _ hall_obs
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem unbound_required_obligation_never_pass (p : Plan) (pol : AssurancePolicy)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hunbound : pol.unboundRequiredObligations ≠ []) :
    decide p evList ≠ Verdict.pass := by
  have hne : pol.unboundRequiredObligations.isEmpty = false := by
    cases hlist : pol.unboundRequiredObligations with
    | nil => exact absurd hlist hunbound
    | cons _ _ => rfl
  have hall : evalAllObligations p pol evList ≠ .pass := by
    unfold evalAllObligations
    simp only [hne, ite_false]
    exact combineVerdicts_right_non_pass _ _ (by decide)
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem obligations_monotone_non_pass (p : Plan) (pol : AssurancePolicy) (extra : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hnon : decide p evList ≠ Verdict.pass) :
    decide (withObligation p pol extra) evList ≠ Verdict.pass := by
  dsimp [withObligation]
  have heqCore :
      evalCore { p with assurance := some { pol with obligations := extra :: pol.obligations } } evList =
        evalCore p evList := rfl
  have heqOb :
      ∀ ob,
        evalObligation { p with assurance := some { pol with obligations := extra :: pol.obligations } }
          { pol with obligations := extra :: pol.obligations } evList ob =
        evalObligation p pol evList ob := fun _ => rfl
  by_cases hcore : evalCore p evList = .pass
  · have hall_np : evalAllObligations p pol evList ≠ .pass := by
      intro hpass
      simp [decide, hass, henf, hcore, hpass, combineVerdicts] at hnon
    have hcons :
        evalAllObligations
          { p with assurance := some { pol with obligations := extra :: pol.obligations } }
          { pol with obligations := extra :: pol.obligations } evList ≠ .pass := by
      unfold evalAllObligations
      cases hunb : pol.unboundRequiredObligations.isEmpty with
      | false =>
        simp only [hunb, ite_false]
        exact combineVerdicts_right_non_pass _ _ (by decide)
      | true =>
        have hobs_np : foldVerdicts (evalObligation p pol evList) pol.obligations ≠ .pass := by
          intro hok
          simp [evalAllObligations, hunb, hok, combineVerdicts] at hall_np
        have hcons_obs :
            foldVerdicts (evalObligation
              { p with assurance := some { pol with obligations := extra :: pol.obligations } }
              { pol with obligations := extra :: pol.obligations } evList)
              (extra :: pol.obligations) ≠ .pass := by
          unfold foldVerdicts
          simp only [List.foldl_cons]
          cases hfst : evalObligation { p with assurance := some { pol with obligations := extra :: pol.obligations } }
              { pol with obligations := extra :: pol.obligations } evList extra with
          | fail => exact foldl_combine_acc_non_pass _ _ _ (by simp [combineVerdicts])
          | inconclusive => exact foldl_combine_acc_non_pass _ _ _ (by simp [combineVerdicts])
          | pass =>
            have hpass0 : combineVerdicts Verdict.pass Verdict.pass = Verdict.pass := rfl
            rw [hpass0]
            have hfun :
                (fun acc x => combineVerdicts acc (evalObligation
                  { p with assurance := some { pol with obligations := extra :: pol.obligations } }
                  { pol with obligations := extra :: pol.obligations } evList x)) =
                (fun acc x => combineVerdicts acc (evalObligation p pol evList x)) :=
              funext (fun acc => funext (fun x => congrArg (combineVerdicts acc) (heqOb x)))
            unfold foldVerdicts at hobs_np
            rw [hfun]
            exact hobs_np
        exact combineVerdicts_left_non_pass _ _ hcons_obs
    simp [decide, henf, heqCore, hcore]
    exact combineVerdicts_right_non_pass _ _ hcons
  · simp only [decide, henf, ite_true, heqCore]
    exact combineVerdicts_left_non_pass _ _ hcore

theorem contradictory_unbound_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hob : ob ∈ pol.obligations) (hcon : ob.id ∈ pol.unboundRequiredObligations) :
    decide p evList ≠ Verdict.pass := by
  have hunbound : pol.unboundRequiredObligations ≠ [] := by
    intro hempty
    rw [hempty] at hcon
    contradiction
  have _ := hob
  exact unbound_required_obligation_never_pass p pol evList hass henf hunbound

theorem malformed_evidence_never_pass (p : Plan) (evList : List Evidence) (ev : Evidence)
    (hmem : ev ∈ evList)
    (hbad : ev.summaryNonEmpty = false ∨ ev.detailsValid = false ∨ ev.countValid = false) :
    decide p evList ≠ Verdict.pass := by
  have hsingle : ∀ seen, (evalSingleEvidence p ev seen).1 ≠ .pass := by
    intro seen
    unfold evalSingleEvidence
    split
    · simp
    · split
      · simp
      · next spec _ =>
        have hcond :
            (ev.planDigest != p.planDigest || ev.kind != spec.kind ||
              !ev.summaryNonEmpty || !ev.detailsValid || !ev.countValid ||
              (ev.status == .pass && ev.count < spec.minCount)) = true := by
          rcases hbad with h | h | h <;> simp [h]
        simp [hcond]
  have hfold : ∀ (xs : List Evidence) (acc : Verdict) (seen : List String),
      ev ∈ xs →
      (xs.foldl
        (fun (st : Verdict × List String) e =>
          let (vStep, seen') := evalSingleEvidence p e st.2
          (combineVerdicts st.1 vStep, seen'))
        (acc, seen)).1 ≠ .pass := by
    intro xs
    induction xs with
    | nil =>
      intro _ _ hm
      contradiction
    | cons x tl ih =>
      intro acc seen hm
      simp only [List.foldl_cons]
      rcases List.mem_cons.mp hm with rfl | htl
      · exact evalEvidenceList_acc_non_pass p tl _ _ (combineVerdicts_right_non_pass acc _ (hsingle seen))
      · exact ih _ _ htl
  have hev : (evalEvidenceList p evList).1 ≠ .pass := hfold evList .pass [] hmem
  have hcore : evalCore p evList ≠ .pass := by
    unfold evalCore
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hev)))
  unfold decide
  cases hpol : p.assurance with
  | none => exact hcore
  | some pol =>
    by_cases henf : pol.enforced
    · simp only [henf, ite_true]
      exact combineVerdicts_left_non_pass _ _ hcore
    · simp only [henf, ite_false]
      exact hcore

end Verifier
