/- Formal specification of Indraloom's core verification decision (`decide`) and
   v2 assurance obligation evaluator (`evaluate_obligations`), with constructive
   theorems proving fail-closed behavior and monotonicity under Lean 4.16.0. -/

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

inductive CheckKind where
  | command
  | plugin
  | property
  | lean
  | tlc
  | z3
  | alignment
  | mutation
  | fault
  | stateful
  | metamorphic
  | differential
  | hypothesis
  | python_mutation
  | calibration
  | other
  deriving Repr, DecidableEq, BEq

inductive EvidenceType where
  | none
  | lean_proof_receipt
  | tlc_model_check
  | z3_smt
  | spec_quality
  | other
  deriving Repr, DecidableEq, BEq

inductive ApprovalStatus where
  | valid
  | missing
  | selfApproved
  | invalid
  deriving Repr, DecidableEq, BEq

structure CheckSpec where
  id : String
  kind : CheckKind
  minCount : Nat
  deriving Repr, DecidableEq, BEq

structure Evidence where
  id : String
  planDigest : String
  kind : CheckKind
  status : Verdict
  count : Nat
  witnesses : List String
  evidenceType : EvidenceType
  certifiedExecution : Bool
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
  approvals : List (String × ApprovalStatus)
  obligations : List Obligation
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

def lookupApproval (approvals : List (String × ApprovalStatus)) (invId : String) : ApprovalStatus :=
  match approvals.find? (fun entry => entry.1 == invId) with
  | some (_, st) => st
  | none => .missing

def evalSingleEvidence (p : Plan) (ev : Evidence) (seen : List String) : Verdict × List String :=
  if seen.contains ev.id then
    (.inconclusive, seen)
  else
    match lookupCheck p.checks ev.id with
    | none => (.inconclusive, seen)
    | some spec =>
      let seen' := ev.id :: seen
      if ev.planDigest != p.planDigest || ev.kind != spec.kind ||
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

def checkSatisfiesMethod (tok : String) (ev : Evidence) : Bool :=
  match tok with
  | "lean" | "theorem_proving" =>
    ev.kind == .lean || (ev.kind == .plugin && ev.evidenceType == .lean_proof_receipt && ev.certifiedExecution)
  | "tlc" | "model_checking" =>
    ev.kind == .tlc || (ev.kind == .plugin && ev.evidenceType == .tlc_model_check && ev.certifiedExecution)
  | "z3" | "smt" =>
    ev.kind == .z3 ||
      (ev.kind == .plugin &&
        (ev.evidenceType == .z3_smt || ev.evidenceType == .spec_quality) &&
        ev.certifiedExecution)
  | "alignment" => ev.kind == .alignment
  | "property" => ev.kind == .property || ev.kind == .hypothesis || ev.kind == .plugin
  | "mutation" =>
    ev.kind == .mutation || ev.kind == .python_mutation || ev.kind == .calibration || ev.kind == .plugin
  | "fault" => ev.kind == .fault || ev.kind == .plugin
  | "stateful" => ev.kind == .stateful || ev.kind == .plugin
  | "metamorphic" => ev.kind == .metamorphic || ev.kind == .plugin
  | "differential" => ev.kind == .differential || ev.kind == .plugin
  | _ => true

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
    else
      match lookupApproval pol.approvals ob.invariantId with
      | .valid => .pass
      | _ => .inconclusive
  let vOverlap :=
    if ob.checks.any (fun c => ob.negativeControls.contains c) then .inconclusive else .pass
  let vPos := foldVerdicts (evalPositiveCheck p evMap ob.minCount) ob.checks
  let passing := passingChecksFor p evMap ob.minCount ob.checks
  let vMethod :=
    if passing.isEmpty then .pass
    else
      foldVerdicts
        (fun tok => if passing.any (fun ev => checkSatisfiesMethod tok ev) then .pass else .inconclusive)
        ob.methodTokens
  let vNeg := foldVerdicts (evalNegativeControl p evMap) ob.negativeControls
  let observedWitnesses := passing.foldl (fun acc ev => acc ++ ev.witnesses) []
  let vWitness :=
    if ob.witnesses.all (fun w => observedWitnesses.contains w) then .pass else .inconclusive
  combineVerdicts vScope
    (combineVerdicts vInv
      (combineVerdicts vReq
        (combineVerdicts vApp
          (combineVerdicts vOverlap
            (combineVerdicts vPos
              (combineVerdicts vMethod
                (combineVerdicts vNeg vWitness)))))))

def evalAllObligations (p : Plan) (pol : AssurancePolicy) (evList : List Evidence) : Verdict :=
  foldVerdicts (evalObligation p pol evList) pol.obligations

def decide (p : Plan) (evList : List Evidence) : Verdict :=
  let coreV := evalCore p evList
  match p.assurance with
  | none => coreV
  | some pol =>
    if pol.enforced then
      combineVerdicts coreV (evalAllObligations p pol evList)
    else
      coreV

-- Helper lemmas for constructive non-pass proofs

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
  ∀ (e : Evidence), e ∈ evList → e.id = cid → e.kind = CheckKind.command

def withObligation (p : Plan) (pol : AssurancePolicy) (extra : Obligation) : Plan :=
  { p with assurance := some { pol with obligations := extra :: pol.obligations } }

-- 9 Core Verifier Safety & Monotonicity Theorems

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
    (hmiss : lookupApproval pol.approvals ob.invariantId = ApprovalStatus.missing) :
    decide p evList ≠ Verdict.pass := by
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    have hvapp :
        (if !pol.approvalsRequired then Verdict.pass
         else if !pol.approvalsDirOk then Verdict.inconclusive
         else match lookupApproval pol.approvals ob.invariantId with
           | .valid => Verdict.pass
           | _ => Verdict.inconclusive) ≠ .pass := by
      simp [hreq, hdir, hmiss]
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvapp)))
  have hall : evalAllObligations p pol evList ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

theorem self_approval_never_pass (p : Plan) (pol : AssurancePolicy) (ob : Obligation)
    (evList : List Evidence)
    (hass : p.assurance = some pol) (henf : pol.enforced = true)
    (hreq : pol.approvalsRequired = true) (hdir : pol.approvalsDirOk = true)
    (hob : ob ∈ pol.obligations)
    (hself : lookupApproval pol.approvals ob.invariantId = ApprovalStatus.selfApproved) :
    decide p evList ≠ Verdict.pass := by
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    have hvapp :
        (if !pol.approvalsRequired then Verdict.pass
         else if !pol.approvalsDirOk then Verdict.inconclusive
         else match lookupApproval pol.approvals ob.invariantId with
           | .valid => Verdict.pass
           | _ => Verdict.inconclusive) ≠ .pass := by
      simp [hreq, hdir, hself]
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvapp)))
  have hall : evalAllObligations p pol evList ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
  simp [decide, hass, henf]
  exact combineVerdicts_right_non_pass _ _ hall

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
          (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass .inconclusive _ (by decide)))))
  have hall : evalAllObligations p pol evList ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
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
    have hmem : ev ∈ evList.filter (fun x => (lookupCheck p.checks x.id).isSome) :=
      List.mem_of_find?_eq_some hlk
    simp only [lookupEvidence] at hlk
    have hp := List.find?_some hlk
    exact eq_of_beq hp
  have hevcmd : ev.kind = .command := by
    have hf := List.mem_filter.mp (List.mem_of_find?_eq_some hlk)
    exact honly_cmd ev hf.1 hevid
  have hpassing : passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks = [ev] := by
    have hst : (Verdict.pass == Verdict.pass) = true := by decide
    have hge : ob.minCount ≤ ev.count := hpass.2.2
    simp [passingChecksFor, hchecks, hlk, hpass.1, hpass.2.1, hst, hge]
  have hsat : checkSatisfiesMethod "lean" ev = false := by
    have hc1 : (CheckKind.command == CheckKind.lean) = false := by decide
    have hc2 : (CheckKind.command == CheckKind.plugin) = false := by decide
    simp [checkSatisfiesMethod, hevcmd, hc1, hc2]
  have htok_np :
      (if ([ev].any fun e => checkSatisfiesMethod "lean" e) = true then Verdict.pass else Verdict.inconclusive) ≠
        .pass := by
    simp [hsat]
  have hvmethod_np :
      (if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).isEmpty
       then Verdict.pass
       else foldVerdicts
         (fun tok =>
           if (passingChecksFor p (evList.filter (fun x => (lookupCheck p.checks x.id).isSome)) ob.minCount ob.checks).any
               (fun e => checkSatisfiesMethod tok e)
           then Verdict.pass else Verdict.inconclusive)
         ob.methodTokens) ≠ .pass := by
    simp only [hpassing, List.isEmpty_cons, Bool.false_eq_true, ite_false]
    exact foldVerdicts_mem_non_pass _ ob.methodTokens "lean" hlean htok_np
  have hob_np : evalObligation p pol evList ob ≠ .pass := by
    unfold evalObligation
    exact combineVerdicts_right_non_pass _ _
      (combineVerdicts_right_non_pass _ _
        (combineVerdicts_right_non_pass _ _
          (combineVerdicts_right_non_pass _ _
            (combineVerdicts_right_non_pass _ _
              (combineVerdicts_right_non_pass _ _ (combineVerdicts_left_non_pass _ _ hvmethod_np))))))
  have hall : evalAllObligations p pol evList ≠ .pass :=
    foldVerdicts_mem_non_pass (evalObligation p pol evList) pol.obligations ob hob hob_np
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
      unfold evalAllObligations foldVerdicts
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
        rw [hfun]
        exact hall_np
    simp [decide, henf, heqCore, hcore]
    exact combineVerdicts_right_non_pass _ _ hcons
  · simp only [decide, henf, ite_true, heqCore]
    exact combineVerdicts_left_non_pass _ _ hcore

end Verifier
