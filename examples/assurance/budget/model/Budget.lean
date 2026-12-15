/- Clean mathematical Budget model with complete conservation proofs (init, reserve, commit, release, retry, fold). -/

namespace Budget

inductive Action where
  | reserve (amount : Nat)
  | commit (amount : Nat)
  | release (amount : Nat)
  deriving Repr, DecidableEq

structure State where
  limit : Nat
  used : Nat
  reserved : Nat
  deriving Repr, DecidableEq

def ValidState (s : State) : Prop :=
  s.used + s.reserved ≤ s.limit

def initState (limit used reserved : Nat) (_h : used + reserved ≤ limit) : State :=
  { limit := limit, used := used, reserved := reserved }

def step (s : State) (act : Action) : State × Bool :=
  match act with
  | .reserve amount =>
    if amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit then
      ({ s with reserved := s.reserved + amount }, true)
    else
      (s, false)
  | .commit amount =>
    if amount > 0 ∧ amount ≤ s.reserved then
      ({ s with reserved := s.reserved - amount, used := s.used + amount }, true)
    else
      (s, false)
  | .release amount =>
    if amount > 0 ∧ amount ≤ s.reserved then
      ({ s with reserved := s.reserved - amount }, true)
    else
      (s, false)

def stepWithRetry (seen : List (String × Action × Bool)) (opId : String) (s : State) (act : Action) :
    (State × Bool × Option String × List (String × Action × Bool)) :=
  match seen.find? (fun entry => entry.1 == opId) with
  | some (_, prevAct, prevAccepted) =>
    if prevAct == act then
      (s, prevAccepted, none, seen)
    else
      (s, false, some "Idempotency conflict", seen)
  | none =>
    let (s', accepted) := step s act
    (s', accepted, none, (opId, act, accepted) :: seen)

def runActions (s : State) (acts : List Action) : State :=
  acts.foldl (fun cur a => (step cur a).1) s

theorem init_valid (limit used reserved : Nat) (h : used + reserved ≤ limit) :
    ValidState (initState limit used reserved h) := by
  exact h

theorem reserve_preserves (s : State) (amount : Nat) (h : ValidState s) :
    ValidState (step s (.reserve amount)).1 := by
  by_cases hg : amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit <;>
    simp [step, ValidState, hg] at h ⊢ <;> omega

theorem commit_preserves (s : State) (amount : Nat) (h : ValidState s) :
    ValidState (step s (.commit amount)).1 := by
  by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
    simp [step, ValidState, hg] at h ⊢ <;> omega

theorem release_preserves (s : State) (amount : Nat) (h : ValidState s) :
    ValidState (step s (.release amount)).1 := by
  by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
    simp [step, ValidState, hg] at h ⊢ <;> omega

theorem step_preserves (s : State) (act : Action) (h : ValidState s) :
    ValidState (step s act).1 := by
  cases act with
  | reserve a => exact reserve_preserves s a h
  | commit a => exact commit_preserves s a h
  | release a => exact release_preserves s a h

theorem retry_valid_preserves (seen : List (String × Action × Bool)) (opId : String)
    (s : State) (act : Action) (h : ValidState s) :
    ValidState (stepWithRetry seen opId s act).1 := by
  simp only [stepWithRetry]
  cases seen.find? (fun entry => entry.1 == opId) with
  | some entry =>
    by_cases hact : entry.2.1 == act <;> simp [hact, h]
  | none => exact step_preserves s act h

theorem retry_idempotent (seen : List (String × Action × Bool)) (opId : String)
    (s : State) (act : Action) (prevOk : Bool)
    (hseen : seen.find? (fun entry => entry.1 == opId) = some (opId, act, prevOk)) :
    stepWithRetry seen opId s act = (s, prevOk, none, seen) := by
  simp [stepWithRetry, hseen]

theorem retry_conflict_rejected (seen : List (String × Action × Bool)) (opId : String)
    (s : State) (prevAct act : Action) (prevOk : Bool)
    (hseen : seen.find? (fun entry => entry.1 == opId) = some (opId, prevAct, prevOk))
    (hne : prevAct ≠ act) :
    stepWithRetry seen opId s act = (s, false, some "Idempotency conflict", seen) := by
  have hbeq : (prevAct == act) = false := beq_false_of_ne hne
  simp [stepWithRetry, hseen, hbeq]

theorem fold_preserves (acts : List Action) (s : State) (h : ValidState s) :
    ValidState (runActions s acts) := by
  induction acts generalizing s with
  | nil => exact h
  | cons a tl ih =>
    simp only [runActions, List.foldl_cons]
    exact ih (step s a).1 (step_preserves s a h)

theorem reserve_iff_eligible (s : State) (amount : Nat) :
    (step s (.reserve amount)).snd = true ↔ amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit := by
  by_cases hg : amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit <;>
    simp [step, hg]

theorem commit_iff_eligible (s : State) (amount : Nat) :
    (step s (.commit amount)).snd = true ↔ amount > 0 ∧ amount ≤ s.reserved := by
  by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
    simp [step, hg]

theorem release_iff_eligible (s : State) (amount : Nat) :
    (step s (.release amount)).snd = true ↔ amount > 0 ∧ amount ≤ s.reserved := by
  by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
    simp [step, hg]

theorem reject_preserves_state (s : State) (act : Action) :
    (step s act).snd = false → (step s act).1 = s := by
  intro hrej
  cases act with
  | reserve amount =>
    by_cases hg : amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit <;>
      simp [step, hg] at hrej ⊢
  | commit amount =>
    by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
      simp [step, hg] at hrej ⊢
  | release amount =>
    by_cases hg : amount > 0 ∧ amount ≤ s.reserved <;>
      simp [step, hg] at hrej ⊢

end Budget
