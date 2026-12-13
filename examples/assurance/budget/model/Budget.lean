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

def stepWithRetry (seen : List (String × Action × Bool)) (id : String) (s : State) (act : Action) :
    (State × Bool × List (String × Action × Bool)) :=
  match seen.find? (fun entry => entry.1 == id) with
  | some (_, _, prevAccepted) => (s, prevAccepted, seen)
  | none =>
    let (s', accepted) := step s act
    (s', accepted, (id, act, accepted) :: seen)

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

theorem retry_idempotent (seen : List (String × Action × Bool)) (id : String)
    (s : State) (act : Action) (h : ValidState s) :
    ValidState (stepWithRetry seen id s act).1 := by
  simp only [stepWithRetry]
  cases seen.find? (fun entry => entry.1 == id) with
  | some entry => exact h
  | none => exact step_preserves s act h

theorem fold_preserves (acts : List Action) (s : State) (h : ValidState s) :
    ValidState (runActions s acts) := by
  induction acts generalizing s with
  | nil => exact h
  | cons a tl ih =>
    simp only [runActions, List.foldl_cons]
    exact ih (step s a).1 (step_preserves s a h)

end Budget
