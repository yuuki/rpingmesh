/-!
# Labelled transition systems

The few definitions that the models share. A model is executable: `next` is a
function that says whether an action is enabled and what it does, and the proofs,
the explorer, the generator of executions and the trace replay all call it.
-/

namespace Verification

/-- A state machine. `next s a` is `none` when the action `a` is not enabled. -/
structure Lts where
  State : Type
  Action : Type
  init : State → Prop
  next : State → Action → Option State

namespace Lts

variable (m : Lts)

/-- The states that some finite execution reaches. -/
inductive Reachable : m.State → Prop
  | init {s} : m.init s → Reachable s
  | step {s a t} : Reachable s → m.next s a = some t → Reachable t

/-- The rule of induction for safety: what holds at the start, and is kept by
every step, holds in every reachable state. -/
theorem Reachable.invariant {m : Lts} {P : m.State → Prop}
    (start : ∀ s, m.init s → P s)
    (keep : ∀ s a t, P s → m.next s a = some t → P t) :
    ∀ {s}, m.Reachable s → P s := by
  intro s h
  induction h with
  | init h => exact start _ h
  | step _ h ih => exact keep _ _ _ ih h

/-- Run a list of actions; `none` if one of them is not enabled. -/
def run (s : m.State) : List m.Action → Option m.State
  | [] => some s
  | a :: rest => (m.next s a).bind (run · rest)

theorem Reachable.run {m : Lts} {s t : m.State} (actions : List m.Action)
    (h : m.Reachable s) (r : m.run s actions = some t) : m.Reachable t := by
  induction actions generalizing s with
  | nil => simp only [Lts.run, Option.some.injEq] at r; exact r ▸ h
  | cons a rest ih =>
    simp only [Lts.run, Option.bind_eq_some_iff] at r
    obtain ⟨u, hu, r⟩ := r
    exact ih (h.step hu) r

/-! ## Infinite executions and fairness

As in TLA+: an execution may stutter, and a step counts for fairness only if it
changes the state (`WF_s(A)`, `SF_s(A)`). -/

/-- An infinite execution: each step is an action or leaves the state as it is. -/
structure Behavior where
  state : Nat → m.State
  init : m.init (state 0)
  step : ∀ i, state (i + 1) = state i ∨ ∃ a, m.next (state i) a = some (state (i + 1))

variable {m}

/-- An action of the set `A` can change the state `s`. -/
def Enabled (m : Lts) (A : m.Action → Prop) (s : m.State) : Prop :=
  ∃ a t, A a ∧ m.next s a = some t ∧ t ≠ s

/-- Step `i` is one of `A`, and it changes the state. -/
def Behavior.Taken (b : m.Behavior) (A : m.Action → Prop) (i : Nat) : Prop :=
  ∃ a, A a ∧ m.next (b.state i) a = some (b.state (i + 1)) ∧ b.state (i + 1) ≠ b.state i

/-- `A` is not enabled for ever without being taken. -/
def Behavior.WeakFair (b : m.Behavior) (A : m.Action → Prop) : Prop :=
  ∀ i, ∃ j, i ≤ j ∧ (¬ m.Enabled A (b.state j) ∨ b.Taken A j)

/-- If `A` is enabled again and again, it is taken again and again. -/
def Behavior.StrongFair (b : m.Behavior) (A : m.Action → Prop) : Prop :=
  (∀ i, ∃ j, i ≤ j ∧ m.Enabled A (b.state j)) → ∀ i, ∃ j, i ≤ j ∧ b.Taken A j

/-- The execution that follows a schedule. A step whose action is missing or not
enabled leaves the state as it is, so every schedule is an execution. -/
def scheduled (s : m.State) (schedule : Nat → Option m.Action) : Nat → m.State
  | 0 => s
  | i + 1 =>
    let t := scheduled s schedule i
    ((schedule i).bind (m.next t)).getD t

def Behavior.ofSchedule {s : m.State} (h : m.init s) (schedule : Nat → Option m.Action) :
    m.Behavior where
  state := m.scheduled s schedule
  init := h
  step i := by
    simp only [scheduled]
    cases ha : schedule i with
    | none => simp
    | some a =>
      cases hn : m.next (m.scheduled s schedule i) a with
      | none => simp [hn]
      | some t => exact .inr ⟨a, by simp [hn]⟩

/-- After a finite schedule the state stays as it is. -/
theorem scheduled_stays (s : m.State) (actions : List m.Action) (i : Nat)
    (h : actions.length ≤ i) :
    m.scheduled s (actions[·]?) i = m.scheduled s (actions[·]?) actions.length := by
  induction h with
  | refl => rfl
  | step hi ih =>
    rename_i i
    have : actions[i]? = none := by simpa using hi
    simp [scheduled, this, ih]

/-- When an execution stays in a state in which `A` cannot change anything, it is
fair to `A`, weakly and strongly. -/
theorem Behavior.fair_of_disabled (b : m.Behavior) {A : m.Action → Prop} {k : Nat}
    (h : ∀ i, k ≤ i → ¬ m.Enabled A (b.state i)) : b.WeakFair A ∧ b.StrongFair A :=
  ⟨fun i => ⟨max i k, by omega, .inl (h _ (by omega))⟩,
   fun again => let ⟨j, hj, e⟩ := again k; absurd e (h j hj)⟩

theorem Behavior.reachable (b : m.Behavior) (i : Nat) : m.Reachable (b.state i) := by
  induction i with
  | zero => exact .init b.init
  | succ i ih =>
    rcases b.step i with h | ⟨a, h⟩
    · exact h ▸ ih
    · exact ih.step h

/-- What every step keeps holds from then on. -/
theorem Behavior.always (b : m.Behavior) {P : m.State → Prop} {i : Nat} (start : P (b.state i))
    (keep : ∀ j a, i ≤ j → P (b.state j) → m.next (b.state j) a = some (b.state (j + 1)) →
      P (b.state (j + 1))) :
    ∀ j, i ≤ j → P (b.state j) := by
  intro j hij
  induction hij with
  | refl => exact start
  | step hij ih =>
    rename_i j
    rcases b.step j with h | ⟨a, h⟩
    · exact h ▸ ih
    · exact keep j a hij ih h

/-- The rule for weak fairness. In the states `R`, the actions `A` are enabled and lower the
measure `M`, and no other step raises it or leaves `R`, except to reach `Q`. Then `Q`
is reached. -/
theorem Behavior.leadsTo (b : m.Behavior) {A : m.Action → Prop} (fair : b.WeakFair A)
    {R Q : m.State → Prop} (M : m.State → Nat)
    (enabled : ∀ s, m.Reachable s → R s → m.Enabled A s)
    (step : ∀ s a t, m.Reachable s → R s → m.next s a = some t →
      Q t ∨ (R t ∧ M t ≤ M s ∧ (A a → M t < M s))) :
    ∀ i, R (b.state i) → ∃ j, i ≤ j ∧ Q (b.state j) := by
  have rule : ∀ n i, M (b.state i) ≤ n → R (b.state i) → ∃ j, i ≤ j ∧ Q (b.state j) := by
    intro n
    induction n with
    | zero | succ n ih =>
      intro i low here
      obtain ⟨j, hj, f⟩ := fair i
      have stays : ∀ k, (∃ j, i ≤ j ∧ Q (b.state j)) ∨
          (R (b.state (i + k)) ∧ M (b.state (i + k)) ≤ M (b.state i)) := by
        intro k
        induction k with
        | zero => exact .inr ⟨here, Nat.le_refl _⟩
        | succ k ihk =>
          rcases ihk with q | ⟨r, le⟩
          · exact .inl q
          · rcases b.step (i + k) with h | ⟨a, h⟩
            · rw [show i + (k + 1) = i + k + 1 by omega, h]; exact .inr ⟨r, le⟩
            · rcases step _ a _ (b.reachable _) r h with q | ⟨r', le', _⟩
              · exact .inl ⟨i + k + 1, by omega, q⟩
              · exact .inr ⟨r', Nat.le_trans le' le⟩
      rcases stays (j - i) with q | ⟨r, le⟩
      · exact q
      · rw [show i + (j - i) = j by omega] at r le
        rcases f with f | ⟨a, ha, h, _⟩
        · exact absurd (enabled _ (b.reachable j) r) f
        · rcases step _ a _ (b.reachable j) r h with q | ⟨r', _, lt⟩
          · exact ⟨j + 1, by omega, q⟩
          · have lt := lt ha
            first
              | omega
              | obtain ⟨k, hk, q⟩ := ih (j + 1) (by omega) r'
                exact ⟨k, by omega, q⟩
  exact fun i => rule _ i (Nat.le_refl _)

end Lts
end Verification
