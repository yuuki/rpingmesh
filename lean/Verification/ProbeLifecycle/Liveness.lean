import Verification.ProbeLifecycle.Theorems

/-!
# Every probe gets a result

`eventualFinalization`: if sends return, decided results are emitted, time passes
and the sweep recurs, every registered probe gets a result, and it is emitted.
There is no assumption about ACKs. It holds for any number of probes, with one
loop for sends and sweeps or with two, and also when finalized probes are replaced
for ever. `Counterexamples.lean` shows that each of the four assumptions is needed.
-/

namespace Verification.ProbeLifecycle

variable {n : Nat} {c : Config} {env : Env}

/-- What one step can do to one probe. -/
inductive Probe.Step (c : Config) (env : Env) (p : Nat) (x : Probe) : Probe → Prop where
  | same : Step c env p x x
  | start : x.started = false → Step c env p x (x.start c)
  | sendOk : Step c env p x (x.sendOk c (env.t1 p) (env.t2 p))
  | sendFail : Step c env p x (x.sendFail c)
  | ackArrives (q : Nat) (ack : Ack) (d : AckData) (copy : Nat) :
    Step c env p x (x.ackArrives c q ack d copy)
  | tick (d : Nat) : Step c env p x (x.tick c d)
  | sweep : Step c env p x (x.sweep c)
  | emit : x.emitting ≠ [] → Step c env p x x.emit
  | recycle : x.results ≠ [] → Step c env p x x.recycle

theorem next_step (hc : c.Contract) {s t : State n} {a : Action n} (step : next c env s a = some t)
    (p : Fin n) : Probe.Step c env p (s.get p) (t.get p) := by
  have one : ∀ {r : Fin n} {x : Probe}, Probe.Step c env r (s.get r) x →
      Probe.Step c env p (s.get p) ((s.set r x).get p) := by
    intro r x h
    by_cases e : r = p
    · subst e; simpa using h
    · simpa [e] using .same
  cases a <;> simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
    Bool.and_eq_true] at step
  case startProbe r => exact step.2 ▸ one (.start (by simpa using step.1.1))
  case rejectTarget => exact step.2 ▸ .same
  case sendOk r => exact step.2 ▸ one .sendOk
  case sendFail r => exact step.2 ▸ one .sendFail
  case ackArrives r q ack copy => exact step.2 ▸ one (.ackArrives ..)
  case strayEvent r ack defect data =>
    have : c.drops defect = true := by
      cases defect <;> simp [Config.drops, hc.checkSource, hc.checkEvent]
    simp only [this, ite_true] at step
    exact step.2 ▸ .same
  case tick d => rw [← step.2, State.get_map]; exact .tick d
  case sweep => rw [← step.2, State.get_map]; exact .sweep
  case emit r => exact step.2 ▸ one (.emit (by simpa using step.1))
  case recycle r => exact step.2 ▸ one (.recycle (by simpa using step.1.1.1.2))

/-- The fields that only the start and the recycling of a probe, and time, change. -/
theorem update_keeps (x : Probe) (f : Entry → Entry) :
    (x.update c f).started = x.started ∧ (x.update c f).age = x.age ∧
      ∃ l, (x.update c f).emitting = x.emitting ++ l := by
  simp only [Probe.update, Probe.finalize]
  (repeat' split) <;> first | exact ⟨rfl, rfl, _, rfl⟩ | exact ⟨rfl, rfl, [], by simp⟩

theorem finalize_keeps (x : Probe) (r : Result) :
    (x.finalize c r).started = x.started ∧ (x.finalize c r).age = x.age ∧
      ∃ l, (x.finalize c r).emitting = x.emitting ++ l := by
  simp only [Probe.finalize]
  (repeat' split) <;> first | exact ⟨rfl, rfl, _, rfl⟩ | exact ⟨rfl, rfl, [], by simp⟩

/-- A probe without an emitted result stays registered, does not get younger, and
does not lose a decided result, as long as none is emitted. -/
theorem Probe.Step.keeps {p : Nat} {x y : Probe} (h : Probe.Step c env p x y)
    (sat : x.age ≤ c.timeout + 1) (started : x.started = true) (before : x.results = [])
    (after : y.results = []) :
    y.started = true ∧ x.age ≤ y.age ∧ (x.emitting ≠ [] → y.emitting ≠ []) := by
  cases h with
  | same => exact ⟨started, Nat.le_refl _, id⟩
  | start h => simp [started] at h
  | sendOk =>
    obtain ⟨h1, h2, l, h3⟩ := update_keeps (c := c)
      ({ x with sending := false, pending := x.pending || !c.registerBeforeSend } : Probe).noteSend
      (fun e => { e with t1 := env.t1 p, t2 := env.t2 p, sent := true })
    have : ∀ z : Probe, z.noteSend.started = z.started ∧ z.noteSend.age = z.age ∧
        z.noteSend.emitting = z.emitting := by
      intro z; simp only [Probe.noteSend]; split <;> simp
    simp only [this] at h1 h2 h3
    exact ⟨h1.trans started, by rw [Probe.sendOk, h2]; exact Nat.le_refl _, by
      rw [Probe.sendOk, h3]; simp +contextual⟩
  | sendFail =>
    simp only [Probe.sendFail]
    split
    · exact ⟨started, Nat.le_refl _, id⟩
    · obtain ⟨h1, h2, l, h3⟩ := finalize_keeps (c := c) { x with sending := false } ⟨.sendError, {}⟩
      exact ⟨h1.trans started, by rw [h2]; exact Nat.le_refl _, by rw [h3]; simp +contextual⟩
  | ackArrives q ack d copy =>
    obtain ⟨h1, h2, l, h3⟩ := update_keeps (c := c) (x.noteAck q ack) (fun e =>
      { e with pairs := (addAck c ack
          (if q ∈ x.arrived ack then { d with received := copy } else d) c.keptPairs e.pairs) })
    have : (x.noteAck q ack).started = x.started ∧ (x.noteAck q ack).age = x.age ∧
        (x.noteAck q ack).emitting = x.emitting := by
      cases ack <;> simp only [Probe.noteAck] <;> split <;> simp
    simp only [this] at h1 h2 h3
    exact ⟨h1.trans started, by rw [Probe.ackArrives, Probe.takeAck, h2]; exact Nat.le_refl _, by
      rw [Probe.ackArrives, Probe.takeAck, h3]; simp +contextual⟩
  | tick d =>
    simp only [Probe.tick]
    split
    · exact ⟨started, by simp only []; omega, id⟩
    · exact ⟨started, Nat.le_refl _, id⟩
  | sweep =>
    simp only [Probe.sweep]
    split
    · obtain ⟨h1, h2, l, h3⟩ := finalize_keeps (c := c) x ⟨.timeout, x.entry.reported⟩
      exact ⟨h1.trans started, by rw [h2]; exact Nat.le_refl _, by rw [h3]; simp +contextual⟩
    · exact ⟨started, Nat.le_refl _, id⟩
  | emit h =>
    cases he : x.emitting with
    | nil => exact absurd he h
    | cons r l => simp [Probe.emit, he] at after
  | recycle h => exact absurd before h

/-- Ages saturate just after the timeout. -/
theorem age_le (hc : c.Contract) {s : State n} (h : (model n c env).Reachable s) (p : Fin n) :
    (s.get p).age ≤ c.timeout + 1 := by
  refine h.invariant (P := fun s => (State.get (n := n) s p).age ≤ c.timeout + 1) ?_ ?_
  · rintro s rfl; simp
  · intro s a t hs step
    have h := next_step hc step p
    generalize State.get (n := n) s p = x at *
    generalize State.get (n := n) t p = y at *
    cases h with
    | same | start | emit => exact hs
    | recycle => simp [Probe.recycle]
    | tick d => simp only [Probe.tick]; split <;> simp_all <;> omega
    | sweep => simp only [Probe.sweep]; split <;> simp_all [finalize_keeps]
    | sendFail => simp only [Probe.sendFail]; split <;> simp_all [finalize_keeps]
    | ackArrives q ack d copy =>
      simp only [Probe.ackArrives, Probe.takeAck, update_keeps]
      cases ack <;> simp only [Probe.noteAck] <;> split <;> simpa
    | sendOk => simp only [Probe.sendOk, update_keeps, Probe.noteSend]; split <;> simpa

theorem finalize_pending (hc : c.Contract) (x : Probe) (r : Result) :
    (x.finalize c r).pending = false := by
  simp [Probe.finalize, hc.removeOnFinalize]

/-- With one loop, a send starts only when it is idle. -/
theorem sending_starts {s t : State n} {a : Action n} (step : next c env s a = some t) {r : Fin n}
    (before : (s.get r).sending = false) (after : (t.get r).sending = true) :
    s.loopIdle c = true := by
  have one : ∀ {p : Fin n} {x : Probe}, x.sending = (s.get p).sending →
      ((s.set p x).get r).sending = true → False := by
    intro p x hx h
    by_cases e : p = r
    · subst e; simp [hx, before] at h
    · simp [e, before] at h
  have off : ∀ {p : Fin n} {x : Probe}, x.sending = false →
      ((s.set p x).get r).sending = true → False := by
    intro p x hx h
    by_cases e : p = r
    · subst e; simp [hx] at h
    · simp [e, before] at h
  have update : ∀ (x : Probe) (f : Entry → Entry), (x.update c f).sending = x.sending := by
    intro x f; simp only [Probe.update]; (repeat' split) <;> simp
  cases a <;> simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
    Bool.and_eq_true] at step
  case startProbe p => exact step.1.2
  case rejectTarget => exact step.1
  case sweep => exact step.1
  case sendOk p => obtain ⟨_, rfl⟩ := step; exact (off (by simp) after).elim
  case sendFail p => obtain ⟨_, rfl⟩ := step; exact (off (by simp) after).elim
  case ackArrives p q ack copy =>
    obtain ⟨_, rfl⟩ := step
    exact (one (by simp [Probe.ackArrives, Probe.takeAck, update]) after).elim
  case strayEvent p ack defect data =>
    obtain ⟨_, rfl⟩ := step
    split at after
    · simp [before] at after
    · exact (one (by simp [Probe.takeAck, update]) after).elim
  case tick d =>
    obtain ⟨_, rfl⟩ := step
    simp only [State.get_map, Probe.tick] at after
    split at after <;> simp [before] at after
  case emit p => obtain ⟨_, rfl⟩ := step; exact (one (x := (s.get p).emit) rfl after).elim
  case recycle p => obtain ⟨_, rfl⟩ := step; exact (one (x := (s.get p).recycle) rfl after).elim

/-- The loop is idle again and again: a send blocks it only until the send returns. -/
theorem idle_recurs (hc : c.Contract) (shares : env.SharesT3 n c) (distinct : env.DistinctT3 n c)
    (b : (model n c env).Behavior) (sends : SendsReturn b) (i : Nat) :
    ∃ j, i ≤ j ∧ State.loopIdle (n := n) c (b.state j) = true := by
  cases serial : c.serialLoop with
  | false => exact ⟨i, Nat.le_refl i, by simp [State.loopIdle, serial]⟩
  | true =>
    apply Classical.byContradiction
    intro never
    have busy : ∀ j, i ≤ j → ∃ r : Fin n, (State.get (n := n) (b.state j) r).sending = true := by
      intro j hj
      apply Classical.byContradiction
      intro hr
      exact never ⟨j, hj, (State.loopIdle_serial serial).mpr fun r => by
        cases h : (State.get (n := n) (b.state j) r).sending with
        | false => rfl
        | true => exact absurd ⟨r, h⟩ hr⟩
    obtain ⟨r, hr⟩ := busy i (Nat.le_refl i)
    have still := b.always (P := fun s => (State.get (n := n) s r).sending = true) hr (by
      intro j a hj before step
      obtain ⟨r', hr'⟩ := busy (j + 1) (by omega)
      by_cases e : r' = r
      · exact e ▸ hr'
      · have unique := (serial_reachable hc shares distinct serial (b.reachable j)).2
        have before' : (State.get (n := n) (b.state j) r').sending = false := by
          cases h : (State.get (n := n) (b.state j) r').sending with
          | false => rfl
          | true => exact absurd (unique r' r h before) e
        exact absurd ⟨j, hj, sending_starts step before' hr'⟩ never)
    obtain ⟨j, hj, h | ⟨a, ha, step, _⟩⟩ := sends r i
    · refine h ⟨.sendFail r, State.set (n := n) (b.state j) r
        ((State.get (n := n) (b.state j) r).sendFail c), .inr rfl, ?_, fun e => ?_⟩
      · simp [model, next, still j hj]
      · have := still j hj
        rw [← e] at this
        simp at this
    · have after := still (j + 1) (by omega)
      rcases ha with rfl | rfl <;>
      · simp only [model, next, Option.ite_none_right_eq_some, Option.some.injEq] at step
        rw [← step.2] at after
        simp at after

theorem eventualFinalization (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (b : (model n c env).Behavior) (sends : SendsReturn b)
    (emits : ResultsEmitted b) (time : TimePasses b) (sweeps : SweepRecurs b) : Finalized b := by
  intro p i started
  apply Classical.byContradiction
  intro never
  let x : Nat → Probe := fun j => State.get (n := n) (b.state j) p
  have inv : ∀ j, Inv c env p (x j) := fun j => inv_reachable hc shares distinct (b.reachable j) p
  have none : ∀ j, i ≤ j → (x j).results = [] := fun j hj =>
    Classical.byContradiction fun h => never ⟨j, hj, h⟩
  -- One step, seen from this probe.
  have keeps : ∀ j, i ≤ j → (x j).started = true → (x (j + 1)).started = true ∧
      (x j).age ≤ (x (j + 1)).age ∧ ((x j).emitting ≠ [] → (x (j + 1)).emitting ≠ []) := by
    intro j hj hs
    rcases b.step j with h | ⟨a, h⟩
    · have : x (j + 1) = x j := by simp only [x, h]
      rw [this]; exact ⟨hs, Nat.le_refl _, id⟩
    · exact (next_step hc h p).keeps (age_le hc (b.reachable j) p) hs (none j hj)
        (none (j + 1) (by omega))
  have started : ∀ j, i ≤ j → (x j).started = true := by
    intro j hj
    induction hj with
    | refl => exact started
    | step hj ih => exact (keeps _ hj ih).1
  have older : ∀ j k, i ≤ j → j ≤ k → (x j).age ≤ (x k).age := by
    intro j k hj hk
    induction hk with
    | refl => exact Nat.le_refl _
    | step hk ih =>
      have := Nat.le_trans hj hk
      exact Nat.le_trans ih (keeps _ this (started _ this)).2.1
  -- A decided result would be emitted, so there is none, and the probe is pending.
  have undecided : ∀ j, i ≤ j → (x j).emitting = [] := by
    intro j hj
    apply Classical.byContradiction
    intro some
    have still : ∀ k, j ≤ k → (x k).emitting ≠ [] := by
      intro k hk
      induction hk with
      | refl => exact some
      | step hk ih =>
        have := Nat.le_trans hj hk
        exact (keeps _ this (started _ this)).2.2 ih
    obtain ⟨k, hk, h⟩ := emits p j
    obtain ⟨r, l, hr⟩ := List.exists_cons_of_ne_nil (still k hk)
    have emitted : ∀ t, next c env (b.state k) (.emit p) = .some t →
        (State.get (n := n) t p).results ≠ [] := by
      intro t step
      simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at step
      rw [← step.2]
      have hr : (State.get (n := n) (b.state k) p).emitting = r :: l := hr
      simp [Probe.emit, hr]
    rcases h with h | ⟨a, rfl, step, _⟩
    · refine h ⟨.emit p, State.set (n := n) (b.state k) p (x k).emit, rfl, ?_, fun e => ?_⟩
      · simp only [model, next, x]
        rw [ite_eq_left]; simpa using still k hk
      · refine emitted (State.set (n := n) (b.state k) p (x k).emit) ?_ ?_
        · simp only [next, x]; rw [ite_eq_left]; simpa using still k hk
        · rw [e]; exact none k (by omega)
    · exact emitted _ step (none (k + 1) (by omega))
  have pending : ∀ j, i ≤ j → (x j).pending = true := fun j hj =>
    (inv j).pending.mpr ⟨started j hj, by simp [Probe.allResults, none j hj, undecided j hj]⟩
  -- Time makes it stale.
  have stale : ∀ m j, i ≤ j → c.timeout + 1 - (x j).age ≤ m → ∃ k, j ≤ k ∧ c.timeout < (x k).age := by
    intro m
    induction m with
    | zero => intro j _ h; exact ⟨j, Nat.le_refl j, by omega⟩
    | succ m ih =>
      intro j hj hm
      obtain ⟨k, hk, h⟩ := time j
      have hage := older j k hj hk
      by_cases hs : c.timeout < (x k).age
      · exact ⟨k, hk, hs⟩
      have hp : (State.get (n := n) (b.state k) p).pending = true := pending k (by omega)
      rcases h with h | ⟨a, ⟨d, rfl⟩, step, _⟩
      · refine absurd ⟨.tick 1, State.map (n := n) (b.state k) (·.tick c 1), ⟨1, rfl⟩, rfl,
          fun e => ?_⟩ h
        have := congrArg (fun s => (State.get (n := n) s p).age) e
        simp only [State.get_map, Probe.tick, hp, ite_true] at this
        simp only [x] at hs
        omega
      · simp only [model, next, Option.ite_none_right_eq_some, Option.some.injEq] at step
        have age : (x (k + 1)).age = min ((x k).age + d) (c.timeout + 1) := by
          simp only [x]; rw [← step.2]; simp [Probe.tick, hp]
        have hd := step.1
        obtain ⟨l, hl, hs⟩ := ih (k + 1) (by omega) (by omega)
        exact ⟨l, by omega, hs⟩
  obtain ⟨j, hj, hs⟩ := stale _ i (Nat.le_refl i) (Nat.le_refl _)
  have stale : ∀ k, j ≤ k → (x k).stale c = true := fun k hk => by
    have := older j k hj hk
    simp [Probe.stale, pending k (by omega)]; omega
  have ends : ∀ k, j ≤ k → ((x k).sweep c).pending = false := fun k hk => by
    simp [Probe.sweep, stale k hk, finalize_pending hc]
  -- The sweep is enabled whenever the loop is idle, so it is taken, and ends the probe.
  obtain ⟨k, hk, a, rfl, step, _⟩ := sweeps (by
    intro k
    obtain ⟨l, hl, idle⟩ := idle_recurs hc shares distinct b sends (max j k)
    refine ⟨l, by omega, .sweep, State.map (n := n) (b.state l) (·.sweep c), rfl, ?_, fun e => ?_⟩
    · simp [model, next, idle]
    · have := congrArg (fun s => (State.get (n := n) s p).pending) e
      simp only [State.get_map] at this
      have h1 := ends l (by omega)
      have h2 := pending l (by omega)
      simp only [x] at h1 h2
      simp [h1, h2] at this) j
  simp only [model, next, Option.ite_none_right_eq_some, Option.some.injEq] at step
  have h1 := ends k hk
  have h2 := pending (k + 1) (by omega)
  simp only [x] at h1 h2
  rw [← step.2, State.get_map, h1] at h2
  exact absurd h2 (by simp)

end Verification.ProbeLifecycle
