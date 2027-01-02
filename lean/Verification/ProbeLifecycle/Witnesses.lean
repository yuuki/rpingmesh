import Verification.ProbeLifecycle.Counterexamples
import Verification.ProbeLifecycle.Theorems
import Verification.ProbeLifecycle.Liveness

/-!
# The theorems are not vacuous

A theorem "if A, then B" says nothing when A never holds. Here the premises hold
for a concrete prober and a concrete environment, executions reach the
situations that the properties talk about, and a fair execution exists. For the
liveness theorem, each fairness assumption is also shown to be necessary.
-/

namespace Verification.ProbeLifecycle

/-! ## The premises hold together -/

/-- The prober as the code runs it: one loop, results emitted after the lock has
been released, and a duplicated probe answered with two ACK pairs. -/
theorem proberAsRun_contract : proberAsRun.config.Contract ∧
    proberAsRun.config.pairs ≤ proberAsRun.config.keptPairs ∧
    proberAsRun.config.serialLoop = true := by
  refine ⟨?_, by decide, rfl⟩
  constructor <;> decide

theorem tags_assumptions : tags.SharesT3 2 proberAsRun.config ∧ tags.DistinctT3 2 proberAsRun.config ∧
    tags.NonZero 2 proberAsRun.config := by
  refine ⟨?_, ?_, ?_⟩ <;> simp only [Env.SharesT3, Env.DistinctT3, Env.NonZero] <;> decide

/-- The premise `c.pairs = 1`, for the theorems that need it. -/
theorem contract_onePair : one.Contract ∧ one.pairs = 1 ∧ tags.SharesT3 3 one := by
  refine ⟨?_, rfl, ?_⟩
  · constructor <;> decide
  · simp only [Env.SharesT3]; decide

/-! ## The situations occur -/

/-- A success, emitted, with the ACKs in the reverse order and both before the
send call has returned. -/
theorem success_reached : proberAsRun.Reaches fun p x =>
    x.results = [⟨.success, measurement tags p 0⟩] ∧ x.sending = false :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 0, .ackArrives 0 0 .first 0, .sendOk 0,
    .emit 0] (by decide +kernel)

/-- Both ACKs are there, and the send call has not returned. -/
theorem acks_before_send_reached : proberAsRun.Reaches fun _ x =>
    x.sending = true ∧ x.pending = true ∧ x.pairArrived :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 0, .ackArrives 0 0 .first 0]
    (by decide +kernel)

/-- A timeout with the timestamps of the send completion and the second ACK. -/
theorem partial_timeout_reached : proberAsRun.Reaches fun p x =>
    x.results = [⟨.timeout, { measurement tags p 0 with t5 := 0 }⟩] :=
  Instance.reaches [.startProbe 0, .sendOk 0, .tick 1, .ackArrives 0 0 .second 0, .tick 1, .sweep,
    .emit 0] (by decide +kernel)

/-- A send error although both ACKs arrived: the packet was on the wire. -/
theorem sendError_after_acks_reached : proberAsRun.Reaches fun _ x =>
    x.hasOutcome .sendError ∧ x.pairArrived :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 0, .ackArrives 0 0 .first 0, .sendFail 0]
    (by decide +kernel)

/-- A success although another pair stays half. -/
theorem success_beside_half_pair_reached : proberAsRun.Reaches fun p x =>
    x.allResults = [⟨.success, measurement tags p 0⟩] ∧ x.firstArrived = [0, 1] ∧
      x.secondArrived = [0] :=
  Instance.reaches [.startProbe 1, .ackArrives 1 1 .first 0, .ackArrives 1 0 .first 0, .sendOk 1,
    .ackArrives 1 0 .second 0] (by decide +kernel)

/-- Two complete pairs: the send completion finds both. -/
theorem two_complete_pairs_reached : proberAsRun.Reaches fun _ x =>
    x.pending = true ∧ x.firstArrived = [0, 1] ∧ x.secondArrived = [0, 1] :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 0, .ackArrives 0 1 .second 0,
    .ackArrives 0 1 .first 0, .ackArrives 0 0 .first 0] (by decide +kernel)

/-! ## Liveness

Each execution below runs a few actions and then stays as it is. In the state where
it stays, an action that can change nothing owes nothing to fairness. -/

section Liveness

variable {n : Nat} {c : Config} {env : Env}

def script (n : Nat) (c : Config) (env : Env) (actions : List (Action n)) :
    (model n c env).Behavior :=
  .ofSchedule (s := initial n) rfl (actions[·]?)

theorem script_stays (actions : List (Action n)) (t : State n)
    (h : (model n c env).scheduled (initial n) (actions[·]?) actions.length = t) (i : Nat)
    (hi : actions.length ≤ i) : (script n c env actions).state i = t :=
  ((model n c env).scheduled_stays _ actions i hi).trans h

/-- In `t` no step of the loop, of a send call or of the clock changes anything. -/
def sendsDone (t : State n) : Prop := ∀ p : Fin n, (t.get p).sending = false
def emitsDone (t : State n) : Prop := ∀ p : Fin n, (t.get p).emitting = []
def clockDone (c : Config) (t : State n) : Prop :=
  ∀ p : Fin n, (t.get p).pending = true → (t.get p).age = c.timeout + 1
def sweepDone (c : Config) (env : Env) (t : State n) : Prop :=
  next c env t .sweep = none ∨ next c env t .sweep = some t

instance (t : State n) : Decidable (sendsDone t) := by unfold sendsDone; infer_instance
instance (t : State n) : Decidable (emitsDone t) := by unfold emitsDone; infer_instance
instance (t : State n) : Decidable (clockDone c t) := by unfold clockDone; infer_instance
instance (t : State n) : Decidable (sweepDone c env t) := by unfold sweepDone; infer_instance

section
variable {t : State n}

theorem sends_disabled (h : sendsDone t) (p : Fin n) :
    ¬ (model n c env).Enabled (fun a => a = .sendOk p ∨ a = .sendFail p) t := by
  rintro ⟨a, u, rfl | rfl, step, _⟩ <;> simp [next, h p] at step

theorem emits_disabled (h : emitsDone t) (p : Fin n) :
    ¬ (model n c env).Enabled (· = .emit p) t := by
  rintro ⟨a, u, rfl, step, _⟩; simp [next, h p] at step

theorem clock_disabled (h : clockDone c t) :
    ¬ (model n c env).Enabled (fun a => ∃ d, a = .tick d) t := by
  rintro ⟨a, u, ⟨d, rfl⟩, step, moved⟩
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at step
  refine moved (step.2 ▸ ?_)
  obtain ⟨ps⟩ := t
  simp only [State.map, State.mk.injEq]
  ext j hj : 1
  have age := h ⟨j, hj⟩
  simp only [State.get] at age
  simp only [Vector.getElem_map, Probe.tick]
  split
  · rename_i hp
    have := age hp
    rw [show min (ps[j].age + d) (c.timeout + 1) = ps[j].age by omega]
  · rfl

theorem sweep_disabled (h : sweepDone c env t) : ¬ (model n c env).Enabled (· = .sweep) t := by
  rintro ⟨a, u, rfl, step, moved⟩
  change next c env t .sweep = some u at step
  rcases h with h | h <;> rw [h] at step
  · simp at step
  · exact moved (by simpa using step.symm)

end

variable {b : (model n c env).Behavior} {k : Nat} {t : State n} (stays : ∀ i, k ≤ i → b.state i = t)
include stays

theorem sendsReturn_of_done (h : sendsDone t) : SendsReturn b := fun p =>
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ sends_disabled h p).1

theorem resultsEmitted_of_done (h : emitsDone t) : ResultsEmitted b := fun p =>
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ emits_disabled h p).1

theorem timePasses_of_done (h : clockDone c t) : TimePasses b :=
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ clock_disabled h).1

theorem sweepRecurs_of_done (h : sweepDone c env t) : SweepRecurs b :=
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ sweep_disabled h).2

/-- A probe that is registered and has no emitted result in the last state never gets one. -/
theorem not_finalized (p : Fin n) (h : (t.get p).started = true ∧ (t.get p).results = []) :
    ¬ Finalized b := by
  intro f
  obtain ⟨j, hj, r⟩ := f p k (by rw [stays k (Nat.le_refl k)]; exact h.1)
  rw [stays j hj] at r
  exact r h.2

end Liveness

/-- The premises of `eventualFinalization` hold for an execution with a lost ACK, in which the
sweep has to end the probe. -/
theorem fair_execution : ∃ b : (model 1 proberAsRun.config tags).Behavior,
    SendsReturn b ∧ ResultsEmitted b ∧ TimePasses b ∧ SweepRecurs b ∧
      ∃ i, ((b.state i).get 0).results.map (·.outcome) = [.timeout] := by
  let actions : List (Action 1) :=
    [.startProbe 0, .sendOk 0, .ackArrives 0 0 .first 0, .tick 2, .sweep, .emit 0]
  have stays := script_stays (c := proberAsRun.config) (env := tags) actions _ rfl
  exact ⟨script 1 proberAsRun.config tags actions,
    sendsReturn_of_done stays (by decide +kernel), resultsEmitted_of_done stays (by decide +kernel),
    timePasses_of_done stays (by decide +kernel), sweepRecurs_of_done stays (by decide +kernel),
    6, by decide +kernel⟩

/-- Without `SendsReturn` the loop hangs in the send call and never sweeps. -/
theorem sendsReturn_needed : ∃ b : (model 1 proberAsRun.config tags).Behavior,
    ResultsEmitted b ∧ TimePasses b ∧ SweepRecurs b ∧ ¬ Finalized b := by
  have stays := script_stays (c := proberAsRun.config) (env := tags)
    [.startProbe (0 : Fin 1), .tick 2] _ rfl
  exact ⟨_, resultsEmitted_of_done stays (by decide +kernel),
    timePasses_of_done stays (by decide +kernel), sweepRecurs_of_done stays (by decide +kernel),
    not_finalized stays 0 (by decide +kernel)⟩

/-- Without `ResultsEmitted` a result is decided and never seen. -/
theorem resultsEmitted_needed : ∃ b : (model 1 proberAsRun.config tags).Behavior,
    SendsReturn b ∧ TimePasses b ∧ SweepRecurs b ∧ ¬ Finalized b := by
  have stays := script_stays (c := proberAsRun.config) (env := tags)
    [.startProbe (0 : Fin 1), .sendFail 0] _ rfl
  exact ⟨_, sendsReturn_of_done stays (by decide +kernel),
    timePasses_of_done stays (by decide +kernel), sweepRecurs_of_done stays (by decide +kernel),
    not_finalized stays 0 (by decide +kernel)⟩

/-- Without `TimePasses` a probe never becomes stale. -/
theorem timePasses_needed : ∃ b : (model 1 proberAsRun.config tags).Behavior,
    SendsReturn b ∧ ResultsEmitted b ∧ SweepRecurs b ∧ ¬ Finalized b := by
  have stays := script_stays (c := proberAsRun.config) (env := tags)
    [.startProbe (0 : Fin 1), .sendOk 0] _ rfl
  exact ⟨_, sendsReturn_of_done stays (by decide +kernel),
    resultsEmitted_of_done stays (by decide +kernel), sweepRecurs_of_done stays (by decide +kernel),
    not_finalized stays 0 (by decide +kernel)⟩

/-- Without a sweep a stale probe stays pending. -/
theorem sweep_needed : ∃ b : (model 1 proberAsRun.config tags).Behavior,
    SendsReturn b ∧ ResultsEmitted b ∧ TimePasses b ∧ ¬ Finalized b := by
  have stays := script_stays (c := proberAsRun.config) (env := tags)
    [.startProbe (0 : Fin 1), .sendOk 0, .tick 2] _ rfl
  exact ⟨_, sendsReturn_of_done stays (by decide +kernel),
    resultsEmitted_of_done stays (by decide +kernel), timePasses_of_done stays (by decide +kernel),
    not_finalized stays 0 (by decide +kernel)⟩

/-- `SweepRecurs` has to be strong fairness when probes are endless. The sweep is enabled again
and again, but never for long: probe 1 is sent, fails and is replaced for ever,
while probe 0 is stale. So the code must come to the sweep between sends. -/
theorem strong_sweep_needed : ∃ b : (model 2 proberEndless.config tags).Behavior,
    SendsReturn b ∧ ResultsEmitted b ∧ TimePasses b ∧ b.WeakFair (· = .sweep) ∧ ¬ Finalized b := by
  let m := model 2 proberEndless.config tags
  let schedule : Nat → Option (Action 2) := fun i =>
    if i < 3 then [.startProbe 0, .sendOk 0, .tick 2][i]?
    else [.startProbe 1, .sendFail 1, .recycle 1][i % 3]?
  let b : m.Behavior := .ofSchedule (s := initial 2) rfl schedule
  let idle := b.state 3
  let sending := b.state 4
  let failed := b.state 5
  have step : ∀ i, b.state (i + 1) = ((schedule i).bind (m.next (b.state i))).getD (b.state i) :=
    fun _ => rfl
  have at_ : ∀ k, schedule (3 + 3 * k) = some (.startProbe 1) ∧
      schedule (3 + 3 * k + 1) = some (.sendFail 1) ∧ schedule (3 + 3 * k + 2) = some (.recycle 1) := by
    intro k
    have h0 : (3 + 3 * k) % 3 = 0 := by omega
    have h1 : (3 + 3 * k + 1) % 3 = 1 := by omega
    have h2 : (3 + 3 * k + 2) % 3 = 2 := by omega
    simp only [schedule, h0, h1, h2]
    refine ⟨?_, ?_, ?_⟩ <;> rw [ite_eq_right (by omega)] <;> rfl
  have round : ∀ k, b.state (3 + 3 * k) = idle ∧ b.state (3 + 3 * k + 1) = sending ∧
      b.state (3 + 3 * k + 2) = failed := by
    have from_ : ∀ k, b.state (3 + 3 * k) = idle → b.state (3 + 3 * k + 1) = sending ∧
        b.state (3 + 3 * k + 2) = failed := by
      intro k h
      have h1 : b.state (3 + 3 * k + 1) = sending := by
        rw [step, (at_ k).1, h]; decide +kernel
      refine ⟨h1, ?_⟩
      rw [step, (at_ k).2.1, h1]; decide +kernel
    intro k
    induction k with
    | zero => exact ⟨rfl, from_ 0 rfl⟩
    | succ k ih =>
      refine ⟨?_, from_ _ ?_⟩ <;>
      · rw [show 3 + 3 * (k + 1) = 3 + 3 * k + 2 + 1 by omega, step, (at_ k).2.2, ih.2.2]
        decide +kernel
  refine ⟨b, fun p i => ⟨3 + 3 * i, by omega, .inl ?_⟩, fun p i => ⟨3 + 3 * i, by omega, .inl ?_⟩,
    fun i => ⟨3 + 3 * i, by omega, .inl ?_⟩, fun i => ⟨3 + 3 * i + 1, by omega, .inl ?_⟩, ?_⟩
  · rw [(round i).1]; exact sends_disabled (by decide +kernel) p
  · rw [(round i).1]; exact emits_disabled (by decide +kernel) p
  · rw [(round i).1]; exact clock_disabled (by decide +kernel)
  · rw [(round i).2.1]; exact sweep_disabled (by decide +kernel)
  · intro f
    obtain ⟨j, hj, r⟩ := f 0 3 (by decide +kernel)
    apply r
    have : j = 3 + 3 * ((j - 3) / 3) ∨ j = 3 + 3 * ((j - 3) / 3) + 1 ∨
      j = 3 + 3 * ((j - 3) / 3) + 2 := by omega
    have h := round ((j - 3) / 3)
    rcases this with e | e | e <;> rw [e]
    · rw [h.1]; decide +kernel
    · rw [h.2.1]; decide +kernel
    · rw [h.2.2]; decide +kernel

end Verification.ProbeLifecycle
