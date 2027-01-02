import Verification.ProbeLifecycle.Invariant

/-!
# Safety of the probe life cycle

For any number of probes, any stale timeout, any timestamps and any number of ACK
pairs, in every reachable state. Each theorem names the assumptions that it
needs; `Counterexamples.lean` has an execution without each of them, and
`Witnesses.lean` executions that satisfy every premise.
-/

namespace Verification.ProbeLifecycle

variable {n : Nat} {c : Config} {env : Env} {s : State n}

theorem atMostOnceResult (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) (p : Fin n) :
    AtMostOnceResult (s.get p) :=
  (inv_reachable hc shares distinct h p).once

/-- A probe has one result, so what holds of one result holds of all. -/
theorem Inv.only {p : Nat} {x : Probe} (h : Inv c env p x) {r r' : Result} (hr : r ∈ x.allResults)
    (hr' : r' ∈ x.allResults) : r = r' := by
  have := h.once
  match hl : x.allResults, this with
  | [], _ => simp [hl] at hr
  | [a], _ => simp_all

theorem noConflictingResults (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) (p : Fin n) :
    NoConflictingResults (s.get p) := by
  have inv := inv_reachable hc shares distinct h p
  rintro ⟨⟨r, hr, ho⟩, ⟨r', hr', ho'⟩ | ⟨r', hr', ho'⟩⟩ <;>
  · have := inv.only hr hr'
    simp_all

theorem noPendingAfterFinalization (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) (p : Fin n) :
    NoPendingAfterFinalization (s.get p) := by
  have inv := inv_reachable hc shares distinct h p
  intro hr
  cases hp : (s.get p).pending with
  | false => rfl
  | true => exact absurd (inv.pending.mp hp).2 hr

theorem noLostProbe (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) (p : Fin n) :
    NoLostProbe (s.get p) := by
  have inv := inv_reachable hc shares distinct h p
  intro started
  by_cases hr : (s.get p).allResults = []
  · exact .inl (inv.pending.mpr ⟨started, hr⟩)
  · exact .inr hr

theorem Inv.success {p : Nat} {x : Probe} (h : Inv c env p x) {r : Result}
    (hr : r ∈ x.allResults) (ho : r.outcome = .success) :
    ∃ q < c.pairs, r.ts = measurement env p q ∧ x.sendArrived = true ∧
      q ∈ x.firstArrived ∧ q ∈ x.secondArrived := by
  simpa [Result.Inv, ho] using h.results r hr

theorem completeBeforeSuccess (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (nonZero : env.NonZero n c)
    (h : (model n c env).Reachable s) (p : Fin n) : CompleteBeforeSuccess (s.get p) := by
  intro r hr ho
  obtain ⟨q, hq, ts, sent, first, second⟩ :=
    (inv_reachable hc shares distinct h p).success hr ho
  exact ⟨ts ▸ nonZero p p.isLt q hq, sent, List.ne_nil_of_mem first, List.ne_nil_of_mem second⟩

theorem singlePairSuccess (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) (p : Fin n) :
    SinglePairSuccess c env p (s.get p) := by
  intro r hr ho
  obtain ⟨q, hq, ts, _⟩ := (inv_reachable hc shares distinct h p).success hr ho
  exact ⟨q, by simpa using hq, ts⟩

/-- A probe that holds T1, T2 and a pair, or has lost them, has the success. -/
theorem Inv.pair_succeeds {p : Nat} {x : Probe} (hc : c.Contract) (room : c.pairs ≤ c.keptPairs)
    (h : Inv c env p x) : CompletePairSucceeds x := by
  rintro sent ⟨q, first, second⟩
  have started : x.started = true := by
    cases hs : x.started with
    | true => rfl
    | false => simp [h.fresh hs] at sent
  by_cases hr : x.allResults = []
  · have hp := h.pending.mpr ⟨started, hr⟩
    obtain ⟨qs, hq⟩ := h.entry hp
    have := (hq.complete_iff hc).mpr
      ⟨sent, q, hq.misses_none h.bound room (.inl first), first, second⟩
    simp [h.waiting hp] at this
  · obtain ⟨r, hr⟩ := List.exists_mem_of_ne_nil _ hr
    refine ⟨r, hr, ?_⟩
    have := h.results r hr
    cases ho : r.outcome with
    | success => rfl
    | timeout =>
      simp only [Result.Inv, ho] at this
      exact absurd ⟨sent, q, first, second⟩ (this.2.2 room)
    | sendError => simp [Result.Inv, ho, sent] at this

/-- It needs room for every pair that the responder may send. -/
theorem completePairSucceeds (hc : c.Contract) (room : c.pairs ≤ c.keptPairs)
    (shares : env.SharesT3 n c) (distinct : env.DistinctT3 n c)
    (h : (model n c env).Reachable s) (p : Fin n) : CompletePairSucceeds (s.get p) :=
  (inv_reachable hc shares distinct h p).pair_succeeds hc room

theorem Inv.sendError_justified {p : Nat} {x : Probe} (h : Inv c env p x) :
    SendErrorJustified x := by
  intro r hr ho
  have := h.results r hr
  simp only [Result.Inv, ho] at this
  exact ⟨this.1, this.2.1⟩

theorem failuresLackAPair (hc : c.Contract) (room : c.pairs ≤ c.keptPairs)
    (shares : env.SharesT3 n c) (distinct : env.DistinctT3 n c)
    (h : (model n c env).Reachable s) (p : Fin n) : FailuresLackAPair c (s.get p) := by
  have inv := inv_reachable hc shares distinct h p
  refine ⟨fun r hr ho => ?_, inv.sendError_justified⟩
  have := inv.results r hr
  simp only [Result.Inv, ho] at this
  exact ⟨this.1, this.2.2 room⟩

/-- With one pair, "a first and a second ACK arrived" means that the pair did. -/
theorem Inv.one_pair {p : Nat} {x : Probe} (h : Inv c env p x) (one : c.pairs = 1)
    (arrived : x.allArrived) : x.pairArrived := by
  obtain ⟨_, first, second⟩ := arrived
  obtain ⟨q, hq⟩ := List.exists_mem_of_ne_nil _ first
  obtain ⟨r, hr⟩ := List.exists_mem_of_ne_nil _ second
  have h1 := h.bound q (.inl hq)
  have h2 := h.bound r (.inr hr)
  have : q = r := by omega
  exact ⟨q, hq, this ▸ hr⟩

theorem ackOrderIndependence (hc : c.Contract) (one : c.pairs = 1) (shares : env.SharesT3 n c)
    (h : (model n c env).Reachable s) (p : Fin n) :
    AckOrderIndependence c env p (s.get p) := by
  have distinct : env.DistinctT3 n c := fun _ _ q hq r hr _ => by omega
  have inv := inv_reachable hc shares distinct h p
  have room : c.pairs ≤ c.keptPairs := by have := hc.keptPairs; omega
  exact ⟨singlePairSuccess hc shares distinct h p,
    fun arrived => inv.pair_succeeds hc room arrived.1 (inv.one_pair one arrived)⟩

theorem failuresAreJustified (hc : c.Contract) (one : c.pairs = 1) (shares : env.SharesT3 n c)
    (h : (model n c env).Reachable s) (p : Fin n) : FailuresAreJustified c (s.get p) := by
  have distinct : env.DistinctT3 n c := fun _ _ q hq r hr _ => by omega
  have inv := inv_reachable hc shares distinct h p
  have room : c.pairs ≤ c.keptPairs := by have := hc.keptPairs; omega
  have := failuresLackAPair hc room shares distinct h p
  exact ⟨fun r hr ho => ⟨(this.1 r hr ho).1, fun arrived =>
    (this.1 r hr ho).2 ⟨arrived.1, inv.one_pair one arrived⟩⟩, this.2⟩

theorem exactTimestamps (hc : c.Contract) (room : c.pairs ≤ c.keptPairs)
    (shares : env.SharesT3 n c) (distinct : env.DistinctT3 n c)
    (h : (model n c env).Reachable s) (p : Fin n) : ExactTimestamps c env p (s.get p) := by
  have inv := inv_reachable hc shares distinct h p
  refine ⟨?_, fun r hr => ?_⟩
  · split
    · rename_i hp
      obtain ⟨qs, hq⟩ := inv.entry hp
      refine ⟨hq.reported_exact hc inv.bound, fun q _ ha => ?_, fun k hk => ?_, ?_⟩
      · rw [hq.pairs]
        exact List.mem_map_of_mem (hq.misses_none inv.bound room ha)
      · rw [hq.pairs] at hk
        obtain ⟨q, hm, rfl⟩ := List.mem_map.mp hk
        exact ⟨q, by simpa using inv.bound q (hq.answered q hm), hq.answered q hm, rfl⟩
      · rw [hq.pairs, List.nodup_iff_pairwise_ne, List.pairwise_map]
        refine hq.nodup.imp_of_mem fun {a b} ha hb ne e => ne ?_
        have t3 : ∀ q ∈ qs, (suppliedPair env p (s.get p) q).t3 = (env.ack p q .first).t3 := by
          intro q hm
          have := hq.answered q hm
          simp only [Probe.answered] at this
          simp [suppliedPair, supplied, measurement, this]
        have bound := fun q hm => inv.bound q (hq.answered q hm)
        exact distinct p p.isLt a (bound a ha) b (bound b hb) (by rw [← t3 a ha, ← t3 b hb, e])
    · rename_i hp
      exact inv.noEntry (by simpa using hp)
  · have := inv.results r hr
    cases ho : r.outcome with
    | success =>
      obtain ⟨q, hq, ts, sent, first, second⟩ := inv.success hr ho
      simp only [reduceCtorEq, ite_false]
      refine ⟨q, by simpa using hq, ?_, .inr (.inl first)⟩
      simp [ts, supplied, sent, first, second]
    | timeout =>
      simp only [Result.Inv, ho] at this
      simpa using this.2.1
    | sendError =>
      simp only [Result.Inv, ho] at this
      simpa using this.2.2

/-! ## One loop that sends and sweeps -/

theorem State.loopIdle_serial {s : State n} (serial : c.serialLoop = true) :
    s.loopIdle c = true ↔ ∀ p : Fin n, (s.get p).sending = false := by
  simp [State.loopIdle, serial, State.get, Vector.all_eq_true, Fin.forall_iff]

/-- An ACK does not end a probe whose send has not returned. -/
theorem takeAck_pending {x : Probe} (hc : c.Contract) (ack : Ack) (d : AckData)
    (sent : x.entry.sent = false) :
    (x.takeAck c ack d).pending = x.pending ∧ (x.takeAck c ack d).sending = x.sending := by
  by_cases hp : x.pending = true <;>
    simp [Probe.takeAck, Probe.update, hp, Entry.complete, hc.requireSend, sent]

@[simp] theorem noteAck_same (x : Probe) (q : Nat) (ack : Ack) :
    (x.noteAck q ack).sending = x.sending ∧ (x.noteAck q ack).pending = x.pending ∧
      (x.noteAck q ack).entry = x.entry := by
  cases ack <;> simp only [Probe.noteAck] <;> split <;> simp

@[simp] theorem finalize_sending (x : Probe) (r : Result) :
    (x.finalize c r).sending = x.sending := by
  simp only [Probe.finalize]; split <;> split <;> rfl

@[simp] theorem sendOk_sending (x : Probe) (t1 t2 : Nat) : (x.sendOk c t1 t2).sending = false := by
  simp only [Probe.sendOk, Probe.update, Probe.noteSend]
  repeat' split
  all_goals simp

@[simp] theorem sendFail_sending (x : Probe) : (x.sendFail c).sending = false := by
  simp only [Probe.sendFail]; split <;> simp

/-- At most one send is in progress, and its probe is pending. -/
def Serial (s : State n) : Prop :=
  (∀ p : Fin n, SendingIsPending (s.get p)) ∧
    ∀ p r : Fin n, (s.get p).sending = true → (s.get r).sending = true → p = r

theorem serial_reachable (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (serial : c.serialLoop = true)
    (h : (model n c env).Reachable s) : Serial s := by
  refine (h.invariant (P := fun s => (∀ p : Fin n, Inv c env p (State.get s p)) ∧ Serial s)
    ?_ ?_).2
  · rintro s rfl
    exact ⟨inv_reachable hc shares distinct (.init rfl), by
      constructor <;> simp [SendingIsPending]⟩
  · rintro (s : State n) a (t : State n) ⟨inv, pend, unique⟩ step
    refine ⟨Inv.next hc shares distinct inv step, ?_⟩
    -- A step that only ends sends, and ends no other pending probe.
    have keep : (∀ r : Fin n, (t.get r).sending = true →
        (s.get r).sending = true ∧ (t.get r).pending = (s.get r).pending) → Serial t := fun e =>
      ⟨fun r hr => (e r hr).2 ▸ pend r (e r hr).1,
       fun p r hp hr => unique p r (e p hp).1 (e r hr).1⟩
    simp only [model] at step
    cases a <;> simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
      Bool.and_eq_true] at step
    case startProbe p =>
      obtain ⟨⟨_, idle⟩, rfl⟩ := step
      have idle := (State.loopIdle_serial serial).mp idle
      constructor
      · intro r; by_cases e : p = r <;>
          simp [SendingIsPending, e, Probe.start, hc.registerBeforeSend, idle]
      · intro q r hq hr
        by_cases e : p = q <;> by_cases e' : p = r <;> simp_all
    case rejectTarget => exact step.2 ▸ ⟨pend, unique⟩
    case sweep =>
      obtain ⟨idle, rfl⟩ := step
      have idle := (State.loopIdle_serial serial).mp idle
      apply keep
      intro r hr
      have : ((s.get r).sweep c).sending = (s.get r).sending := by
        simp only [Probe.sweep]; split <;> simp
      simp [this, idle] at hr
    case tick d =>
      obtain ⟨_, rfl⟩ := step
      apply keep
      intro r hr
      simp only [State.get_map, Probe.tick] at hr ⊢
      split at hr <;> simp_all
    case ackArrives p q ack copy =>
      obtain ⟨_, rfl⟩ := step
      apply keep
      intro r hr
      by_cases e : p = r
      · subst e
        have hs : (s.get p).sending = true := by
          simp only [State.get_set, ite_true, Probe.ackArrives, Probe.takeAck, Probe.update] at hr
          revert hr; (repeat' split) <;> simp
        have hp := pend p hs
        obtain ⟨qs, hq⟩ := (inv p).entry hp
        have sent := hq.sent.trans ((inv p).sending hs)
        have := takeAck_pending hc ack (if q ∈ (s.get p).arrived ack then
          { env.ack p q ack with received := copy } else env.ack p q ack)
          (x := (s.get p).noteAck q ack) (by simpa using sent)
        simpa [Probe.ackArrives, hs] using this.1
      · simpa [e] using hr
    case strayEvent p ack defect data =>
      obtain ⟨_, rfl⟩ := step
      have : c.drops defect = true := by
        cases defect <;> simp [Config.drops, hc.checkSource, hc.checkEvent]
      simpa [this] using ⟨pend, unique⟩
    case sendOk p | sendFail p | emit p | recycle p =>
      obtain ⟨_, rfl⟩ := step
      apply keep
      intro r hr
      by_cases e : p = r <;> simp_all [Probe.emit, Probe.recycle]

theorem sendingIsPending (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (serial : c.serialLoop = true)
    (h : (model n c env).Reachable s) (p : Fin n) : SendingIsPending (s.get p) :=
  (serial_reachable hc shares distinct serial h).1 p

end Verification.ProbeLifecycle
