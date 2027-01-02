import Verification.ProbeLifecycle.Properties

/-!
# The inductive invariant of the probe life cycle

`Inv` describes one probe completely: what its entry holds, and what its result
may be, in terms of the inputs that arrived. Every step of every probe keeps it
(`Inv.next`), so it holds in every reachable state (`inv_reachable`).
-/

namespace Verification.ProbeLifecycle

variable {c : Config} {env : Env}

/-! ## The invariant -/

/-- The entry of a pending probe: the pairs `qs` answered, in this order. -/
structure Entry.Inv (c : Config) (env : Env) (p : Nat) (x : Probe) (qs : List Nat) : Prop where
  sent : x.entry.sent = x.sendArrived
  t1 : x.entry.t1 = if x.sendArrived then env.t1 p else 0
  t2 : x.entry.t2 = if x.sendArrived then env.t2 p else 0
  nodup : qs.Nodup
  pairs : x.entry.pairs = qs.map (suppliedPair env p x)
  answered : ∀ q ∈ qs, x.answered q
  length : qs.length ≤ c.keptPairs
  /-- As long as there is room, no pair is missing. -/
  complete : qs.length < c.keptPairs → ∀ q, x.answered q → q ∈ qs

/-- The result of a probe, as far as it depends on its outcome. -/
def Result.Inv (c : Config) (env : Env) (p : Nat) (x : Probe) (r : Result) : Prop :=
  match r.outcome with
  | .success => ∃ q < c.pairs, r.ts = measurement env p q ∧ x.sendArrived = true ∧
      q ∈ x.firstArrived ∧ q ∈ x.secondArrived
  | .timeout => c.timeout < x.age ∧ exact c env p x r.ts ∧
      (c.pairs ≤ c.keptPairs → ¬ (x.sendArrived = true ∧ x.pairArrived))
  | .sendError => x.sending = false ∧ x.sendArrived = false ∧ r.ts = {}

structure Inv (c : Config) (env : Env) (p : Nat) (x : Probe) : Prop where
  fresh : x.started = false → x = {}
  once : x.allResults.length ≤ 1
  pending : x.pending = true ↔ x.started = true ∧ x.allResults = []
  noEntry : x.pending = false → x.entry = {}
  sending : x.sending = true → x.sendArrived = false
  bound : ∀ q, x.answered q → q < c.pairs
  entry : x.pending = true → ∃ qs, Entry.Inv c env p x qs
  waiting : x.pending = true → x.entry.complete c = false
  results : ∀ r ∈ x.allResults, r.Inv c env p x

/-! ## Lists -/

theorem mem_insertPair {q r : Nat} {l : List Nat} : r ∈ insertPair q l ↔ r = q ∨ r ∈ l := by
  induction l with
  | nil => simp [insertPair]
  | cons a l ih => simp only [insertPair]; split <;> (try split) <;> simp_all <;> grind

/-- Numbers below `n` without duplicates, `n` of them: these are all of them. -/
theorem mem_of_nodup_of_length {n : Nat} {l : List Nat} (nodup : l.Nodup) (bound : ∀ q ∈ l, q < n)
    (length : n ≤ l.length) {q : Nat} (h : q < n) : q ∈ l := by
  induction n generalizing l q with
  | zero => omega
  | succ n ih =>
    by_cases hn : n ∈ l
    · by_cases hq : q = n
      · exact hq ▸ hn
      · have : q ∈ l.erase n := by
          apply ih (nodup.erase n)
          · intro r hr
            have := bound r (List.mem_of_mem_erase hr)
            have : r ≠ n := fun e => by
              subst e; exact (List.Nodup.not_mem_erase nodup) hr
            omega
          · rw [List.length_erase_of_mem hn]; omega
          · omega
        exact List.mem_of_mem_erase this
    · have all : ∀ r ∈ l, r < n := fun r hr => by
        have := bound r hr
        have : r ≠ n := fun e => hn (e ▸ hr)
        omega
      have long : n ≤ (l.drop 1).length := by simp; omega
      cases l with
      | nil => simp at length
      | cons a l =>
        have ha : a ∈ l := ih (List.nodup_cons.mp nodup).2 (fun r hr => all r (by simp [hr]))
          (by simpa using long) (all a (by simp))
        exact absurd ha (List.nodup_cons.mp nodup).1

/-! ## What one ACK changes -/

theorem addAck_map (hc : c.Contract) {f f' : Nat → AckPair} {q : Nat} {d : AckData} {ack : Ack}
    {qs : List Nat} {room : Nat} (nodup : qs.Nodup) (length : qs.length ≤ room)
    (others : ∀ r ∈ qs, r ≠ q → f' r = f r) (t3 : ∀ r ∈ qs, (f r).t3 = d.t3 ↔ r = q)
    (known : q ∈ qs → (f q).add c ack d = f' q)
    (new : q ∉ qs → qs.length < room → ({} : AckPair).add c ack d = f' q) :
    addAck c ack d room (qs.map f) =
      (if q ∈ qs then qs else if qs.length < room then qs ++ [q] else qs).map f' := by
  induction qs generalizing room with
  | nil =>
    cases room with
    | zero => simp [addAck]
    | succ room => simpa [addAck] using new (by simp) (by simp)
  | cons r qs ih =>
    cases room with
    | zero => simp at length
    | succ room =>
      have hm := hc.matchPairs
      have hr := t3 r (by simp)
      obtain ⟨notin, nodup⟩ := List.nodup_cons.mp nodup
      by_cases h : r = q
      · subst h
        have rest : qs.map f = qs.map f' := List.map_congr_left fun a ha =>
          (others a (by simp [ha]) (fun e => notin (e ▸ ha))).symm
        simp [addAck, hr, known, rest]
      · have hne : ¬ (f r).t3 = d.t3 := fun e => h (hr.mp e)
        have := ih nodup (by simpa using length) (fun a ha => others a (by simp [ha]))
          (fun a ha => t3 a (by simp [ha])) (fun ha => known (by simp [ha]))
          (fun ha hl => new (by simp [ha, Ne.symm h]) (by simpa using hl))
        simp only [List.map_cons, addAck, hm, hne, Bool.not_true, Bool.or_false, decide_false,
          Bool.false_eq_true, ite_false, this, List.mem_cons, Ne.symm h, false_or, List.length_cons,
          Nat.add_lt_add_iff_right]
        have hf := others r (by simp) h
        split <;> (try split) <;> simp [hf]

/-- Of the pairs `qs`, a result shows one that is complete, or else the first. -/
theorem reportedPair_map {f : Nat → AckPair} {qs : List Nat} (h : qs ≠ []) :
    ∃ q ∈ qs, reportedPair (qs.map f) = f q ∧ ((∃ r ∈ qs, (f r).complete) → (f q).complete) := by
  unfold reportedPair
  cases hf : (qs.map f).find? (·.complete) with
  | some k =>
    obtain ⟨q, hq, rfl⟩ := List.mem_map.mp (List.mem_of_find?_eq_some hf)
    exact ⟨q, hq, rfl, fun _ => by simpa using List.find?_some hf⟩
  | none =>
    cases qs with
    | nil => exact absurd rfl h
    | cons q qs =>
      refine ⟨q, by simp, rfl, fun ⟨r, hr, hk⟩ => ?_⟩
      have := List.find?_eq_none.mp hf (f r) (List.mem_map_of_mem hr)
      exact absurd hk this

/-! ## What a result shows -/

theorem Entry.Inv.reported_exact {p : Nat} {x : Probe} {qs : List Nat} (hc : c.Contract)
    (h : Entry.Inv c env p x qs) (bound : ∀ q, x.answered q → q < c.pairs) :
    exact c env p x x.entry.reported := by
  by_cases hq : qs = []
  · have none : ∀ q, ¬ x.answered q := fun q ha => by
      have := h.complete (by simpa [hq] using hc.keptPairs) q ha
      simp [hq] at this
    have hf : x.firstArrived = [] := List.eq_nil_iff_forall_not_mem.mpr fun q hq => none q (.inl hq)
    have hs : x.secondArrived = [] := List.eq_nil_iff_forall_not_mem.mpr fun q hq => none q (.inr hq)
    refine ⟨0, by simpa using hc.pairs, ?_, .inl ⟨hf, hs⟩⟩
    simp [Entry.reported, h.pairs, hq, reportedPair, supplied, measurement, h.t1, h.t2, hf, hs]
  · obtain ⟨q, hq, hr, _⟩ := reportedPair_map (f := suppliedPair env p x) hq
    refine ⟨q, by simpa using bound q (h.answered q hq), ?_, .inr (h.answered q hq)⟩
    simp [Entry.reported, h.pairs, hr, suppliedPair, supplied, measurement, h.t1, h.t2]

theorem Entry.Inv.complete_iff {p : Nat} {x : Probe} {qs : List Nat} (hc : c.Contract)
    (h : Entry.Inv c env p x qs) :
    x.entry.complete c = true ↔
      x.sendArrived = true ∧ ∃ q ∈ qs, q ∈ x.firstArrived ∧ q ∈ x.secondArrived := by
  simp [Entry.complete, hc.requireSend, h.sent, h.pairs, AckPair.complete, suppliedPair]

theorem Entry.Inv.success {p : Nat} {x : Probe} {qs : List Nat} (hc : c.Contract)
    (h : Entry.Inv c env p x qs) (bound : ∀ q, x.answered q → q < c.pairs)
    (complete : x.entry.complete c = true) :
    Result.Inv c env p x ⟨.success, x.entry.reported⟩ := by
  obtain ⟨sent, r, hr, first, second⟩ := (h.complete_iff hc).mp complete
  obtain ⟨q, hq, hs, hk⟩ := reportedPair_map (f := suppliedPair env p x) (List.ne_nil_of_mem hr)
  have := hk ⟨r, hr, by simp [AckPair.complete, suppliedPair, first, second]⟩
  simp only [AckPair.complete, suppliedPair, Bool.and_eq_true, decide_eq_true_eq] at this
  refine ⟨q, bound q (h.answered q hq), ?_, sent, this.1, this.2⟩
  simp [Entry.reported, h.pairs, hs, suppliedPair, supplied, measurement, h.t1, h.t2, sent, this]

/-- With room for every pair, the entry misses none. -/
theorem Entry.Inv.misses_none {p : Nat} {x : Probe} {qs : List Nat} (h : Entry.Inv c env p x qs)
    (bound : ∀ q, x.answered q → q < c.pairs) (room : c.pairs ≤ c.keptPairs) {q : Nat}
    (ha : x.answered q) : q ∈ qs := by
  by_cases hl : qs.length < c.keptPairs
  · exact h.complete hl q ha
  · exact mem_of_nodup_of_length h.nodup (fun r hr => bound r (h.answered r hr)) (by omega) (bound q ha)

/-! ## The end of a probe -/

/-- Any result that `Result.Inv` allows may end a pending probe. -/
theorem Inv.finalize {p : Nat} {x : Probe} {r : Result} (hc : c.Contract)
    (started : x.started = true) (none : x.allResults = [])
    (sending : x.sending = true → x.sendArrived = false) (bound : ∀ q, x.answered q → q < c.pairs)
    (hr : r.Inv c env p x) : Inv c env p (x.finalize c r) := by
  have hm := hc.removeOnFinalize
  obtain ⟨h1, h2⟩ : x.results = [] ∧ x.emitting = [] := by simpa [Probe.allResults] using none
  cases ha : c.atomicEmit <;>
  · simp only [Probe.finalize, ha, hm, ite_true, h1, h2, Bool.false_eq_true, ite_false]
    constructor <;> simp_all [Probe.allResults, Result.Inv, exact, supplied, Probe.answered,
      Probe.pairArrived]

/-- After an input: the last missing one ends the probe with a success. -/
theorem Inv.settle {p : Nat} {x : Probe} {qs : List Nat} (hc : c.Contract)
    (started : x.started = true) (pending : x.pending = true) (none : x.allResults = [])
    (sending : x.sending = true → x.sendArrived = false) (bound : ∀ q, x.answered q → q < c.pairs)
    (entry : Entry.Inv c env p x qs) :
    Inv c env p (if x.entry.complete c then x.finalize c ⟨.success, x.entry.reported⟩ else x) := by
  by_cases hk : x.entry.complete c = true
  · simp only [hk, ite_true]
    exact .finalize hc started none sending bound (entry.success hc bound hk)
  · simp only [hk]
    constructor <;> simp_all
    exact ⟨qs, entry⟩

/-! ## The steps of one probe -/

theorem Inv.init (p : Nat) : Inv c env p {} := by
  constructor <;> simp [Probe.allResults, Probe.answered]

theorem Inv.start {p : Nat} {x : Probe} (hc : c.Contract) (h : Inv c env p x)
    (hs : x.started = false) : Inv c env p (x.start c) := by
  have := h.fresh hs
  subst this
  constructor <;> simp [Probe.start, Probe.allResults, Probe.answered, hc.registerBeforeSend]
  · exact ⟨[], by constructor <;> simp [Probe.answered]⟩
  · simp [Entry.complete]

theorem Inv.started_of_result {p : Nat} {x : Probe} (h : Inv c env p x) (hr : x.allResults ≠ []) :
    x.started = true := by
  cases hs : x.started with
  | true => rfl
  | false => exact absurd (by simp [h.fresh hs, Probe.allResults]) hr

/-- A change of `sending` that forgets nothing: the send of a probe with a result
returns. -/
theorem Inv.returned {p : Nat} {x : Probe} (h : Inv c env p x) (hs : x.started = true) :
    Inv c env p { x with sending := false } := by
  obtain ⟨_, h2, h3, h4, _, h6, h7, h8, h9⟩ := h
  refine ⟨by simp [hs], h2, h3, h4, by simp, h6, ?_, h8, ?_⟩
  · intro hp
    obtain ⟨qs, hq⟩ := h7 hp
    exact ⟨qs, { hq with pairs := hq.pairs, answered := hq.answered, complete := hq.complete }⟩
  · intro r hr
    have := h9 r hr
    revert this
    cases ho : r.outcome <;>
      simp [Result.Inv, ho, exact, supplied, Probe.answered, Probe.pairArrived]

theorem Inv.sendOk {p : Nat} {x : Probe} (hc : c.Contract) (h : Inv c env p x)
    (hs : x.sending = true) : Inv c env p (x.sendOk c (env.t1 p) (env.t2 p)) := by
  have started : x.started = true := by
    cases h' : x.started with
    | true => rfl
    | false => simp [h.fresh h'] at hs
  by_cases hp : x.pending = true
  · have none := (h.pending.mp hp).2
    obtain ⟨qs, hq⟩ := h.entry hp
    have none' : x.results = [] ∧ x.emitting = [] := by simpa [Probe.allResults] using none
    simp only [Probe.sendOk, hp, hc.registerBeforeSend, Bool.not_true, Bool.or_false, Probe.noteSend,
      Probe.allResults, none'.1, none'.2, List.append_nil, List.isEmpty_nil, ite_true, Probe.update]
    refine Inv.settle (qs := qs)
      (x := { x with sending := false, pending := true, results := [], emitting := [],
                     sendArrived := true,
                     entry := { x.entry with t1 := env.t1 p, t2 := env.t2 p, sent := true } })
      hc ?_ ?_ ?_ ?_ ?_ ?_
    · exact started
    · rfl
    · rfl
    · simp
    · exact h.bound
    constructor <;> try simp
    · exact hq.nodup
    · rw [hq.pairs]; rfl
    · exact hq.answered
    · exact hq.length
    · exact hq.complete
  · have some : x.allResults ≠ [] := fun e => hp (h.pending.mpr ⟨started, e⟩)
    have hp : x.pending = false := by simpa using hp
    have : x.sendOk c (env.t1 p) (env.t2 p) = { x with sending := false } := by
      have some : (x.results ++ x.emitting).isEmpty = false := by
        simpa [Probe.allResults] using some
      simp [Probe.sendOk, hc.registerBeforeSend, Probe.noteSend, Probe.update, Probe.allResults,
        some, hp]
    exact this ▸ h.returned started

theorem Inv.sendFail {p : Nat} {x : Probe} (hc : c.Contract) (h : Inv c env p x)
    (hs : x.sending = true) : Inv c env p (x.sendFail c) := by
  have started : x.started = true := by
    cases h' : x.started with
    | true => rfl
    | false => simp [h.fresh h'] at hs
  by_cases hp : x.pending = true
  · have none := (h.pending.mp hp).2
    have arrived := h.sending hs
    simp only [Probe.sendFail, hp, Bool.not_true, Bool.and_false, Bool.false_eq_true, ite_false]
    exact .finalize hc started none (by simp) h.bound ⟨rfl, arrived, rfl⟩
  · have hp : x.pending = false := by simpa using hp
    simpa [Probe.sendFail, hp, hc.sendErrorNeedsEntry] using h.returned started

theorem Inv.ackArrives {p : Nat} {x : Probe} {q : Nat} {ack : Ack} {copy : Nat} (hc : c.Contract)
    (shares : ∀ q < c.pairs, (env.ack p q .first).t3 = (env.ack p q .second).t3)
    (distinct : ∀ q < c.pairs, ∀ r < c.pairs,
      (env.ack p q .first).t3 = (env.ack p r .first).t3 → q = r)
    (h : Inv c env p x) (started : x.started = true) (hlt : q < c.pairs) :
    Inv c env p (x.ackArrives c q ack (env.ack p q ack) copy) := by
  by_cases hp : x.pending = true
  · have none := (h.pending.mp hp).2
    obtain ⟨qs, hq⟩ := h.entry hp
    have none' : x.results = [] ∧ x.emitting = [] := by simpa [Probe.allResults] using none
    -- The probe with the new arrival, before the prober has looked at it.
    let y := x.noteAck q ack
    have hy : y = match ack with
        | .first => { x with firstArrived := insertPair q x.firstArrived }
        | .second => { x with secondArrived := insertPair q x.secondArrived } := by
      cases ack <;> simp [y, Probe.noteAck, Probe.allResults, none']
    have answered : ∀ r, y.answered r ↔ r = q ∨ x.answered r := by
      intro r; cases ack <;> simp [hy, Probe.answered, mem_insertPair] <;> grind
    have arrived : ∀ r ∈ qs, r < c.pairs := fun r hr => h.bound r (hq.answered r hr)
    have yp : y.pending = true := by cases ack <;> simp [hy, hp]
    have ye : y.entry = x.entry := by cases ack <;> simp [hy]
    have added := addAck_map (c := c) (f := suppliedPair env p x) (f' := suppliedPair env p y) (q := q)
      (d := if q ∈ x.arrived ack then { env.ack p q ack with received := copy } else env.ack p q ack)
      (ack := ack) hc hq.nodup hq.length
      (by intro r _ hr; cases ack <;> simp [hy, suppliedPair, supplied, mem_insertPair, hr])
      (by
        intro r hr
        have ha := hq.answered r hr
        have hr := arrived r hr
        have h1 : (suppliedPair env p x r).t3 = (env.ack p r .first).t3 := by
          simp only [Probe.answered] at ha
          simp [suppliedPair, supplied, measurement, ha]
        have h2 : (if q ∈ x.arrived ack then { env.ack p q ack with received := copy }
            else env.ack p q ack).t3 = (env.ack p q .first).t3 := by
          cases ack <;> split <;> simp [shares q hlt]
        rw [h1, h2]
        exact ⟨distinct r hr q hlt, fun e => by rw [e]⟩)
      (by
        intro hm
        have ha := hq.answered q hm
        simp only [Probe.answered] at ha
        have := shares q hlt
        cases ack <;> by_cases hf : q ∈ x.firstArrived <;> by_cases hg : q ∈ x.secondArrived <;>
          simp_all [AckPair.add, suppliedPair, supplied, measurement, hc.firstCopyWins,
            mem_insertPair, Probe.arrived])
      (by
        intro hm hroom
        have ha : ¬ x.answered q := fun ha => hm (hq.complete hroom q ha)
        simp only [Probe.answered, not_or] at ha
        have := shares q hlt
        cases ack <;> simp_all [AckPair.add, suppliedPair, supplied, measurement,
          mem_insertPair, Probe.arrived])
    let qs' := if q ∈ qs then qs else if qs.length < c.keptPairs then qs ++ [q] else qs
    have hqs : ∀ r, r ∈ qs' → r = q ∨ r ∈ qs := by
      intro r; simp only [qs']; split <;> (try split) <;> simp +contextual; grind
    have hqs' : ∀ r ∈ qs, r ∈ qs' := by
      intro r; simp only [qs']; split <;> (try split) <;> simp +contextual
    show Inv c env p (y.takeAck c ack _)
    simp only [Probe.takeAck, Probe.update, yp, ite_true, ye, hq.pairs, added]
    refine Inv.settle (qs := qs')
      (x := { y with pending := true,
                     entry := { x.entry with pairs := qs'.map (suppliedPair env p y) } }) hc ?_ ?_ ?_ ?_ ?_ ?_
    · cases ack <;> simp [hy, started]
    · rfl
    · cases ack <;> simp [hy, Probe.allResults, none']
    · cases ack <;> simpa [hy] using h.sending
    · intro r hr
      rcases (answered r).mp hr with rfl | hr
      · exact hlt
      · exact h.bound r hr
    · constructor
      · cases ack <;> simpa [hy] using hq.sent
      · cases ack <;> simpa [hy] using hq.t1
      · cases ack <;> simpa [hy] using hq.t2
      · have := hq.nodup
        simp only [qs']; split <;> (try split) <;> grind
      · rfl
      · intro r hr
        refine (answered r).mpr ?_
        exact (hqs r hr).imp_right (hq.answered r)
      · have := hq.length
        simp only [qs']; split <;> (try split) <;> simp <;> omega
      · intro hl r hr
        have hl : qs.length < c.keptPairs := by
          simp only [qs'] at hl; revert hl; split <;> (try split) <;> simp <;> omega
        rcases (answered r).mp hr with rfl | hr
        · simp only [qs']; split <;> simp_all
        · exact hqs' r (hq.complete hl r hr)
  · have hp : x.pending = false := by simpa using hp
    have some : x.allResults.isEmpty = false := by
      have : x.allResults ≠ [] := fun e => by simp [h.pending.mpr ⟨started, e⟩] at hp
      simpa using this
    have : x.ackArrives c q ack (env.ack p q ack) copy = x := by
      simp [Probe.ackArrives, Probe.takeAck, Probe.noteAck, some, Probe.update, hp]
    rwa [this]

theorem Inv.tick {p : Nat} {x : Probe} {d : Nat} (h : Inv c env p x) : Inv c env p (x.tick c d) := by
  by_cases hp : x.pending = true
  · have none := (h.pending.mp hp).2
    have none' : x.results = [] ∧ x.emitting = [] := by simpa [Probe.allResults] using none
    obtain ⟨qs, hq⟩ := h.entry hp
    have started := (h.pending.mp hp).1
    simp only [Probe.tick, hp, ite_true]
    refine ⟨by simp [started], ?_, ?_, by simp, h.sending, h.bound, fun _ => ⟨qs, ?_⟩,
      fun _ => h.waiting hp, ?_⟩ <;> try simp [Probe.allResults, none', started]
    exact { hq with pairs := hq.pairs, answered := hq.answered, complete := hq.complete }
  · simpa [Probe.tick, hp] using h

theorem Inv.sweep {p : Nat} {x : Probe} (hc : c.Contract) (h : Inv c env p x) :
    Inv c env p (x.sweep c) := by
  by_cases hs : x.stale c = true
  · simp only [Probe.sweep, hs, ite_true]
    simp only [Probe.stale, Bool.and_eq_true, decide_eq_true_eq] at hs
    obtain ⟨hp, age⟩ := hs
    obtain ⟨started, none⟩ := h.pending.mp hp
    obtain ⟨qs, hq⟩ := h.entry hp
    refine .finalize hc started none h.sending h.bound ⟨age, hq.reported_exact hc h.bound, ?_⟩
    rintro room ⟨sent, q, first, second⟩
    have := (hq.complete_iff hc).mpr ⟨sent, q, hq.misses_none h.bound room (.inl first), first, second⟩
    simp [h.waiting hp] at this
  · simpa [Probe.sweep, hs] using h

theorem Inv.emit {p : Nat} {x : Probe} (h : Inv c env p x) : Inv c env p x.emit := by
  have same : x.emit.allResults = x.allResults := by
    simp only [Probe.emit, Probe.allResults, List.append_assoc, List.take_append_drop]
  refine ⟨?_, same ▸ h.once, ?_, h.noEntry, h.sending, h.bound, ?_, h.waiting, ?_⟩
  · intro hs; rw [h.fresh hs]; rfl
  · rw [same]; exact h.pending
  · intro hp
    obtain ⟨qs, hq⟩ := h.entry hp
    exact ⟨qs, { hq with pairs := hq.pairs, answered := hq.answered, complete := hq.complete }⟩
  · rw [same]; exact h.results

theorem Inv.recycle {p : Nat} {x : Probe} (h : Inv c env p x) (emitting : x.emitting = [])
    (some : x.results ≠ []) (sending : x.sending = false) : x.recycle = {} := by
  have hp : x.pending = false := by
    cases hp : x.pending with
    | false => rfl
    | true => exact absurd (by simpa [Probe.allResults, emitting] using (h.pending.mp hp).2) some
  simp [Probe.recycle, emitting, sending, hp, h.noEntry hp]

/-! ## The steps of all probes -/

@[simp] theorem State.get_set {n : Nat} (s : State n) (p r : Fin n) (x : Probe) :
    (s.set p x).get r = if p = r then x else s.get r := by
  simp [State.get, State.set, Vector.getElem_set, Fin.ext_iff]

@[simp] theorem State.get_map {n : Nat} (s : State n) (f : Probe → Probe) (p : Fin n) :
    (s.map f).get p = f (s.get p) := by simp [State.get, State.map]

@[simp] theorem get_initial {n : Nat} (p : Fin n) : (initial n).get p = {} := by
  simp [State.get, initial]

/-- Every step keeps the invariant of every probe. -/
theorem Inv.next {n : Nat} {s t : State n} {a : Action n} (hc : c.Contract)
    (shares : env.SharesT3 n c) (distinct : env.DistinctT3 n c)
    (h : ∀ p : Fin n, Inv c env p (s.get p)) (step : next c env s a = some t) :
    ∀ p : Fin n, Inv c env p (t.get p) := by
  have one : ∀ {p : Fin n} {x : Probe}, Inv c env p x → ∀ r : Fin n, Inv c env r ((s.set p x).get r) := by
    intro p x hx r
    by_cases e : p = r
    · subst e; simpa using hx
    · simpa [e] using h r
  cases a with
  | startProbe p =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨g, rfl⟩ := step
    exact one ((h p).start hc (by simp_all))
  | rejectTarget =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    exact step.2 ▸ h
  | sendOk p =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨g, rfl⟩ := step
    exact one ((h p).sendOk hc g)
  | sendFail p =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨g, rfl⟩ := step
    exact one ((h p).sendFail hc g)
  | ackArrives p q ack copy =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq,
      Bool.and_eq_true, decide_eq_true_eq] at step
    obtain ⟨⟨started, hq⟩, rfl⟩ := step
    exact one ((h p).ackArrives hc (shares p p.isLt) (distinct p p.isLt) started hq)
  | strayEvent p ack defect data =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨_, rfl⟩ := step
    have : c.drops defect = true := by cases defect <;> simp [Config.drops, hc.checkSource, hc.checkEvent]
    simpa [this] using h
  | tick d =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨_, rfl⟩ := step
    intro p; simpa using (h p).tick
  | sweep =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨_, rfl⟩ := step
    intro p; simpa using (h p).sweep hc
  | emit p =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq] at step
    obtain ⟨_, rfl⟩ := step
    exact one (h p).emit
  | recycle p =>
    simp only [ProbeLifecycle.next, Option.ite_none_right_eq_some, Option.some.injEq,
      Bool.and_eq_true] at step
    obtain ⟨⟨⟨⟨_, some⟩, emitting⟩, sending⟩, rfl⟩ := step
    have := (h p).recycle (by simpa using emitting) (by simpa using some) (by simpa using sending)
    exact one (by rw [this]; exact Inv.init p)

theorem inv_reachable {n : Nat} {s : State n} (hc : c.Contract) (shares : env.SharesT3 n c)
    (distinct : env.DistinctT3 n c) (h : (model n c env).Reachable s) :
    ∀ p : Fin n, Inv c env p (State.get s p) := by
  refine h.invariant (P := fun s => ∀ p : Fin n, Inv c env p (State.get s p)) ?_ ?_
  · rintro s rfl p
    simpa using Inv.init (c := c) (env := env) p
  · intro s a t hs step
    exact Inv.next hc shares distinct hs step

end Verification.ProbeLifecycle
