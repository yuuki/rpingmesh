import Verification.EventRing.Theorems

/-!
# The producer never waits, and every accepted event is handled

`nonBlockingProducer` assumes nothing about the consumer. `deliveryByNotification` is for a consumer
that sleeps on the eventfd, `deliveryByTimer` for one that sleeps on a timer; each names only the
fairness that it needs. Like the safety theorems they hold for every size and for
endless executions. `Witnesses.lean` shows that each assumption is needed.
-/

namespace Verification.EventRing

open Lts

variable {c : Config} {s t : State}

/-! ## The producer -/

/-- The producer's steps that are left in this poll of the CQ, at most. -/
def State.producerLeft (c : Config) (s : State) : Nat :=
  let perPush := 6 * (c.pollBatch - s.pushes)
  match s.producer with
  | .waiting => 0
  | .writeEventfd => 1
  | .between => perPush + 2
  | .storeHead | .countDrop => perPush + 3
  | .writeSlot => perPush + 4
  | .loadTail => perPush + 5

theorem producer_enabled (hc : c.Contract) (nonblock : c.eventfdNonblock = true)
    (h : (model c).Reachable s) (busy : s.producer ≠ .waiting) :
    (model c).Enabled Action.ofProducer s := by
  have go : ∀ a t, a.ofProducer → next c s a = some t → t.producer ≠ s.producer →
      (model c).Enabled Action.ofProducer s :=
    fun a t ha e ne => ⟨a, t, ha, e, fun h => ne (by rw [h])⟩
  cases at_ : s.producer with
  | waiting => exact absurd at_ busy
  | loadTail =>
    refine go (.loadTail s.tail) _ trivial
      (by simp only [next, at_, (inv_reachable hc h).current, and_self, ite_true]; rfl) ?_
    simp only [State.loadTail, hc.checkFull, hc.dropWhenFull, hc.writeFirst, at_]
    split <;> simp
  | writeSlot =>
    exact go .writeSlot _ trivial (by simp only [next, at_, ite_true]; rfl)
      (by simp [State.writeSlot, hc.writeFirst, at_])
  | storeHead =>
    exact go .storeHead _ trivial (by simp only [next, at_, ite_true]; rfl) (by simp [hc.writeFirst, at_])
  | countDrop =>
    exact go .countDrop _ trivial (by simp only [next, at_, ite_true]; rfl) (by simp [at_])
  | between =>
    exact go .endPoll _ trivial (by simp only [next, at_, ite_true]; rfl)
      (by simp only [at_]; split <;> simp)
  | writeEventfd =>
    exact go .notify _ trivial (by simp only [next, at_, nonblock, true_or, and_self, ite_true]; rfl)
      (by simp [hc.notifyLast, at_])

/-- The producer finishes every poll of the CQ, with every `push` and the notification,
whether the ring is full or not, and whatever the consumer does. -/
theorem nonBlockingProducer (hc : c.Contract) (nonblock : c.eventfdNonblock = true)
    (b : (model c).Behavior) (runs : ProducerRuns c b) : PollsEnd c b := by
  intro i
  by_cases busy : (b.state i).producer = .waiting
  · exact ⟨i, Nat.le_refl _, busy⟩
  refine b.leadsTo runs (R := fun s => s.producer ≠ .waiting) (Q := fun s => s.producer = .waiting)
    (State.producerLeft c) (fun s h r => producer_enabled hc nonblock h r) ?_ i busy
  intro s a t _ r e
  by_cases done : t.producer = .waiting
  · exact .inl done
  refine .inr ⟨done, ?_⟩
  cases a <;>
    simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
      Option.map_eq_some_iff] at e
  case offer =>
    obtain ⟨at_, rfl⟩ := e
    rcases at_ with h | ⟨h, lt⟩
    · exact absurd h r
    · simp [State.producerLeft, hc.notifyLast, h, Action.ofProducer]; omega
  case loadTail x =>
    obtain ⟨⟨h, _⟩, rfl⟩ := e
    by_cases full : c.capacity ≤ distance c s.head x <;>
      simp [State.producerLeft, State.loadTail, hc.checkFull, hc.dropWhenFull, hc.writeFirst, h, full,
        Action.ofProducer] <;> omega
  case writeSlot => obtain ⟨h, rfl⟩ := e; simp [State.producerLeft, State.writeSlot, hc.writeFirst, h]
  case storeHead => obtain ⟨h, rfl⟩ := e; simp [State.producerLeft, hc.writeFirst, h]
  case countDrop => obtain ⟨h, rfl⟩ := e; simp [State.producerLeft, h]
  case endPoll =>
    obtain ⟨h, rfl⟩ := e
    cases s.unannounced <;> simp [State.producerLeft, h] <;> omega
  case notify => obtain ⟨⟨h, _⟩, rfl⟩ := e; simp [State.producerLeft, hc.notifyLast, h]
  case copySlot =>
    obtain ⟨_, _, _, rfl⟩ := e
    exact ⟨Nat.le_refl _, fun h => h.elim⟩
  all_goals
    obtain ⟨_, rfl⟩ := e
    exact ⟨Nat.le_refl _, fun h => h.elim⟩

/-! ## The consumer -/

/-- What only grows, and what does not change. -/
theorem next_mono (hc : c.Contract) (h : (model c).Reachable s) {a : Action}
    (e : next c s a = some t) :
    s.delivered.length ≤ t.delivered.length ∧ s.accepted ≤ t.accepted ∧
      t.onEventfd = s.onEventfd := by
  have inv := inv_reachable hc h
  have := inv.tail_head
  cases a <;>
    simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
      Option.map_eq_some_iff] at e
  case copySlot =>
    obtain ⟨at_, _, _, rfl⟩ := e
    refine ⟨Nat.le_refl _, ?_, rfl⟩
    by_cases more : s.batch.length + 1 < s.take <;>
      simp [State.accepted, State.copySlot, at_, hc.copyFirst, more]
  case loadHead h =>
    obtain ⟨⟨at_, _⟩, rfl⟩ := e
    refine ⟨Nat.le_refl _, ?_, rfl⟩
    by_cases none : min (distance c h s.tail) c.consumerBatch = 0 <;>
      simp only [State.accepted, State.loadHead, at_, hc.copyFirst, none] <;> simp
  case storeTail =>
    obtain ⟨at_, rfl⟩ := e
    have := inv.copied at_; have := inv.reading (.inr at_)
    have := inv.writes_seenHead; have := inv.seenHead_head
    refine ⟨Nat.le_refl _, ?_, rfl⟩
    simp [State.accepted, at_, hc.copyFirst]; omega
  case handle =>
    obtain ⟨at_, rfl⟩ := e
    refine ⟨by simp, ?_, rfl⟩
    simp [State.accepted, at_]
  case wake => obtain ⟨⟨at_, _⟩, rfl⟩ := e; exact ⟨Nat.le_refl _, by simp [State.accepted, State.wake, at_], rfl⟩
  case timer => obtain ⟨⟨at_, _⟩, rfl⟩ := e; exact ⟨Nat.le_refl _, by simp [State.accepted, at_], rfl⟩
  case storeHead => obtain ⟨_, rfl⟩ := e; exact ⟨Nat.le_refl _, by simp only [State.accepted]; omega, rfl⟩
  all_goals
    obtain ⟨_, rfl⟩ := e
    exact ⟨Nat.le_refl _, Nat.le_refl _, rfl⟩

/-- The consumer has a batch. -/
def State.reading (s : State) : Prop :=
  s.consumer = .copySlot ∨ s.consumer = .storeTail ∨ s.consumer = .handling

/-- The oldest `head` that the consumer may load now. -/
def State.visible (c : Config) (s : State) : Nat := if c.sequential then s.head else s.seenHead

/-- The consumer has no batch, and will see that there is one: it looks next and sees it, or it
sleeps and something that announces it wakes it. -/
def State.alerted (c : Config) (s : State) : Prop :=
  (s.consumer = .loadHead ∨ s.consumer = .idle) ∧
    ((s.onEventfd = true ∧ 0 < s.eventfd ∧ s.tail < s.eventfdHead) ∨
      (s.tail < s.visible c ∧ (s.consumer = .loadHead ∨ s.onEventfd = false)))

theorem consumer_enabled (hc : c.Contract) (h : (model c).Reachable s)
    (awake : s.reading ∨ s.alerted c) : (model c).Enabled Action.ofConsumer s := by
  have inv := inv_reachable hc h
  have go : ∀ a t, a.ofConsumer → next c s a = some t → t.consumer ≠ s.consumer →
      (model c).Enabled Action.ofConsumer s :=
    fun a t ha e ne => ⟨a, t, ha, e, fun h => ne (by rw [h])⟩
  cases at_ : s.consumer with
  | loadHead =>
    refine go (.loadHead s.head) (s.loadHead c s.head) trivial ?_ ?_
    · have : (if c.sequential = true then s.head else s.seenHead) ≤ s.head := by
        have := inv.seenHead_head; split <;> omega
      simp [next, at_, this]
    · simp only [State.loadHead, hc.copyFirst, at_]; split <;> simp
  | copySlot =>
    have short := inv.copying at_
    have ⟨from_, upTo⟩ := inv.reading (.inl at_)
    have one := inv.slots.seen (s.from_ + s.batch.length) (by omega) (by omega)
    refine ⟨.copySlot 0, _, trivial, by simp only [next, at_, ite_true, one]; rfl, fun e => ?_⟩
    have := congrArg (fun s => s.batch.length) e
    simp [State.copySlot] at this
  | storeTail =>
    exact go .storeTail _ trivial (by simp only [next, at_, ite_true]; rfl) (by simp [hc.copyFirst, at_])
  | handling => exact go .handle _ trivial (by simp only [next, at_, ite_true]; rfl) (by simp [at_])
  | idle =>
    cases mode : s.onEventfd with
    | true =>
      have : 0 < s.eventfd := by
        simp [State.reading, State.alerted, at_, mode] at awake; exact awake.1
      exact go .wake (s.wake c) trivial (by simp [next, at_, mode, this]) (by simp [State.wake, at_])
    | false => exact go .timer _ trivial (by simp only [next, at_, mode, and_self, ite_true]; rfl) (by simp [at_])

/-- The consumer's steps until the events it has or sees are handled. -/
def State.consumerLeft (s : State) : Nat :=
  match s.consumer with
  | .handling => 0
  | .storeTail => 1
  | .copySlot => 1 + (s.take - s.batch.length)
  | .loadHead | .idle => 0

/-- The consumer's steps until it has a batch. -/
def State.consumerToBatch (c : Config) (s : State) : Nat :=
  if s.consumer = .idle then 1 else if s.tail < s.visible c then 0 else 2

variable (b : (model c).Behavior)

/-- A batch is handled. -/
theorem reading_delivers (hc : c.Contract) (runs : ConsumerRuns c b) (k : Nat) :
    ∀ i, (b.state i).reading ∧ k ≤ (b.state i).delivered.length →
      ∃ j, i ≤ j ∧ k < (b.state j).delivered.length := by
  refine b.leadsTo runs (R := fun s => s.reading ∧ k ≤ s.delivered.length)
    (Q := fun s => k < s.delivered.length) State.consumerLeft
    (fun s h r => consumer_enabled hc h (.inl r.1)) ?_
  intro s a t h ⟨r, le⟩ e
  have inv := inv_reachable hc h
  cases a <;>
    simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
      Option.map_eq_some_iff] at e
  case loadHead => obtain ⟨⟨at_, _⟩, _⟩ := e; simp [State.reading, at_] at r
  case wake => obtain ⟨⟨at_, _⟩, _⟩ := e; simp [State.reading, at_] at r
  case timer => obtain ⟨⟨at_, _⟩, _⟩ := e; simp [State.reading, at_] at r
  case copySlot =>
    obtain ⟨at_, _, _, rfl⟩ := e
    have := inv.copying at_
    refine .inr ⟨⟨?_, le⟩, ?_⟩
    · simp only [State.reading, State.copySlot, hc.copyFirst]; split <;> simp
    · simp only [State.consumerLeft, State.copySlot, hc.copyFirst, at_, List.length_append,
        List.length_singleton]
      by_cases more : s.batch.length + 1 < s.take <;> simp [more] <;> omega
  case storeTail =>
    obtain ⟨at_, rfl⟩ := e
    exact .inr ⟨⟨by simp [State.reading, hc.copyFirst], le⟩,
      by simp [State.consumerLeft, hc.copyFirst, at_]⟩
  case handle =>
    obtain ⟨at_, rfl⟩ := e
    have := (inv.handling at_).2
    exact .inl (by simp only [List.length_append]; omega)
  all_goals
    obtain ⟨_, rfl⟩ := e
    exact .inr ⟨⟨r, le⟩, Nat.le_refl _, fun h => h.elim⟩

/-- A consumer that is alerted gets a batch. -/
theorem alerted_reads (hc : c.Contract) (runs : ConsumerRuns c b) (k : Nat) :
    ∀ i, (b.state i).alerted c ∧ k ≤ (b.state i).delivered.length →
      ∃ j, i ≤ j ∧ (b.state j).reading ∧ k ≤ (b.state j).delivered.length := by
  refine b.leadsTo runs (R := fun s => s.alerted c ∧ k ≤ s.delivered.length)
    (Q := fun s => s.reading ∧ k ≤ s.delivered.length) (State.consumerToBatch c)
    (fun s h r => consumer_enabled hc h (.inr r.1)) ?_
  intro s a t h ⟨⟨r, known⟩, le⟩ e
  have inv := inv_reachable hc h
  have := inv.room; have := hc.wide; have := inv.seenTail_tail; have := hc.consumerBatch
  have := inv.writes_seenHead; have := inv.tail_writes; have := inv.seenHead_head
  have := inv.eventfdHead
  have vis : s.seenHead ≤ s.visible c ∧ s.visible c ≤ s.head := by
    unfold State.visible; split <;> omega
  cases a <;>
    simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
      Option.map_eq_some_iff] at e
  case loadHead x =>
    obtain ⟨⟨at_, hx, old⟩, rfl⟩ := e
    have old : s.visible c ≤ x := by unfold State.visible; split at old <;> simp_all
    have dist : distance c x s.tail = x - s.tail := distance_eq (by omega) (by omega)
    by_cases some_ : s.tail < x
    · refine .inl ⟨?_, le⟩
      have : ¬ min (x - s.tail) c.consumerBatch = 0 := by omega
      simp [State.reading, State.loadHead, dist, this, hc.copyFirst]
    · have none : min (x - s.tail) c.consumerBatch = 0 := by omega
      have unseen : ¬ s.tail < s.visible c := by omega
      simp only [unseen, false_and, or_false] at known
      refine .inr ⟨⟨?_, le⟩, ?_⟩
      · exact ⟨.inr (by simp [State.loadHead, dist, none]), .inl known⟩
      · have : s.consumerToBatch c = 2 := by simp [State.consumerToBatch, at_, unseen]
        rw [this]
        simp [State.consumerToBatch, State.loadHead, dist, none]
  case wake =>
    obtain ⟨⟨at_, mode, _⟩, rfl⟩ := e
    simp only [at_, mode, reduceCtorEq, or_self, and_false, or_false, Bool.true_eq_false] at known
    have : s.tail < (s.wake c).visible c := by
      simp only [State.visible, State.wake, hc.eventfdOrders, ite_true]; split <;> omega
    refine .inr ⟨⟨⟨.inl rfl, .inr ⟨?_, .inl rfl⟩⟩, le⟩, ?_⟩
    · exact this
    · have awake : (s.wake c).consumer = .loadHead := rfl
      have sees : (s.wake c).tail < (s.wake c).visible c := this
      simp only [State.consumerToBatch, awake, sees, at_]; simp
  case timer =>
    obtain ⟨⟨at_, mode⟩, rfl⟩ := e
    simp only [at_, mode, Bool.false_eq_true, false_and, false_or] at known
    have sees : s.tail < ({ s with consumer := .loadHead } : State).visible c := known.1
    refine .inr ⟨⟨⟨.inl rfl, .inr ⟨sees, .inl rfl⟩⟩, le⟩, ?_⟩
    simp only [State.consumerToBatch, sees, at_]; simp
  case copySlot => obtain ⟨at_, _⟩ := e; simp [at_] at r
  case storeTail => obtain ⟨at_, _⟩ := e; simp [at_] at r
  case handle => obtain ⟨at_, _⟩ := e; simp [at_] at r
  case headSpreads =>
    obtain ⟨_, rfl⟩ := e
    have more : s.visible c ≤ ({ s with seenHead := s.head } : State).visible c := by
      simp only [State.visible]; split <;> omega
    refine .inr ⟨⟨⟨r, ?_⟩, le⟩, ?_, fun h => h.elim⟩
    · rcases known with known | known
      · exact .inl known
      · exact .inr ⟨by simp only; omega, known.2⟩
    · simp only [State.consumerToBatch]; (repeat' split) <;> omega
  case storeHead =>
    obtain ⟨_, rfl⟩ := e
    generalize ht : ({ s with
      head := s.head + 1, unannounced := c.notifyLast
      producer := if c.writeFirst then .between else .writeSlot } : State) = t
    have same : t.tail = s.tail ∧ t.consumer = s.consumer ∧ t.onEventfd = s.onEventfd ∧
      t.eventfd = s.eventfd ∧ t.eventfdHead = s.eventfdHead ∧ t.delivered = s.delivered ∧
      s.visible c ≤ t.visible c := by
      subst ht; simp only [State.visible, true_and]; split <;> omega
    obtain ⟨e1, e2, e3, e4, e5, e6, more⟩ := same
    refine .inr ⟨⟨⟨e2 ▸ r, ?_⟩, e6 ▸ le⟩, ?_, fun h => h.elim⟩
    · rw [e1, e2, e3, e4, e5]
      exact known.imp id fun known => ⟨by omega, known.2⟩
    · simp only [State.consumerToBatch, e1, e2]; (repeat' split) <;> omega
  case notify =>
    obtain ⟨_, rfl⟩ := e
    have := hc.eventfdMax
    refine .inr ⟨⟨⟨r, ?_⟩, le⟩, Nat.le_refl _, fun h => h.elim⟩
    rcases known with known | known
    · exact .inl ⟨known.1, by simp only; omega, by simp only; omega⟩
    · exact .inr known
  all_goals
    obtain ⟨_, rfl⟩ := e
    exact .inr ⟨⟨⟨r, known⟩, le⟩, Nat.le_refl _, fun h => h.elim⟩

/-! ## Delivery -/

theorem mono (hc : c.Contract) {i j : Nat} (le : i ≤ j) :
    (b.state i).delivered.length ≤ (b.state j).delivered.length ∧
      (b.state i).accepted ≤ (b.state j).accepted ∧
      (b.state j).onEventfd = (b.state i).onEventfd := by
  refine b.always (P := fun s => (b.state i).delivered.length ≤ s.delivered.length ∧
    (b.state i).accepted ≤ s.accepted ∧ s.onEventfd = (b.state i).onEventfd)
    (i := i) ⟨Nat.le_refl _, Nat.le_refl _, rfl⟩ ?_ j le
  intro j a _ ⟨h1, h2, h3⟩ e
  have ⟨m1, m2, m3⟩ := next_mono hc (b.reachable j) e
  exact ⟨by omega, by omega, m3.trans h3⟩

/-- If the consumer always comes to be alerted of events that wait, they are all handled. -/
theorem delivered_of_alert (hc : c.Contract) (runs : ConsumerRuns c b)
    (alert : ∀ i, (b.state i).tail < (b.state i).head →
      (b.state i).consumer = .loadHead ∨ (b.state i).consumer = .idle →
      ∃ j, i ≤ j ∧ ((b.state j).alerted c ∨ (b.state j).reading ∨
        (b.state i).delivered.length < (b.state j).delivered.length)) : Delivered c b := by
  have round : ∀ i, (b.state i).delivered.length < (b.state i).accepted →
      ∃ j, i ≤ j ∧ (b.state i).delivered.length < (b.state j).delivered.length := by
    intro i more
    have batch : ∀ j, i ≤ j → (b.state j).reading →
        ∃ j, i ≤ j ∧ (b.state i).delivered.length < (b.state j).delivered.length := by
      intro j hj r
      obtain ⟨k, hk, q⟩ := reading_delivers b hc runs _ j ⟨r, (mono b hc hj).1⟩
      exact ⟨k, by omega, q⟩
    by_cases r : (b.state i).reading
    · exact batch i (Nat.le_refl _) r
    · have out : (b.state i).consumer = .loadHead ∨ (b.state i).consumer = .idle := by
        unfold State.reading at r
        cases h : (b.state i).consumer <;> simp [h] at r ⊢
      have waits : (b.state i).tail < (b.state i).head := by
        simp only [State.accepted] at more
        rcases out with h | h <;> simp [h] at more <;> omega
      obtain ⟨j, hj, q | q | q⟩ := alert i waits out
      · obtain ⟨k, hk, r, _⟩ := alerted_reads b hc runs _ j ⟨q, (mono b hc hj).1⟩
        exact batch k (by omega) r
      · exact batch j hj q
      · exact ⟨j, hj, q⟩
  have rounds : ∀ n i k, k + 1 - (b.state i).delivered.length ≤ n → k < (b.state i).accepted →
      ∃ j, i ≤ j ∧ k < (b.state j).delivered.length := by
    intro n
    induction n with
    | zero => intro i k h _; exact ⟨i, Nat.le_refl _, by omega⟩
    | succ n ih =>
      intro i k h more
      by_cases done : k < (b.state i).delivered.length
      · exact ⟨i, Nat.le_refl _, done⟩
      · obtain ⟨j, hj, q⟩ := round i (by omega)
        have := (mono b hc hj).2.1
        obtain ⟨l, hl, q⟩ := ih j k (by omega) (by omega)
        exact ⟨l, by omega, q⟩
  exact fun i k => rounds _ i k (Nat.le_refl _)

/-- Nothing was handled, so the events still wait. -/
theorem still_waits (hc : c.Contract) {i j : Nat} (le : i ≤ j)
    (waits : (b.state i).tail < (b.state i).head)
    (same : ¬ (b.state i).delivered.length < (b.state j).delivered.length)
    (out : ¬ (b.state j).reading) :
    (b.state j).tail < (b.state j).head ∧
      ((b.state j).consumer = .loadHead ∨ (b.state j).consumer = .idle) := by
  have ⟨m1, m2, _⟩ := mono b hc le
  have out : (b.state j).consumer = .loadHead ∨ (b.state j).consumer = .idle := by
    unfold State.reading at out
    cases h : (b.state j).consumer <;> simp [h] at out ⊢
  refine ⟨?_, out⟩
  simp only [State.accepted] at m2
  rcases out with h | h <;> simp [h] at m2 <;> omega

/-- A consumer that sleeps on the eventfd handles every event. It needs no assumption
about when a store becomes visible: the eventfd carries that. -/
theorem deliveryByNotification (hc : c.Contract) (nonblock : c.eventfdNonblock = true)
    (mode : (b.state 0).onEventfd = true) (producer : ProducerRuns c b)
    (consumer : ConsumerRuns c b) : Delivered c b := by
  refine delivered_of_alert b hc consumer fun i waits _ => ?_
  obtain ⟨j, hj, at_⟩ := nonBlockingProducer hc nonblock b producer i
  refine ⟨j, hj, ?_⟩
  by_cases same : (b.state i).delivered.length < (b.state j).delivered.length
  · exact .inr (.inr same)
  by_cases r : (b.state j).reading
  · exact .inr (.inl r)
  have ⟨waits, out⟩ := still_waits b hc hj waits same r
  have mode := ((mono b hc (Nat.zero_le j)).2.2).trans mode
  have inv := inv_reachable hc (b.reachable j)
  have announced : (b.state j).unannounced = false := by
    have := (b.reachable j).invariant (m := model c)
      (P := fun s => s.producer = .waiting → s.unannounced = false) ?_ ?_
    · exact this at_
    · rintro _ ⟨_, _, rfl⟩ _; rfl
    · intro s a t ih e
      cases a <;>
        simp only [next, Option.ite_none_right_eq_some, Option.some.injEq,
          Option.map_eq_some_iff] at e
      case copySlot => obtain ⟨_, _, _, rfl⟩ := e; exact ih
      case offer => obtain ⟨_, rfl⟩ := e; simp [hc.notifyLast]
      case loadTail =>
        obtain ⟨_, rfl⟩ := e
        simp only [State.loadTail, hc.checkFull, hc.dropWhenFull, hc.writeFirst]; split <;> simp
      case writeSlot => obtain ⟨_, rfl⟩ := e; simp [State.writeSlot, hc.writeFirst]
      case storeHead => obtain ⟨_, rfl⟩ := e; simp [hc.writeFirst]
      case countDrop => obtain ⟨_, rfl⟩ := e; simp
      case endPoll => obtain ⟨_, rfl⟩ := e; cases s.unannounced <;> simp
      case notify => obtain ⟨_, rfl⟩ := e; simp
      all_goals obtain ⟨_, rfl⟩ := e; exact ih
  left
  refine ⟨out, ?_⟩
  rcases out with h | h
  · rcases inv.announced with a | a | a
    · exact .inl ⟨mode, a.1, by omega⟩
    · simp [announced] at a
    · refine .inr ⟨?_, .inl h⟩
      unfold State.visible; split <;> omega
  · rcases inv.awake h mode waits with a | a
    · exact .inl ⟨mode, a.1, by omega⟩
    · simp [announced] at a

/-- A consumer that sleeps on a timer handles every event, if stores become visible
in the end. The producer need not run on. -/
theorem deliveryByTimer (hc : c.Contract) (mode : (b.state 0).onEventfd = false)
    (spread : StoresSpread c b) (consumer : ConsumerRuns c b) : Delivered c b := by
  refine delivered_of_alert b hc consumer fun i waits _ => ?_
  have seen : ∃ j, i ≤ j ∧ ((b.state j).tail < (b.state j).visible c ∨ (b.state j).reading ∨
      (b.state i).delivered.length < (b.state j).delivered.length) := by
    obtain ⟨j, hj, f⟩ := spread i
    by_cases same : (b.state i).delivered.length < (b.state j).delivered.length
    · exact ⟨j, hj, .inr (.inr same)⟩
    by_cases r : (b.state j).reading
    · exact ⟨j, hj, .inr (.inl r)⟩
    have ⟨waits, _⟩ := still_waits b hc hj waits same r
    cases memory : c.sequential with
    | true => exact ⟨j, hj, .inl (by simpa [State.visible, memory] using waits)⟩
    | false =>
    rcases f with f | ⟨a, rfl, e, _⟩
    · refine ⟨j, hj, .inl ?_⟩
      have := (inv_reachable hc (b.reachable j)).seenHead_head
      simp only [State.visible, memory, Bool.false_eq_true, ite_false]
      by_cases old : (b.state j).seenHead < (b.state j).head
      · refine absurd ⟨.headSpreads, { b.state j with seenHead := (b.state j).head }, rfl,
          by simp [next, memory, old], fun e => ?_⟩ f
        have := congrArg State.seenHead e
        simp only at this; omega
      · omega
    · refine ⟨j + 1, by omega, .inl ?_⟩
      simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
      rw [← e.2]; simpa [State.visible, memory] using waits
  obtain ⟨j, hj, q⟩ := seen
  refine ⟨j, hj, ?_⟩
  by_cases same : (b.state i).delivered.length < (b.state j).delivered.length
  · exact .inr (.inr same)
  by_cases r : (b.state j).reading
  · exact .inr (.inl r)
  rcases q with q | q | q
  · exact .inl ⟨(still_waits b hc hj waits same r).2,
      .inr ⟨q, .inr (((mono b hc (Nat.zero_le j)).2.2).trans mode)⟩⟩
  · exact absurd q r
  · exact absurd q same

end Verification.EventRing
