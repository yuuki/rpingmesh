import Verification.EventRing.Properties

/-!
# The inductive invariant of the event ring

`Inv` holds in the initial states and every step keeps it. The heart of it is what
the two sides know of each other: the producer has seen a `tail` that is not
newer than the real one, the consumer has seen writes up to a position behind
`head`, and between `tail` and that position each slot can show one content only.
-/

namespace Verification.EventRing

variable {c : Config} {s t : State}

/-! ## Arithmetic -/

theorem slotOf_eq (hc : c.Contract) (p : Nat) : slotOf c p = p % c.capacity :=
  Nat.mod_mod_of_dvd p hc.laps

/-- Fewer than `capacity` events apart, two events have different slots. -/
theorem slotOf_ne (hc : c.Contract) {p q : Nat} (lt : p < q) (near : q < p + c.capacity) :
    slotOf c p ≠ slotOf c q := by
  rw [slotOf_eq hc, slotOf_eq hc]
  intro h
  have := Nat.sub_mod_eq_zero_of_mod_eq h.symm
  rw [Nat.mod_eq_of_lt (by omega)] at this
  omega

theorem distance_eq {a b : Nat} (le : b ≤ a) (near : a - b < c.counterMod) :
    distance c a b = a - b := by
  unfold distance
  generalize hm : c.counterMod = m at *
  have hpos : 0 < m := by omega
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le le
  have hd : d < m := by omega
  have hb := Nat.mod_lt b hpos
  rw [Nat.add_mod b d m, Nat.mod_eq_of_lt hd]
  by_cases h : b % m + d < m
  · rw [Nat.mod_eq_of_lt h, show b % m + d + m - b % m = d + m by omega, Nat.add_mod_right,
      Nat.mod_eq_of_lt hd]
    omega
  · rw [show (b % m + d) % m = b % m + d - m by
        rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)],
      show b % m + d - m + m - b % m = d by omega, Nat.mod_eq_of_lt hd]
    omega

/-! ## Memory -/

theorem see_last (limit : Nat) (l : List Content) : (see limit l).getLast? = l.getLast? := by
  induction l with
  | nil => rfl
  | cons a rest ih =>
    simp only [see]
    split
    · rename_i h
      cases rest with
      | nil => simp at h
      | cons b r => rw [ih, List.getLast?_cons_cons]
    · rfl

/-- A reader that sees the last write reads nothing else. -/
theorem see_all {limit p : Nat} {l : List Content} (last : l.getLast? = some (some p))
    (lt : p < limit) : see limit l = [some p] := by
  induction l with
  | nil => simp at last
  | cons a rest ih =>
    cases rest with
    | nil => simp only [List.getLast?_singleton, Option.some.injEq] at last; simp [see, last]
    | cons b r =>
      rw [List.getLast?_cons_cons] at last
      have mem : some p ∈ b :: r := List.mem_of_getLast? last
      have : (b :: r).any (Content.before limit) = true :=
        List.any_eq_true.mpr ⟨some p, mem, by simpa [Content.before] using lt⟩
      rw [see, ite_eq_left this]
      exact ih last

theorem slot_map (f : List Content → List Content) (hf : f [] = []) (p : Nat)
    (h : t.slots = s.slots.map f) : t.slot c p = f (s.slot c p) := by
  simp only [State.slot, h, Array.getElem?_map]
  cases s.slots[slotOf c p]? <;> simp [hf]

/-! ## The invariant -/

/-- Positions from `from_` on, as the consumer reads them. -/
def positions (from_ n : Nat) : List Content := (List.range' from_ n).map some

/-- What the slots hold, for a consumer that has released everything before `tail` and sees the
writes before `seen`. -/
structure Slots (c : Config) (s : State) (tail seen written : Nat) : Prop where
  size : s.slots.size = c.capacity
  seen : ∀ p, tail ≤ p → p < seen → s.slot c p = [some p]
  unseen : ∀ p, tail ≤ p → p < written → (s.slot c p).getLast? = some (some p)

structure Inv (c : Config) (s : State) : Prop where
  -- The counters.
  tail_head : s.tail ≤ s.head
  seenTail_tail : s.seenTail ≤ s.tail
  room : s.head ≤ s.seenTail + c.capacity
  writing : s.producer = .writeSlot ∨ s.producer = .storeHead → s.head < s.seenTail + c.capacity
  dropping : s.producer = .countDrop → s.head = s.seenTail + c.capacity
  tails : ∀ t ∈ s.tails, s.seenTail ≤ t ∧ t ≤ s.tail
  current : s.tail ∈ s.tails
  reads : s.seenReads = s.seenTail
  seenHead_head : s.seenHead ≤ s.head
  writes_seenHead : s.seenWrites ≤ s.seenHead
  tail_writes : s.tail ≤ s.seenWrites
  -- The consumer.
  batch : s.batch = positions s.from_ s.batch.length
  loading : s.consumer = .loadHead ∨ s.consumer = .idle → s.from_ = s.tail ∧ s.batch = []
  copying : s.consumer = .copySlot → s.batch.length < s.take
  copied : s.consumer = .storeTail → s.batch.length = s.take ∧ 0 < s.take
  reading : s.consumer = .copySlot ∨ s.consumer = .storeTail →
    s.from_ = s.tail ∧ s.tail + s.take ≤ s.seenWrites
  handling : s.consumer = .handling → s.from_ + s.batch.length = s.tail ∧ 0 < s.batch.length
  delivered : s.delivered = positions (s.from_ - s.delivered.length) s.delivered.length
  deliveredLe : s.delivered.length ≤ s.from_
  -- The slots.
  slots : Slots c s s.tail s.seenWrites (s.written c)
  raced : s.raced = false
  -- The eventfd.
  eventfdHead : s.eventfdHead ≤ s.head
  /-- What was published is announced, or will be, or the consumer knows it. -/
  announced : (0 < s.eventfd ∧ s.eventfdHead = s.head) ∨ s.unannounced = true ∨ s.seenHead = s.head
  /-- The same for a consumer that sleeps and will not look. -/
  awake : NoLostConsumerWakeup s
  conserved : EventConservation s

theorem inv_initial (hc : c.Contract) (start : Nat) (onEventfd : Bool) :
    Inv c (initial c start onEventfd) := by
  constructor <;>
    simp [initial, positions, NoLostConsumerWakeup, EventConservation, State.accepted, State.undecided]
  constructor
  · simp
  · intro p h1 h2; omega
  · simp only [State.written, hc.writeFirst]
    intro p h1 h2; simp at h2; omega

/-- Steps that change neither the slots nor the events written keep `Slots`. -/
theorem Slots.same {tail seen written tail' written' : Nat} (h : Slots c s tail seen written)
    (slots : t.slots = s.slots) (ht : tail ≤ tail') (hw : written' ≤ written) :
    Slots c t tail' seen written' := by
  have e : ∀ p, t.slot c p = s.slot c p := fun p => by simp only [State.slot, slots]
  exact ⟨slots ▸ h.size, fun p h1 h2 => e p ▸ h.seen p (by omega) h2,
    fun p h1 h2 => e p ▸ h.unseen p (by omega) (by omega)⟩

/-- The consumer comes to see more writes. -/
theorem Slots.look {tail seen written seen' : Nat} (h : Slots c s tail seen written)
    (slots : t.slots = s.slots.map (see seen')) (le : seen' ≤ written) :
    Slots c t tail seen' written := by
  have e : ∀ p, t.slot c p = see seen' (s.slot c p) := fun p => slot_map _ rfl p slots
  refine ⟨by rw [slots, Array.size_map, h.size], fun p h1 h2 => ?_, fun p h1 h2 => ?_⟩
  · rw [e, see_all (h.unseen p h1 (by omega)) h2]
  · rw [e, see_last, h.unseen p h1 h2]

theorem positions_succ (a n : Nat) : positions a (n + 1) = positions a n ++ [some (a + n)] := by
  simp [positions, List.range'_concat]

theorem positions_append (a n m : Nat) : positions a n ++ positions (a + n) m = positions a (n + m) := by
  simp [positions, ← List.map_append, ← List.range'_append_1]

theorem positions_length (a n : Nat) : (positions a n).length = n := by simp [positions]

/-! ## Every step keeps it -/

/-- `written` for a producer that writes first. -/
theorem written_eq (hc : c.Contract) :
    s.written c = if s.producer = .storeHead then s.head + 1 else s.head := by
  simp [State.written, hc.writeFirst]

theorem Inv.offer (h : Inv c s) (hc : c.Contract) (e : next c s .offer = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq, hc.notifyLast, Bool.true_or,
    ite_true] at e
  obtain ⟨at_, rfl⟩ := e
  have hw := written_eq (s := s) hc
  have cons := h.conserved
  refine { h with
    writing := by simp, dropping := by simp
    slots := h.slots.same rfl (Nat.le_refl _) ?_
    conserved := ?_ }
  · simp only [State.written, hc.writeFirst]; rcases at_ with a | ⟨a, _⟩ <;> simp [a]
  · simp only [EventConservation, State.accepted, State.undecided] at cons ⊢
    rcases at_ with a | ⟨a, _⟩ <;> simp [a] at cons ⊢ <;> omega

theorem Inv.headSpreads (h : Inv c s) (e : next c s .headSpreads = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨_, rfl⟩ := e
  have := h.seenHead_head; have := h.writes_seenHead
  exact { h with
    seenHead_head := Nat.le_refl _, writes_seenHead := by simp only; omega
    slots := h.slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
    announced := .inr (.inr rfl) }

theorem Inv.tailSpreads (h : Inv c s) (e : next c s .tailSpreads = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨_, rfl⟩ := e
  have := h.seenTail_tail
  exact { h with
    tails := by simp [this], current := by simp, slots := h.slots.same rfl (Nat.le_refl _) (Nat.le_refl _) }

theorem Inv.loadTail (h : Inv c s) (hc : c.Contract) {x : Nat}
    (e : next c s (.loadTail x) = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨⟨at_, mem⟩, rfl⟩ := e
  have ⟨h1, h2⟩ := h.tails x mem
  have := h.tail_head; have := h.room; have := hc.wide
  have dist : distance c s.head x = s.head - x := distance_eq (by omega) (by omega)
  have orders : (c.sequential || c.tailRelease && c.tailAcquire) = true := by
    rcases hc.orders with o | o <;> simp [o]
  have cons := h.conserved
  have hw := written_eq (s := s) hc
  simp only [at_] at hw
  by_cases full : c.capacity ≤ s.head - x
  all_goals
    simp only [State.loadTail, dist, full, hc.checkFull, hc.dropWhenFull, hc.writeFirst, orders,
      decide_true, decide_false, Bool.and_true, Bool.and_false, ite_true, Bool.false_eq_true, ite_false]
    exact { h with
      seenTail_tail := h2, room := by simp only; omega
      writing := by simp; try omega
      dropping := by simp; try omega
      tails := fun t ht => by
        simp only [List.mem_filter, decide_eq_true_eq] at ht
        exact ⟨ht.2, (h.tails t ht.1).2⟩
      current := by simp [h.current, h2]
      reads := rfl
      slots := h.slots.same rfl (Nat.le_refl _) (by simp [State.written, hc.writeFirst, at_])
      conserved := by
        simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
        simpa using cons }

theorem Inv.writeSlot (h : Inv c s) (hc : c.Contract) (e : next c s .writeSlot = some t) :
    Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have room := h.writing (.inl at_)
  have := h.tail_head; have := h.seenTail_tail; have := h.seenHead_head; have := h.writes_seenHead
  have cons := h.conserved
  have done : s.readsDone ≤ s.head := by
    unfold State.readsDone
    split
    · rename_i hr
      have := h.reading hr
      rcases hr with hr | hr
      · have := h.copying hr; omega
      · have := h.copied hr; omega
    · omega
  have race : ((List.range' s.seenReads (s.readsDone - s.seenReads)).any
      fun r => slotOf c r == slotOf c s.head) = false := by
    rw [List.any_eq_false]
    intro r hr
    have hr := List.mem_range'_1.mp hr
    have := h.reads
    simpa using slotOf_ne hc (p := r) (q := s.head) (by omega) (by omega)
  have size := h.slots.size
  have inside : slotOf c s.head < s.slots.size := by
    rw [size, slotOf_eq hc]; exact Nat.mod_lt _ hc.capacity
  have other : ∀ p, s.tail ≤ p → p < s.head → (s.writeSlot c).slot c p = s.slot c p := by
    intro p h1 h2
    have ne := slotOf_ne hc (p := p) (q := s.head) h2 (by omega)
    simp only [State.slot, State.writeSlot, hc.writeFirst, ite_true, Array.getElem?_modify, ne.symm, ite_false]
  have here : ((s.writeSlot c).slot c s.head).getLast? = some (some s.head) := by
    simp only [State.slot, State.writeSlot, hc.writeFirst, ite_true, Array.getElem?_modify,
      Array.getElem?_eq_getElem inside, Option.map_some, Option.getD_some]
    split <;> simp
  have hw := written_eq (s := s) hc
  simp only [at_] at hw
  have slots : Slots c (s.writeSlot c) s.tail s.seenWrites (s.head + 1) := by
    refine ⟨by simp [State.writeSlot, size], fun p h1 h2 => ?_, fun p h1 h2 => ?_⟩
    · rw [other p h1 (by omega)]; exact h.slots.seen p h1 h2
    · by_cases hp : p = s.head
      · rw [hp]; exact here
      · rw [other p h1 (by omega)]; exact h.slots.unseen p h1 (by simp at hw; omega)
  exact { h with
    writing := fun _ => room
    dropping := by simp [State.writeSlot, hc.writeFirst]
    slots := by
      have : (s.writeSlot c).written c = s.head + 1 := by
        rw [written_eq hc]; simp [State.writeSlot, hc.writeFirst]
      rw [this]; exact slots
    raced := by simp [State.writeSlot, hc.writeFirst, race, h.raced]
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
      simpa [State.writeSlot, hc.writeFirst] using cons }

theorem Inv.storeHead (h : Inv c s) (hc : c.Contract) (e : next c s .storeHead = some t) :
    Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have := h.writing (.inr at_)
  have := h.tail_head; have := h.seenHead_head; have := h.eventfdHead
  have cons := h.conserved
  have hw := written_eq (s := s) hc
  simp only [at_, ite_true] at hw
  exact { h with
    tail_head := by simp only; omega
    room := by simp only; omega
    writing := by simp [hc.writeFirst]
    dropping := by simp [hc.writeFirst]
    seenHead_head := by simp only; omega
    slots := h.slots.same rfl (Nat.le_refl _) (by simp [State.written, hc.writeFirst, at_])
    eventfdHead := by simp only; omega
    announced := .inr (.inl hc.notifyLast)
    awake := fun _ _ _ => .inr hc.notifyLast
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_, hc.writeFirst] at cons ⊢
      simp at cons ⊢
      omega }

theorem Inv.countDrop (h : Inv c s) (hc : c.Contract) (e : next c s .countDrop = some t) :
    Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have cons := h.conserved
  exact { h with
    writing := by simp, dropping := by simp
    slots := h.slots.same rfl (Nat.le_refl _) (by simp [State.written, hc.writeFirst, at_])
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_, hc.countDrops] at cons ⊢
      simp at cons ⊢
      omega }

theorem Inv.endPoll (h : Inv c s) (hc : c.Contract) (e : next c s .endPoll = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have cons := h.conserved
  exact { h with
    writing := by simp only; split <;> simp
    dropping := by simp only; split <;> simp
    slots := h.slots.same rfl (Nat.le_refl _) (by
      cases s.unannounced <;> simp [State.written, hc.writeFirst, at_])
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
      cases s.unannounced <;> simpa using cons }

theorem Inv.notify (h : Inv c s) (hc : c.Contract) (e : next c s .notify = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨⟨at_, _⟩, rfl⟩ := e
  have cons := h.conserved
  have := hc.eventfdMax
  exact { h with
    writing := by simp [hc.notifyLast]
    dropping := by simp [hc.notifyLast]
    slots := h.slots.same rfl (Nat.le_refl _) (by simp [State.written, hc.writeFirst, hc.notifyLast, at_])
    eventfdHead := Nat.le_refl _
    announced := .inl ⟨by simp only; omega, rfl⟩
    awake := fun _ _ _ => .inl ⟨by simp only; omega, rfl⟩
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_, hc.notifyLast] at cons ⊢
      simpa using cons }

theorem Inv.loadHead (h : Inv c s) (hc : c.Contract) {x : Nat}
    (e : next c s (.loadHead x) = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨⟨at_, le, old⟩, rfl⟩ := e
  have old : s.seenHead ≤ x := by have := h.seenHead_head; split at old <;> omega
  have := h.tail_head; have := h.room; have := hc.wide; have := h.seenTail_tail
  have := h.writes_seenHead; have := h.tail_writes; have := hc.consumerBatch
  have dist : distance c x s.tail = x - s.tail := distance_eq (by omega) (by omega)
  have orders : (c.sequential || c.headRelease && c.headAcquire) = true := by
    rcases hc.orders with o | o <;> simp [o]
  have writes : max s.seenWrites x = x := by omega
  have ⟨from_, batch⟩ := h.loading (.inl at_)
  have cons := h.conserved
  have hw : x ≤ s.written c := by rw [written_eq hc]; split <;> omega
  have slots := h.slots.look (t := { s with slots := s.slots.map (see x) }) rfl hw
  have known : (0 < s.eventfd ∧ s.eventfdHead = s.head) ∨ s.unannounced = true ∨ x = s.head := by
    rcases h.announced with a | a | a
    · exact .inl a
    · exact .inr (.inl a)
    · exact .inr (.inr (by omega))
  by_cases none : min (x - s.tail) c.consumerBatch = 0
  all_goals
    simp only [State.loadHead, dist, orders, writes, none, hc.copyFirst, ite_true, ite_false]
    exact { h with
      seenHead_head := le, writes_seenHead := Nat.le_refl _, tail_writes := by simp only; omega
      batch := by simp [batch, positions]
      loading := by simp [from_, batch]
      copying := by simp [batch]; try omega
      copied := by simp
      reading := by simp [from_]; try omega
      handling := by simp
      slots := slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
      announced := known
      awake := by
        simp only [NoLostConsumerWakeup, reduceCtorEq, false_implies, forall_const]
        try
          intro _ more
          rcases known with a | a | a
          · exact .inl a
          · exact .inr a
          · omega
      conserved := by
        simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
        simpa using cons }

theorem Inv.copySlot (h : Inv c s) (hc : c.Contract) {i : Nat}
    (e : next c s (.copySlot i) = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.map_eq_some_iff] at e
  obtain ⟨at_, x, hx, rfl⟩ := e
  have short := h.copying at_
  have ⟨from_, upTo⟩ := h.reading (.inl at_)
  have one := h.slots.seen (s.from_ + s.batch.length) (by omega) (by omega)
  rw [one] at hx ⊢
  have hx : x = some (s.from_ + s.batch.length) := by
    cases i with
    | zero => simpa using hx.symm
    | succ i => simp at hx
  subst hx
  have cons := h.conserved
  have race : s.from_ + s.batch.length < s.seenWrites := by omega
  have grown : s.batch ++ [some (s.from_ + s.batch.length)] =
      positions s.from_ (s.batch.length + 1) := by
    rw [positions_succ, ← h.batch]
  by_cases more : s.batch.length + 1 < s.take
  all_goals
    simp only [State.copySlot, more, hc.copyFirst, ite_true, ite_false]
    exact { h with
      batch := by simpa using grown
      loading := by simp
      copying := by simp; try omega
      copied := by simp; try omega
      reading := fun _ => ⟨from_, upTo⟩
      handling := by simp
      slots := h.slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
      raced := by simp [h.raced, Content.before, race]
      awake := by simp [NoLostConsumerWakeup]
      conserved := by
        simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
        simpa using cons }

theorem Inv.storeTail (h : Inv c s) (hc : c.Contract) (e : next c s .storeTail = some t) :
    Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have ⟨len, _⟩ := h.copied at_
  have ⟨from_, upTo⟩ := h.reading (.inr at_)
  have := h.writes_seenHead; have := h.seenHead_head; have := h.seenTail_tail
  have cons := h.conserved
  exact { h with
    tail_head := by simp only; omega
    seenTail_tail := by simp only; omega
    tails := by
      intro t ht
      simp only at ht ⊢
      split at ht
      · simp only [List.mem_singleton] at ht; omega
      · rcases List.mem_append.mp ht with ht | ht
        · have := h.tails t ht; omega
        · simp only [List.mem_singleton] at ht; omega
    current := by simp only; split <;> simp
    tail_writes := upTo
    loading := by simp [hc.copyFirst]
    copying := by simp [hc.copyFirst]
    copied := by simp [hc.copyFirst]
    reading := by simp [hc.copyFirst]
    handling := fun _ => by simp only; omega
    slots := h.slots.same rfl (by simp only; omega) (Nat.le_refl _)
    awake := by simp [NoLostConsumerWakeup, hc.copyFirst]
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_, hc.copyFirst] at cons ⊢
      simp at cons ⊢
      omega }

theorem Inv.handle (h : Inv c s) (e : next c s .handle = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨at_, rfl⟩ := e
  have all := (h.handling at_).1
  have cons := h.conserved
  have le := h.deliveredLe
  exact { h with
    batch := by simp [positions]
    loading := by simp
    copying := by simp
    copied := by simp
    reading := by simp
    handling := by simp
    delivered := by
      simp only [List.length_append]
      conv => lhs; rw [h.delivered, h.batch]
      rw [show s.tail - (s.delivered.length + s.batch.length) = s.from_ - s.delivered.length by omega,
        ← positions_append, show s.from_ - s.delivered.length + s.delivered.length = s.from_ by omega]
    deliveredLe := by simp only [List.length_append]; omega
    slots := h.slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
    awake := by simp [NoLostConsumerWakeup]
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
      simpa using cons }

theorem Inv.wake (h : Inv c s) (hc : c.Contract) (e : next c s .wake = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨⟨at_, _, _⟩, rfl⟩ := e
  have ⟨from_, batch⟩ := h.loading (.inr at_)
  have := h.seenHead_head; have := h.writes_seenHead; have := h.tail_writes; have := h.eventfdHead
  have cons := h.conserved
  have hw : max s.seenWrites s.eventfdHead ≤ s.written c := by rw [written_eq hc]; split <;> omega
  have slots := h.slots.look
    (t := { s with slots := s.slots.map (see (max s.seenWrites s.eventfdHead)) }) rfl hw
  simp only [State.wake, hc.eventfdOrders, ite_true]
  exact { h with
    seenHead_head := by simp only; omega
    writes_seenHead := by simp only; omega
    tail_writes := by simp only; omega
    loading := fun _ => ⟨from_, batch⟩
    copying := by simp
    copied := by simp
    reading := by simp
    handling := by simp
    slots := slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
    eventfdHead := Nat.zero_le _
    announced := by
      rcases h.announced with ⟨_, a⟩ | a | a
      · exact .inr (.inr (by simp only; omega))
      · exact .inr (.inl a)
      · exact .inr (.inr (by simp only; omega))
    awake := by simp [NoLostConsumerWakeup]
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
      simpa using cons }

theorem Inv.timer (h : Inv c s) (e : next c s .timer = some t) : Inv c t := by
  simp only [next, Option.ite_none_right_eq_some, Option.some.injEq] at e
  obtain ⟨⟨at_, _⟩, rfl⟩ := e
  have cons := h.conserved
  exact { h with
    loading := fun _ => h.loading (.inr at_)
    copying := by simp
    copied := by simp
    reading := by simp
    handling := by simp
    slots := h.slots.same rfl (Nat.le_refl _) (Nat.le_refl _)
    awake := by simp [NoLostConsumerWakeup]
    conserved := by
      simp only [EventConservation, State.accepted, State.undecided, at_] at cons ⊢
      simpa using cons }

theorem Inv.next (hc : c.Contract) (h : Inv c s) {a : Action} (e : next c s a = some t) :
    Inv c t := by
  cases a with
  | offer => exact h.offer hc e
  | headSpreads => exact h.headSpreads e
  | tailSpreads => exact h.tailSpreads e
  | loadTail x => exact h.loadTail hc e
  | writeSlot => exact h.writeSlot hc e
  | storeHead => exact h.storeHead hc e
  | countDrop => exact h.countDrop hc e
  | endPoll => exact h.endPoll hc e
  | notify => exact h.notify hc e
  | loadHead x => exact h.loadHead hc e
  | copySlot i => exact h.copySlot hc e
  | storeTail => exact h.storeTail hc e
  | handle => exact h.handle e
  | wake => exact h.wake hc e
  | timer => exact h.timer e

theorem inv_reachable (hc : c.Contract) (h : (model c).Reachable s) : Inv c s :=
  h.invariant (P := Inv c) (fun _ ⟨start, onEventfd, e⟩ => e ▸ inv_initial hc start onEventfd)
    (fun _ _ _ inv e => inv.next hc e)

end Verification.EventRing
