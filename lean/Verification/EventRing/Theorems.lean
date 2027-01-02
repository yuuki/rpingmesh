import Verification.EventRing.Invariant

/-!
# Safety of the event ring

Each theorem holds for a ring of any size, counters of any width beyond one lap,
batches of any size, any number of events and any interleaving, with
acquire/release as well as with sequentially consistent memory (`Config.Contract`).
-/

namespace Verification.EventRing

variable {c : Config} {s : State}

theorem exactDelivery (hc : c.Contract) (h : (model c).Reachable s) : ExactDelivery s := by
  have inv := inv_reachable hc h
  simp only [ExactDelivery, State.read, List.length_append]
  conv => lhs; rw [inv.delivered, inv.batch]
  have := inv.deliveredLe
  conv => lhs; rhs; rw [show s.from_ = s.from_ - s.delivered.length + s.delivered.length by omega]
  exact positions_append _ _ _

theorem fifo (hc : c.Contract) (h : (model c).Reachable s) : Fifo s := by
  rw [Fifo, exactDelivery hc h, List.pairwise_map]
  exact List.Pairwise.imp (fun h => Nat.le_of_lt h) List.pairwise_lt_range'

theorem noDuplicateDelivery (hc : c.Contract) (h : (model c).Reachable s) :
    NoDuplicateDelivery s := by
  rw [NoDuplicateDelivery, exactDelivery hc h, List.Nodup, List.pairwise_map]
  exact List.Pairwise.imp (fun h e => by simp at e; omega) List.pairwise_lt_range'

theorem noPhantomRead (hc : c.Contract) (h : (model c).Reachable s) : NoPhantomRead s := by
  have inv := inv_reachable hc h
  intro x hx
  rw [inv.batch] at hx
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hx
  have hp := List.mem_range'_1.mp hp
  refine ⟨p, rfl, ?_⟩
  have := inv.tail_head; have := inv.seenHead_head; have := inv.writes_seenHead
  cases hs : s.consumer with
  | loadHead | idle => have := (inv.loading (by simp [hs])).2; simp [this] at hp; omega
  | copySlot => have := inv.copying hs; have := inv.reading (.inl hs); omega
  | storeTail => have := inv.copied hs; have := inv.reading (.inr hs); omega
  | handling => have := (inv.handling hs).1; omega

theorem noPrematureOverwrite (hc : c.Contract) (h : (model c).Reachable s) :
    NoPrematureOverwrite c s := by
  have inv := inv_reachable hc h
  intro p h1 h2
  refine inv.slots.unseen p ?_ h2
  unfold State.readsDone at h1
  split at h1
  · rename_i hr; have := (inv.reading hr).1; omega
  · omega

theorem boundedCapacity (hc : c.Contract) (h : (model c).Reachable s) : BoundedCapacity c s := by
  have inv := inv_reachable hc h
  refine ⟨inv.tail_head, ?_⟩
  have := inv.room; have := inv.seenTail_tail
  rw [written_eq hc]
  split
  · rename_i hp; have := inv.writing (.inr hp); omega
  · omega

theorem exactOccupancy (hc : c.Contract) (h : (model c).Reachable s) : ExactOccupancy c s := by
  have inv := inv_reachable hc h
  have := inv.room; have := inv.seenTail_tail; have := inv.tail_head; have := inv.seenHead_head
  have := inv.writes_seenHead; have := inv.tail_writes; have := hc.wide
  exact ⟨distance_eq (by omega) (by omega), by omega, distance_eq (by omega) (by omega), by omega⟩

theorem eventConservation (hc : c.Contract) (h : (model c).Reachable s) : EventConservation s :=
  (inv_reachable hc h).conserved

theorem dropsAreJustified (hc : c.Contract) (h : (model c).Reachable s) : DropsAreJustified c s := by
  intro hp
  have := (inv_reachable hc h).dropping hp
  omega

theorem noDataRace (hc : c.Contract) (h : (model c).Reachable s) : NoDataRace s :=
  (inv_reachable hc h).raced

theorem noLostConsumerWakeup (hc : c.Contract) (h : (model c).Reachable s) :
    NoLostConsumerWakeup s := (inv_reachable hc h).awake

/-! ## The ring of the code -/

/-- The sizes of the code satisfy the contract: 2^k slots and 64-bit counters. -/
theorem code_contract {k consumerBatch pollBatch : Nat} (hk : k < 64) (hb : 0 < consumerBatch) :
    (code k consumerBatch pollBatch).Contract where
  orders := .inr ⟨rfl, rfl, rfl, rfl⟩
  eventfdOrders := rfl
  checkFull := rfl
  dropWhenFull := rfl
  countDrops := rfl
  writeFirst := rfl
  copyFirst := rfl
  notifyLast := rfl
  capacity := Nat.two_pow_pos k
  wide := Nat.pow_lt_pow_right (by omega) hk
  laps := Nat.pow_dvd_pow 2 (by omega)
  consumerBatch := hb
  eventfdMax := by simp [code]

/-- The code computes the slot with a bit mask, which gives the same. -/
theorem slotOf_mask (k consumerBatch pollBatch p : Nat) :
    slotOf (code k consumerBatch pollBatch) p = (p % 2 ^ 64) &&& (2 ^ k - 1) := by
  simp [slotOf, code, Nat.and_two_pow_sub_one_eq_mod]

end Verification.EventRing
