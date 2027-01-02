import Verification.EventRing.Instances

/-!
# Why each mechanism of the event ring is there

For every mechanism of `Config.Contract` that safety needs, an execution without it that
breaks a safety property. `Witnesses.lean` has those that only liveness needs.
The executions are shortest ones, found by `lake exe explore`.
-/

namespace Verification.EventRing

/-- Some reachable state satisfies `P`. -/
def Instance.Reaches (i : Instance) (P : State → Prop) : Prop :=
  ∃ s, (model i.config).Reachable s ∧ P s

def Instance.Breaks (i : Instance) (P : State → Prop) : Prop := i.Reaches fun s => ¬ P s

/-- Running the actions shows it, from an empty ring whose counters are at `start`. -/
theorem Instance.reaches {i : Instance} {P : State → Prop} [DecidablePred P] (start : Nat)
    (actions : List Action)
    (h : ((model i.config).run (initial i.config start true) actions).any (fun s => decide (P s)) = true) :
    i.Reaches P := by
  rw [Option.any_eq_true] at h
  obtain ⟨s, hs, h⟩ := h
  exact ⟨s, .run actions (.init ⟨start, true, rfl⟩) hs, of_decide_eq_true h⟩

/-- A `push` of zig/src/ring.zig that finds room, having loaded `tail = t`. -/
abbrev push (t : Nat) : List Action := [.offer, .loadTail t, .writeSlot, .storeHead]

/-! ## Memory orders -/

/-- Without `.release` on the store of `head`, the consumer can read an empty slot, -/
theorem relaxed_publish_phantom : relaxedPublish.Breaks NoPhantomRead :=
  Instance.reaches 0 (push 0 ++ [.loadHead 1, .copySlot 0]) (by decide +kernel)

/-- and its read races with the write. -/
theorem relaxed_publish_races : relaxedPublish.Breaks NoDataRace :=
  Instance.reaches 0 (push 0 ++ [.loadHead 1, .copySlot 1]) (by decide +kernel)

/-- The same without `.acquire` on the load of `head`. -/
theorem relaxed_look_phantom : relaxedLook.Breaks NoPhantomRead :=
  Instance.reaches 0 (push 0 ++ [.loadHead 1, .copySlot 0]) (by decide +kernel)

theorem relaxed_look_races : relaxedLook.Breaks NoDataRace :=
  Instance.reaches 0 (push 0 ++ [.loadHead 1, .copySlot 1]) (by decide +kernel)

/-- The consumer has read slot 0 and released it; the third event goes there. -/
abbrev reuse : List Action :=
  push 0 ++ push 0 ++ [.loadHead 1, .copySlot 0, .storeTail, .endPoll, .notify,
    .offer, .loadTail 1, .writeSlot]

/-- Without `.release` on the store of `tail`, the producer's next write of a slot races
with the consumer's last read of it. -/
theorem relaxed_release_races : relaxedRelease.Breaks NoDataRace :=
  Instance.reaches 0 reuse (by decide +kernel)

/-- The same without `.acquire` on the load of `tail`. -/
theorem relaxed_reclaim_races : relaxedReclaim.Breaks NoDataRace :=
  Instance.reaches 0 reuse (by decide +kernel)

/-- If the eventfd carried no memory order, the consumer could wake, still find the ring empty,
and sleep again. -/
theorem unordered_eventfd_loses_wakeup : unorderedEventfd.Breaks NoLostConsumerWakeup :=
  Instance.reaches 0 (push 0 ++ [.endPoll, .notify, .loadHead 0, .wake, .loadHead 0]) (by decide +kernel)

/-! ## The full ring -/

/-- Three events in a ring of two slots. -/
abbrev overfill : List Action :=
  push 0 ++ push 0 ++ [.endPoll, .notify, .offer, .loadTail 0, .writeSlot]

theorem unchecked_full_overwrites : uncheckedFull.Breaks (NoPrematureOverwrite uncheckedFull.config) :=
  Instance.reaches 0 overfill (by decide +kernel)

theorem unchecked_full_overflows : uncheckedFull.Breaks (BoundedCapacity uncheckedFull.config) :=
  Instance.reaches 0 overfill (by decide +kernel)

theorem unchecked_full_reorders : uncheckedFull.Breaks Fifo :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.endPoll, .notify, .offer, .loadTail 0, .loadHead 2,
    .writeSlot, .copySlot 1, .copySlot 0]) (by decide +kernel)

theorem uncounted_drops_disappear : uncountedDrops.Breaks EventConservation :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.endPoll, .notify, .offer, .loadTail 0, .countDrop])
    (by decide +kernel)

/-! ## The order of the steps -/

/-- If the slot is published before it is written, the consumer reads an empty slot. -/
theorem publish_first_phantom : publishFirst.Breaks NoPhantomRead :=
  Instance.reaches 0 [.offer, .loadTail 0, .storeHead, .loadHead 1, .copySlot 0] (by decide +kernel)

/-- If the slots are released before they are copied, the producer overwrites them, -/
theorem release_first_overwrites :
    releaseFirst.Breaks (NoPrematureOverwrite releaseFirst.config) :=
  Instance.reaches 0 (push 0 ++ [.loadHead 1, .storeTail] ++ push 1 ++
    [.endPoll, .notify, .offer, .loadTail 1, .writeSlot]) (by decide +kernel)

/-- and the consumer reads the wrong event. -/
theorem release_first_loses : releaseFirst.Breaks ExactDelivery :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.endPoll, .notify, .loadHead 2, .offer, .storeTail,
    .loadTail 2, .writeSlot, .copySlot 1]) (by decide +kernel)

/-- If the eventfd is written before the event is published, the consumer can sleep with an event
in the ring. -/
theorem notify_first_loses_wakeup : notifyFirst.Breaks NoLostConsumerWakeup :=
  Instance.reaches 0 [.offer, .notify, .loadTail 0, .writeSlot, .loadHead 0, .wake, .loadHead 0, .storeHead]
    (by decide +kernel)

/-! ## The counters -/

/-- If the counters count one lap only, a full ring looks empty, -/
theorem narrow_counter_miscounts : narrowCounter.Breaks (ExactOccupancy narrowCounter.config) :=
  Instance.reaches 0 (push 0 ++ push 0) (by decide +kernel)

theorem narrow_counter_overwrites :
    narrowCounter.Breaks (NoPrematureOverwrite narrowCounter.config) :=
  Instance.reaches 0 overfill (by decide +kernel)

/-- If the counters do not wrap at the end of a lap, two events that wait share a slot: here
the counters go from 3 to 0, which are both slot 0 of three. -/
theorem odd_capacity_overwrites : oddCapacity.Breaks (NoPrematureOverwrite oddCapacity.config) :=
  Instance.reaches 3 (push 3 ++ [.offer, .loadTail 3, .writeSlot]) (by decide +kernel)

theorem odd_capacity_duplicates : oddCapacity.Breaks NoDuplicateDelivery :=
  Instance.reaches 3 (push 3 ++ push 3 ++ [.loadHead 5, .copySlot 0, .copySlot 0]) (by decide +kernel)

end Verification.EventRing
