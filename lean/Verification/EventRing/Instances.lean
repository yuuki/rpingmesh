import Verification.Explore
import Verification.EventRing.Properties

/-!
# Finite instances of the event ring

The instances that the Quint model has, with the same names and sizes. An instance
stops after `offers` events, since positions grow without end. `lake exe explore` runs
them; `Counterexamples.lean` proves the violations.
-/

namespace Verification.EventRing

section
variable (c : Config) (s : State)
instance : Decidable (ExactDelivery s) := by unfold ExactDelivery; infer_instance
instance : Decidable (Fifo s) := by unfold Fifo; infer_instance
instance : Decidable (NoDuplicateDelivery s) := by unfold NoDuplicateDelivery; infer_instance
instance : Decidable (NoPhantomRead s) :=
  decidable_of_iff (∀ x ∈ s.batch, x.any (· < s.head) = true) <| by
    simp [NoPhantomRead, Option.any_eq_true]
instance : Decidable (NoPrematureOverwrite c s) :=
  decidable_of_iff (∀ p < s.written c, min s.tail s.readsDone ≤ p →
    (s.slot c p).getLast? = some (some p)) ⟨fun h p a b => h p b a, fun h p a b => h p b a⟩
instance : Decidable (BoundedCapacity c s) := by unfold BoundedCapacity; infer_instance
instance : Decidable (ExactOccupancy c s) := by unfold ExactOccupancy; infer_instance
instance : Decidable (EventConservation s) := by unfold EventConservation; infer_instance
instance : Decidable (DropsAreJustified c s) := by unfold DropsAreJustified; infer_instance
instance : Decidable (NoDataRace s) := by unfold NoDataRace; infer_instance
instance : Decidable (NoLostConsumerWakeup s) := by unfold NoLostConsumerWakeup; infer_instance
end

structure Instance where
  name : String
  config : Config
  starts : List Nat := [0, 1, 2, 3]
  eventfdModes : List Bool := [true, false]
  offers : Nat := 5

def Instance.init (i : Instance) : List State :=
  i.starts.flatMap fun start => i.eventfdModes.map (initial i.config start)

/-- The steps of the model until `offers` calls of `push`. -/
def Instance.next (i : Instance) (s : State) (a : Action) : Option State :=
  if a = .offer ∧ i.offers ≤ s.offered then none else EventRing.next i.config s a

def Instance.actions (i : Instance) : List Action :=
  let positions := List.range (i.starts.foldl max 0 + i.offers + 1)
  [.offer, .headSpreads, .tailSpreads, .writeSlot, .storeHead, .countDrop, .endPoll, .notify,
   .storeTail, .handle, .wake, .timer]
    ++ positions.map .loadTail ++ positions.map .loadHead ++ (List.range (i.offers + 1)).map .copySlot

/-! ## Instances -/

abbrev small : Config :=
  { capacity := 2, counterMod := 4, consumerBatch := 2, pollBatch := 2, eventfdMax := 1 }

abbrev ring : Instance := { name := "ring", config := small }
abbrev ringOnEventfd : Instance := { name := "ring_on_eventfd", config := small, eventfdModes := [true] }
abbrev ringOfFour : Instance :=
  { name := "ring_of_four", starts := [6], offers := 6,
    config := { small with capacity := 4, counterMod := 8, consumerBatch := 3 } }
abbrev sequential : Instance := { name := "sequential", config := { small with sequential := true } }
abbrev relaxedSequential : Instance :=
  { name := "relaxed_sequential"
    config := { small with sequential := true, headRelease := false, headAcquire := false,
                           tailRelease := false, tailAcquire := false } }
abbrev relaxedPublish : Instance :=
  { name := "relaxed_publish", config := { small with headRelease := false } }
abbrev relaxedLook : Instance := { name := "relaxed_look", config := { small with headAcquire := false } }
abbrev relaxedRelease : Instance :=
  { name := "relaxed_release", config := { small with tailRelease := false } }
abbrev relaxedReclaim : Instance :=
  { name := "relaxed_reclaim", config := { small with tailAcquire := false } }
abbrev unorderedEventfd : Instance :=
  { name := "unordered_eventfd", config := { small with eventfdOrders := false } }
abbrev uncheckedFull : Instance := { name := "unchecked_full", config := { small with checkFull := false } }
abbrev uncountedDrops : Instance :=
  { name := "uncounted_drops", config := { small with countDrops := false } }
abbrev publishFirst : Instance := { name := "publish_first", config := { small with writeFirst := false } }
abbrev releaseFirst : Instance := { name := "release_first", config := { small with copyFirst := false } }
abbrev notifyFirst : Instance := { name := "notify_first", config := { small with notifyLast := false } }
abbrev narrowCounter : Instance := { name := "narrow_counter", config := { small with counterMod := 2 } }
abbrev oddCapacity : Instance :=
  { name := "odd_capacity", config := { small with capacity := 3, counterMod := 4 } }

/-! ## Claims -/

def property (c : Config) (name : String) (s : State) : Bool :=
  match name with
  | "ExactDelivery" => decide (ExactDelivery s)
  | "Fifo" => decide (Fifo s)
  | "NoDuplicateDelivery" => decide (NoDuplicateDelivery s)
  | "NoPhantomRead" => decide (NoPhantomRead s)
  | "NoPrematureOverwrite" => decide (NoPrematureOverwrite c s)
  | "BoundedCapacity" => decide (BoundedCapacity c s)
  | "ExactOccupancy" => decide (ExactOccupancy c s)
  | "EventConservation" => decide (EventConservation s)
  | "DropsAreJustified" => decide (DropsAreJustified c s)
  | "NoDataRace" => decide (NoDataRace s)
  | "NoLostConsumerWakeup" => decide (NoLostConsumerWakeup s)
  | _ => false

def safety : List String :=
  ["ExactDelivery", "Fifo", "NoDuplicateDelivery", "NoPhantomRead", "NoPrematureOverwrite",
   "BoundedCapacity", "ExactOccupancy", "EventConservation", "DropsAreJustified", "NoDataRace",
   "NoLostConsumerWakeup"]

def Instance.claims (i : Instance) (holds : List String) (fails : List String := []) :
    List (Claim State) :=
  holds.map (fun p => { name := p, expect := .holds, test := property i.config p }) ++
    fails.map (fun p => { name := p, expect := .fails, test := property i.config p })

/-- Situations that the model must reach: each claim says that it never does. -/
def reaches (c : Config) : List (Claim State) :=
  let never := fun name P => { name, expect := .fails, test := fun s => !P s : Claim State }
  [never "NeverWraps" fun s => decide (s.head % c.counterMod < s.tail % c.counterMod),
   never "NeverFull" fun s => decide (s.head - s.tail = c.capacity),
   never "NeverDropsWithRoom" fun s => s.producer == .countDrop && decide (s.head - s.tail < c.capacity),
   never "NeverUnseenWrite" fun s => s.slots.any (1 < ·.length),
   never "NeverRacesWithSleep" fun s => s.consumer == .idle && s.onEventfd && decide (s.tail < s.head),
   never "NeverSpuriousWakeup" fun s => s.consumer == .idle && decide (0 < s.eventfd ∧ s.head = s.tail),
   never "NeverFullEventfd" fun s => s.producer == .writeEventfd && s.eventfd == c.eventfdMax]

def partialBatch : Claim State where
  name := "NeverPartialBatch"
  expect := .fails
  test s := !(s.consumer == .storeTail && decide (s.take < s.head - s.tail))

structure Check where
  instance_ : Instance
  claims : List (Claim State)

def checks : List Check := [
  ⟨ring, ring.claims safety ++ reaches small⟩,
  ⟨ringOnEventfd, ringOnEventfd.claims safety⟩,
  ⟨ringOfFour, partialBatch :: ringOfFour.claims safety⟩,
  ⟨sequential, sequential.claims safety⟩,
  ⟨relaxedSequential, relaxedSequential.claims safety⟩,
  ⟨relaxedPublish, relaxedPublish.claims [] ["NoPhantomRead", "NoDataRace"]⟩,
  ⟨relaxedLook, relaxedLook.claims [] ["NoPhantomRead", "NoDataRace"]⟩,
  ⟨relaxedRelease, relaxedRelease.claims [] ["NoDataRace"]⟩,
  ⟨relaxedReclaim, relaxedReclaim.claims [] ["NoDataRace"]⟩,
  ⟨unorderedEventfd, unorderedEventfd.claims [] ["NoLostConsumerWakeup"]⟩,
  ⟨uncheckedFull, uncheckedFull.claims [] ["NoPrematureOverwrite", "BoundedCapacity", "Fifo"]⟩,
  ⟨uncountedDrops, uncountedDrops.claims [] ["EventConservation"]⟩,
  ⟨publishFirst, publishFirst.claims [] ["NoPhantomRead"]⟩,
  ⟨releaseFirst, releaseFirst.claims [] ["NoPrematureOverwrite", "ExactDelivery"]⟩,
  ⟨notifyFirst, notifyFirst.claims [] ["NoLostConsumerWakeup"]⟩,
  ⟨narrowCounter, narrowCounter.claims [] ["ExactOccupancy", "NoPrematureOverwrite"]⟩,
  ⟨oddCapacity, oddCapacity.claims [] ["NoPrematureOverwrite", "NoDuplicateDelivery"]⟩]

end Verification.EventRing
