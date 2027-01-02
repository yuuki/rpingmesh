import Verification.EventRing.Model

/-!
# What the event ring has to satisfy

Definitions only.
-/

namespace Verification.EventRing

variable (c : Config) (s : State)

/-! ## Vocabulary -/

/-- Everything that the consumer read, in order. -/
def State.read : List Content := s.delivered ++ s.batch

/-- Events that were written to their slot. -/
def State.written : Nat :=
  if c.writeFirst then if s.producer = .storeHead then s.head + 1 else s.head
  else if s.producer = .writeSlot then s.head - 1 else s.head

/-- Events that the ring accepted in this execution. -/
def State.accepted : Nat :=
  s.delivered.length + (if s.consumer = .handling then s.batch.length else 0) + (s.head - s.tail)

/-- A `push` has begun and has neither published nor dropped its event. -/
def State.undecided : Nat :=
  if s.producer = .loadTail ∨ s.producer = .writeSlot ∨ s.producer = .storeHead ∨
    s.producer = .countDrop then 1 else 0

/-! ## Safety -/

/-- The consumer reads exactly the accepted events, one after the other: no gap, no
repetition, no other order, no slot that was never written. -/
def ExactDelivery : Prop :=
  s.read = (List.range' (s.from_ - s.delivered.length) s.read.length).map some

/-- The events are read in the order in which the ring accepted them, -/
def Fifo : Prop := s.read.Pairwise fun a b => a.getD 0 ≤ b.getD 0

/-- none of them twice, -/
def NoDuplicateDelivery : Prop := s.read.Nodup

/-- and only after they were published. -/
def NoPhantomRead : Prop := ∀ x ∈ s.batch, ∃ p, x = some p ∧ p < s.head

/-- The slot of an event that the consumer has still to read, or has not released, holds
that event. -/
def NoPrematureOverwrite : Prop :=
  ∀ p, min s.tail s.readsDone ≤ p → p < s.written c → (s.slot c p).getLast? = some (some p)

/-- The ring holds at most `capacity` events, counting one that is written but not
published. -/
def BoundedCapacity : Prop := s.tail ≤ s.head ∧ s.written c ≤ s.tail + c.capacity

/-- The number of events that each side computes from wrapping counters is the
true one, also with an old value of the other side's counter. -/
def ExactOccupancy : Prop :=
  distance c s.head s.seenTail = s.head - s.seenTail ∧ s.seenTail ≤ s.head ∧
  distance c s.seenHead s.tail = s.seenHead - s.tail ∧ s.tail ≤ s.seenHead

/-- No event disappears without being counted. -/
def EventConservation : Prop := s.offered = s.accepted + s.dropCount + s.undecided

/-- An event is dropped only if the ring was full as far as the producer could see. -/
def DropsAreJustified : Prop := s.producer = .countDrop → s.head - s.seenTail = c.capacity

/-- The accesses of the two sides to a slot are ordered. -/
def NoDataRace : Prop := s.raced = false

/-- If the consumer sleeps on the eventfd while the ring holds an event, the eventfd was
written after the last event was published, or the producer will write it at the end of
this poll of the CQ. -/
def NoLostConsumerWakeup : Prop :=
  s.consumer = .idle → s.onEventfd = true → s.tail < s.head →
    (0 < s.eventfd ∧ s.eventfdHead = s.head) ∨ s.unannounced = true

/-! ## Liveness -/

/-- The steps of the producer once `push` has begun. -/
def Action.ofProducer : Action → Prop
  | .loadTail _ | .writeSlot | .storeHead | .countDrop | .endPoll | .notify => True
  | _ => False

def Action.ofConsumer : Action → Prop
  | .loadHead _ | .copySlot _ | .storeTail | .handle | .wake | .timer => True
  | _ => False

/-- The producer thread gets to run. -/
def ProducerRuns (b : (model c).Behavior) : Prop := b.WeakFair Action.ofProducer

/-- The consumer gets to run, and its timer ends. -/
def ConsumerRuns (b : (model c).Behavior) : Prop := b.WeakFair Action.ofConsumer

/-- A store of `head` becomes visible to the other thread in the end. -/
def StoresSpread (b : (model c).Behavior) : Prop := b.WeakFair (· = .headSpreads)

/-- Every poll of the CQ ends, with all pushes and the notification. -/
def PollsEnd (b : (model c).Behavior) : Prop :=
  ∀ i, ∃ j, i ≤ j ∧ (b.state j).producer = .waiting

/-- Every event that the ring accepted is handled. -/
def Delivered (b : (model c).Behavior) : Prop :=
  ∀ i k, k < (b.state i).accepted → ∃ j, i ≤ j ∧ k < (b.state j).delivered.length

/-! ## The contract -/

/-- What the code and the kernel have to provide. -/
structure Config.Contract : Prop where
  /-- The four memory orders; sequentially consistent memory would do without them. -/
  orders : c.sequential = true ∨ (c.headRelease = true ∧ c.headAcquire = true ∧
    c.tailRelease = true ∧ c.tailAcquire = true)
  eventfdOrders : c.eventfdOrders = true
  checkFull : c.checkFull = true
  dropWhenFull : c.dropWhenFull = true
  countDrops : c.countDrops = true
  writeFirst : c.writeFirst = true
  copyFirst : c.copyFirst = true
  notifyLast : c.notifyLast = true
  capacity : 0 < c.capacity
  /-- The counters go beyond one lap of the ring, and wrap at the end of a lap. -/
  wide : c.capacity < c.counterMod
  laps : c.capacity ∣ c.counterMod
  consumerBatch : 0 < c.consumerBatch
  eventfdMax : 0 < c.eventfdMax

/-- The ring as the code builds it: 64-bit counters and a capacity of 2^k slots, which
`EventRing.create` rounds up to. The batches are those of the Go and of the Zig poller. -/
def code (k consumerBatch pollBatch : Nat) : Config where
  capacity := 2 ^ k
  counterMod := 2 ^ 64
  consumerBatch
  pollBatch
  eventfdMax := 2 ^ 64 - 2

end Verification.EventRing
