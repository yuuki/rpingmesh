import Verification.Lts

/-!
# Model: the event ring between the Zig poller thread and Go

One producer (`push` and `notify` of zig/src/ring.zig, called by `drainCq`) and one
consumer (`poll`, called by `runRingLoop`) share the slots, two counters and an
eventfd, but no lock. Each access to shared memory is a step of its own.

An event is identified by its *position*: the number of events that the ring
accepted before it. The code has only the counters, which are the positions modulo
`counterMod` (2^64).

Memory. Every shared variable except the eventfd has one writer, so its values
form one sequence, and the model keeps which of them the other side may still
read. With `sequential`, a load returns the last value, and everything before the store
is visible. Without it, a load may return an old value, but none older than the last
one it returned; and only if the store is a release and the load an acquire does
the reader also see what the writer did before the store. This is meant to
allow what C11 allows for programs whose loads of the other side's counter are all
acquires, and whose stores are all releases. It does not cover reads that take effect
after a later store of the same thread. So with a memory order missing, a violation
is real, and the absence of one means nothing.
-/

namespace Verification.EventRing

structure Config where
  capacity : Nat
  /-- The range of the counters: 2^64. -/
  counterMod : Nat
  /-- One poll of the ring takes at most this many events. -/
  consumerBatch : Nat
  /-- One poll of the CQ pushes at most this many. -/
  pollBatch : Nat
  /-- The largest value of the eventfd's counter. -/
  eventfdMax : Nat
  sequential : Bool := false
  /- The mechanisms of the contract (`Config.Contract`). -/
  /-- The producer stores `head` with `.release`. -/
  headRelease : Bool := true
  /-- The consumer loads `head` with `.acquire`. -/
  headAcquire : Bool := true
  /-- The consumer stores `tail` with `.release`. -/
  tailRelease : Bool := true
  /-- The producer loads `tail` with `.acquire`. -/
  tailAcquire : Bool := true
  /-- The kernel orders a write of the eventfd before the read that returns it. -/
  eventfdOrders : Bool := true
  /-- `push` looks whether the ring is full, -/
  checkFull : Bool := true
  /-- drops the event then, and does not wait, -/
  dropWhenFull : Bool := true
  /-- and counts it. -/
  countDrops : Bool := true
  /-- Write the slot, then publish it. -/
  writeFirst : Bool := true
  /-- Copy the slots, then release them. -/
  copyFirst : Bool := true
  /-- Write the eventfd after the events it announces. -/
  notifyLast : Bool := true
  /-- A write of a full eventfd fails; it does not wait. -/
  eventfdNonblock : Bool := true
  deriving Repr, DecidableEq

/-- What the producer does next. -/
inductive ProducerAt where
  | waiting | loadTail | writeSlot | storeHead | countDrop
  /-- Between two events of one poll of the CQ. -/
  | between
  | writeEventfd
  deriving Repr, DecidableEq, Hashable

/-- What the consumer does next. -/
inductive ConsumerAt where
  | loadHead | copySlot | storeTail | handling | idle
  deriving Repr, DecidableEq, Hashable

/-- The content of a slot: the event that was written, or `none` before the first. -/
abbrev Content := Option Nat

structure State where
  /-- The last value stored: events published. -/
  head : Nat
  /-- The last value stored: slots released. -/
  tail : Nat
  /-- For each slot, the contents that the consumer may still read, oldest first. -/
  slots : Array (List Content)
  /-- The values of `tail` that the producer may still load, oldest first. -/
  tails : List Nat
  dropCount : Nat := 0
  eventfd : Nat := 0
  /-- `head` at the last write of the eventfd since it was read; else 0. -/
  eventfdHead : Nat := 0
  producer : ProducerAt := .waiting
  /-- The tail that the producer loaded last. -/
  seenTail : Nat
  /-- Reads before this position happen before the producer's next step. -/
  seenReads : Nat
  /-- Pushes in this poll of the CQ. -/
  pushes : Nat := 0
  /-- The producer published after its last write of the eventfd. -/
  unannounced : Bool := false
  consumer : ConsumerAt := .loadHead
  /-- The consumer sleeps on the eventfd, not on a timer. -/
  onEventfd : Bool
  /-- The consumer will not load an older head than this. -/
  seenHead : Nat
  /-- Writes before this position happen before the consumer's next step. -/
  seenWrites : Nat
  /-- The first position of the batch, its size, and what was read so far. -/
  from_ : Nat
  take : Nat := 0
  batch : List Content := []
  /- History, which no step reads. -/
  /-- Calls of `push`. -/
  offered : Nat := 0
  /-- What the consumer has handled. -/
  delivered : List Content := []
  /-- Two accesses to one slot, one of them a write, that nothing ordered. -/
  raced : Bool := false
  deriving Repr, DecidableEq, Hashable

/-! ## Arithmetic of the code -/

/-- `counter & mask`; see `slotOf_mask`. -/
def slotOf (c : Config) (p : Nat) : Nat := p % c.counterMod % c.capacity

/-- `a - b` with wrapping counters. -/
def distance (c : Config) (a b : Nat) : Nat :=
  (a % c.counterMod + c.counterMod - b % c.counterMod) % c.counterMod

def State.slot (c : Config) (s : State) (p : Nat) : List Content := s.slots[slotOf c p]?.getD []

/-! ## Memory -/

def Content.before (limit : Nat) : Content → Bool
  | none => true
  | some p => decide (p < limit)

/-- What is left to read of a slot for a reader that sees every write before
`limit`: the last of these writes, and the later ones. -/
def see (limit : Nat) : List Content → List Content
  | [] => []
  | a :: rest => if rest.any (Content.before limit) then see limit rest else a :: rest

/-- The reads of slots that are over. -/
def State.readsDone (s : State) : Nat :=
  if s.consumer = .copySlot ∨ s.consumer = .storeTail then s.from_ + s.batch.length else s.tail

/-! ## Steps -/

inductive Action where
  /-- The CQ poller has an event and calls `push`. -/
  | offer
  /-- The hardware makes the last `head` visible to the consumer, without ordering anything. -/
  | headSpreads
  | tailSpreads
  /-- `push` loads `tail` and gets this value. -/
  | loadTail (t : Nat)
  | writeSlot
  | storeHead
  | countDrop
  /-- `drainCq` has emptied the CQ. -/
  | endPoll
  | notify
  /-- `poll` loads `head` and gets this value. -/
  | loadHead (h : Nat)
  /-- `poll` copies the next slot and reads the content number `i` of those it may read. -/
  | copySlot (i : Nat)
  | storeTail
  /-- The consumer handles the batch. -/
  | handle
  /-- The consumer reads the eventfd. -/
  | wake
  /-- The consumer's timer ends. -/
  | timer
  deriving Repr, DecidableEq

/-- `push` decides with the tail `t` it has loaded. -/
def State.loadTail (c : Config) (s : State) (t : Nat) : State :=
  { s with
    seenTail := t, tails := s.tails.filter (t ≤ ·)
    seenReads := if c.sequential || c.tailRelease && c.tailAcquire then t else s.seenReads
    producer :=
      if c.checkFull && decide (c.capacity ≤ distance c s.head t) then
        if c.dropWhenFull then .countDrop else .loadTail
      else if c.writeFirst then .writeSlot else .storeHead }

def State.writeSlot (c : Config) (s : State) : State :=
  let p := if c.writeFirst then s.head else s.head - 1
  let races := !c.sequential && (List.range' s.seenReads (s.readsDone - s.seenReads)).any
    fun r => slotOf c r == slotOf c p
  { s with
    slots := s.slots.modify (slotOf c p) fun l => if c.sequential then [some p] else l ++ [some p]
    raced := s.raced || races
    producer := if c.writeFirst then .storeHead else .between }

def State.loadHead (c : Config) (s : State) (h : Nat) : State :=
  let n := min (distance c h s.tail) c.consumerBatch
  let writes := if c.sequential || c.headRelease && c.headAcquire then max s.seenWrites h else s.seenWrites
  { s with
    seenHead := h, seenWrites := writes, slots := s.slots.map (see writes), take := n
    consumer := if n = 0 then .idle else if c.copyFirst then .copySlot else .storeTail }

def State.copySlot (c : Config) (s : State) (readable : List Content) (x : Content) : State :=
  { s with
    batch := s.batch ++ [x]
    raced := s.raced || !c.sequential && !(readable.getLast?.getD none).before s.seenWrites
    consumer := if s.batch.length + 1 < s.take then .copySlot
      else if c.copyFirst then .storeTail else .handling }

def State.wake (c : Config) (s : State) : State :=
  let seen := if c.eventfdOrders then s.eventfdHead else 0
  let writes := max s.seenWrites seen
  { s with
    eventfd := 0, eventfdHead := 0, seenHead := max s.seenHead seen, seenWrites := writes
    slots := s.slots.map (see writes), consumer := .loadHead }

def next (c : Config) (s : State) : Action → Option State
  | .offer =>
    if s.producer = .waiting ∨ (s.producer = .between ∧ s.pushes < c.pollBatch) then
      some { s with
        offered := s.offered + 1, pushes := s.pushes + 1
        producer := if c.notifyLast || s.producer = .between then .loadTail else .writeEventfd }
    else none
  | .headSpreads =>
    if !c.sequential && decide (s.seenHead < s.head) then some { s with seenHead := s.head } else none
  | .tailSpreads =>
    if !c.sequential && s.tails != [s.tail] then some { s with tails := [s.tail] } else none
  | .loadTail t => if s.producer = .loadTail ∧ t ∈ s.tails then some (s.loadTail c t) else none
  | .writeSlot => if s.producer = .writeSlot then some (s.writeSlot c) else none
  | .storeHead =>
    if s.producer = .storeHead then
      some { s with head := s.head + 1, unannounced := c.notifyLast,
                    producer := if c.writeFirst then .between else .writeSlot }
    else none
  | .countDrop =>
    if s.producer = .countDrop then
      some { s with dropCount := if c.countDrops then s.dropCount + 1 else s.dropCount,
                    producer := .between }
    else none
  | .endPoll =>
    if s.producer = .between then
      some { s with pushes := 0, producer := if s.unannounced then .writeEventfd else .waiting }
    else none
  | .notify =>
    if s.producer = .writeEventfd ∧ (c.eventfdNonblock = true ∨ s.eventfd < c.eventfdMax) then
      some { s with eventfd := min (s.eventfd + 1) c.eventfdMax, eventfdHead := s.head,
                    unannounced := false, producer := if c.notifyLast then .waiting else .loadTail }
    else none
  | .loadHead h =>
    if s.consumer = .loadHead ∧ h ≤ s.head ∧ (if c.sequential then s.head else s.seenHead) ≤ h then
      some (s.loadHead c h)
    else none
  | .copySlot i =>
    if s.consumer = .copySlot then
      let readable := s.slot c (s.from_ + s.batch.length)
      readable[i]?.map (s.copySlot c readable ·)
    else none
  | .storeTail =>
    if s.consumer = .storeTail then
      let t := s.tail + s.take
      some { s with tail := t, tails := if c.sequential then [t] else s.tails ++ [t],
                    consumer := if c.copyFirst then .handling else .copySlot }
    else none
  | .handle =>
    if s.consumer = .handling then
      some { s with delivered := s.delivered ++ s.batch, batch := [], take := 0, from_ := s.tail,
                    consumer := .loadHead }
    else none
  | .wake =>
    if s.consumer = .idle ∧ s.onEventfd = true ∧ 0 < s.eventfd then some (s.wake c) else none
  | .timer =>
    if s.consumer = .idle ∧ s.onEventfd = false then some { s with consumer := .loadHead } else none

/-- An empty ring whose counters have reached `start`. The code starts at 0. -/
def initial (c : Config) (start : Nat) (onEventfd : Bool) : State where
  head := start
  tail := start
  slots := .replicate c.capacity [none]
  tails := [start]
  seenTail := start
  seenReads := start
  onEventfd := onEventfd
  seenHead := start
  seenWrites := start
  from_ := start

abbrev model (c : Config) : Lts where
  State := State
  Action := Action
  init s := ∃ start onEventfd, s = initial c start onEventfd
  next := next c

end Verification.EventRing
