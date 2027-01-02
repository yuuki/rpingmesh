import Verification.EventRing.Theorems

/-!
# Replay of what two threads did with the event ring

zig/src/ring_trace.zig records the accesses of the producer and of the consumer, each in the
order of its own program. It cannot record an order between the two: on weakly ordered
memory there is none. The replay looks for an execution of the model that explains both
records: the same values of the counters, the same slots, the same events, the same
decisions. It takes the steps with the function `next` of the proofs, so the theorems hold
for what it accepts.

The search needs no backtracking. A side waits only for a value that the other one has not stored
yet, and a step of one side never forbids a step of the other, with one exception: a
notification that comes after a read of the eventfd must wait for that read.
-/

namespace Verification.EventRing.Replay

/-- A step of the code: a counter or the index of a slot, and the sequence number of the event. -/
structure Step where
  name : String
  value : Nat
  seq : Nat
  deriving Repr, Inhabited

structure Trace where
  config : Config
  onEventfd : Bool
  producer : Array Step
  consumer : Array Step
  drops : Nat

def Step.isConsumer (s : Step) : Bool := s.name ∈ ["load_head", "copy_slot", "store_tail", "wake"]

instance (c : Config) : Decidable c.Contract :=
  decidable_of_iff
    ((c.sequential = true ∨ (c.headRelease = true ∧ c.headAcquire = true ∧
        c.tailRelease = true ∧ c.tailAcquire = true)) ∧
      c.eventfdOrders = true ∧ c.checkFull = true ∧ c.dropWhenFull = true ∧ c.countDrops = true ∧
      c.writeFirst = true ∧ c.copyFirst = true ∧ c.notifyLast = true ∧ 0 < c.capacity ∧
      c.capacity < c.counterMod ∧ c.capacity ∣ c.counterMod ∧ 0 < c.consumerBatch ∧
      0 < c.eventfdMax)
    ⟨fun ⟨a, b, d, e, f, g, h, i, j, k, l, m, n⟩ => ⟨a, b, d, e, f, g, h, i, j, k, l, m, n⟩,
     fun ⟨a, b, d, e, f, g, h, i, j, k, l, m, n⟩ => ⟨a, b, d, e, f, g, h, i, j, k, l, m, n⟩⟩

/-- An execution of the model, and what the code called its events. -/
structure Run (c : Config) where
  state : State
  reachable : (model c).Reachable state
  /-- The sequence number of the event at each position. -/
  seqs : Array Nat := #[]
  /-- Notifications written, and notifications that the consumer has read. -/
  notified : Nat := 0
  read : Nat := 0

variable {c : Config}

def Run.take (r : Run c) (a : Action) : Except String (Run c) :=
  match h : next c r.state a with
  | some t => .ok { r with state := t, reachable := r.reachable.step h }
  | none => .error s!"the model does not allow {reprStr a}"

def same {α : Type} [DecidableEq α] [Repr α] (what : String) (code model : α) : Except String Unit :=
  if code = model then .ok ()
  else .error s!"{what}: the code has {reprStr code}, the model {reprStr model}"

/-- One step of the producer, or `none` if the consumer has to go on first. -/
def Run.produce (r : Run c) (nextWake : Option Nat) (s : Step) : Except String (Option (Run c)) := do
  match s.name with
  | "load_tail" =>
    if s.value < r.state.seenTail then
      throw s!"an older tail, {s.value}, than the last one, {r.state.seenTail}"
    unless s.value ∈ r.state.tails do return none
    (← r.take .offer).take (.loadTail s.value)
  | "write_slot" =>
    same "slot" s.value (slotOf c r.state.head)
    let r ← r.take .writeSlot
    return some { r with seqs := r.seqs.push s.seq }
  | "store_head" =>
    let r ← r.take .storeHead
    same "head" (s.value % c.counterMod) (r.state.head % c.counterMod)
    return some r
  | "count_drop" => r.take .countDrop
  | "end_poll" => r.take .endPoll
  | "notify" =>
    if let some n := nextWake then
      if r.read + n ≤ r.notified then return none
    let r ← r.take .notify
    return some { r with notified := r.notified + 1 }
  | other => throw s!"unknown step \"{other}\""

/-- One step of the consumer, or `none` if the producer has to go on first. -/
def Run.consume (r : Run c) (s : Step) : Except String (Option (Run c)) := do
  match s.name with
  | "load_head" =>
    if s.value < r.state.seenHead then
      throw s!"an older head, {s.value}, than the last one, {r.state.seenHead}"
    if r.state.head < s.value then return none
    let r ← if r.state.consumer = .idle ∧ r.state.onEventfd = false then r.take .timer else .ok r
    r.take (.loadHead s.value)
  | "copy_slot" =>
    let p := r.state.from_ + r.state.batch.length
    same "slot" s.value (slotOf c p)
    let readable := r.state.slot c p
    match readable.findIdx? fun x => x.any fun q => r.seqs[q]? == some s.seq with
    | some i => r.take (.copySlot i)
    | none =>
      let held := readable.filterMap fun x => x.bind (r.seqs[·]?)
      throw s!"the consumer reads event {s.seq}, and the slot can show {held} only"
  | "store_tail" =>
    let r ← r.take .storeTail
    same "tail" (s.value % c.counterMod) (r.state.tail % c.counterMod)
    r.take .handle
  | "wake" =>
    if r.notified < r.read + s.value then return none
    same "eventfd" s.value r.state.eventfd
    let r ← r.take .wake
    return some { r with read := r.read + s.value }
  | other => throw s!"unknown step \"{other}\""

/-- A trace that the model explains. -/
structure Explained where
  config : Config
  contract : config.Contract
  run : Run config

/-- The theorems hold for every accepted trace. -/
theorem Explained.safe (e : Explained) :
    let s := e.run.state
    ExactDelivery s ∧ Fifo s ∧ NoDuplicateDelivery s ∧ NoPhantomRead s ∧
      NoPrematureOverwrite e.config s ∧ BoundedCapacity e.config s ∧ ExactOccupancy e.config s ∧
      EventConservation s ∧ DropsAreJustified e.config s ∧ NoDataRace s ∧ NoLostConsumerWakeup s :=
  have hc := e.contract
  have h := e.run.reachable
  ⟨exactDelivery hc h, fifo hc h, noDuplicateDelivery hc h, noPhantomRead hc h,
   noPrematureOverwrite hc h, boundedCapacity hc h, exactOccupancy hc h, eventConservation hc h,
   dropsAreJustified hc h, noDataRace hc h, noLostConsumerWakeup hc h⟩

def at_ {α : Type} (side : String) (i : Nat) (r : Except String α) : Except String α :=
  r.mapError (s!"{side}, step {i + 1}: {·}")

def check (t : Trace) : Except String Explained := do
  if contract : t.config.Contract then
    let mut r : Run t.config := ⟨initial t.config 0 t.onEventfd, .init ⟨0, t.onEventfd, rfl⟩, #[], 0, 0⟩
    let mut p := 0
    let mut q := 0
    -- The next read of the eventfd from `q` on.
    let wakes := (Array.range t.consumer.size).filter fun i => t.consumer[i]!.name == "wake"
    let mut w := 0
    for _ in [0:t.producer.size + t.consumer.size] do
      while w < wakes.size && wakes[w]! < q do w := w + 1
      let nextWake := wakes[w]?.map fun i => t.consumer[i]!.value
      let mut moved := false
      if h : q < t.consumer.size then
        if let some r' ← at_ "consumer" q (r.consume t.consumer[q]) then
          r := r'; q := q + 1; moved := true
      if !moved then
        if h : p < t.producer.size then
          if let some r' ← at_ "producer" p (r.produce nextWake t.producer[p]) then
            r := r'; p := p + 1; moved := true
      if !moved then break
    if h : q < t.consumer.size then
      at_ "consumer" q (throw s!"the producer never stores what {reprStr t.consumer[q]} sees")
    if h : p < t.producer.size then
      at_ "producer" p (throw s!"the consumer never stores what {reprStr t.producer[p]} sees")
    same "producer at the end" r.state.producer .waiting
    same "dropped events" t.drops r.state.dropCount
    same "events left in the ring" 0 (r.state.head - r.state.tail)
    return ⟨t.config, contract, r⟩
  else throw s!"the contract of the ring is broken: {reprStr t.config}"

end Verification.EventRing.Replay
