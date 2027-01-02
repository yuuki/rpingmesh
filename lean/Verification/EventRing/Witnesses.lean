import Verification.EventRing.Counterexamples
import Verification.EventRing.Liveness

/-!
# The theorems about the event ring are not vacuous

The contract holds for the sizes of the code and for a small ring, executions reach the
situations that the properties talk about, fair executions exist, and each assumption of a
liveness theorem is needed.
-/

namespace Verification.EventRing

open Lts

/-! ## The premises hold -/

theorem small_contract : small.Contract := by constructor <;> decide

/-- 4096 slots, and the batch that bridge.go asks for. -/
theorem code_example : (code 12 64 16).Contract := code_contract (by omega) (by omega)

/-! ## The situations occur -/

theorem counter_wraps : ring.Reaches fun s => s.head % 4 < s.tail % 4 :=
  Instance.reaches 3 (push 3) (by decide +kernel)

theorem ring_is_full : ring.Reaches fun s => s.head - s.tail = 2 :=
  Instance.reaches 0 (push 0 ++ push 0) (by decide +kernel)

/-- A batch of two events is read, released and handled. -/
theorem events_delivered : ring.Reaches fun s => s.delivered = [some 0, some 1] :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.loadHead 2, .copySlot 0, .copySlot 0, .storeTail, .handle])
    (by decide +kernel)

/-- An event is dropped and counted. -/
theorem event_dropped : ring.Reaches fun s => s.dropCount = 1 :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.endPoll, .notify, .offer, .loadTail 0, .countDrop])
    (by decide +kernel)

/-- An event is dropped although the consumer has just made room: the producer saw an old
`tail`. This is inherent, because `push` decides once and does not wait. -/
theorem drop_with_room : ring.Reaches fun s => s.producer = .countDrop ∧ s.head - s.tail < 2 :=
  Instance.reaches 0 (push 0 ++ push 0 ++ [.endPoll, .notify, .offer, .loadHead 1, .copySlot 0,
    .storeTail, .loadTail 0]) (by decide +kernel)

/-- A slot is used again while the consumer may still see the old content of it. -/
theorem slot_reused : ring.Reaches fun s => s.slots[0]? = some [some 0, some 2] :=
  Instance.reaches 0 reuse (by decide +kernel)

/-- The consumer sleeps with an event in the ring: the producer is about to wake it. -/
theorem sleeps_before_notification : ring.Reaches fun s =>
    s.consumer = .idle ∧ s.onEventfd = true ∧ s.tail < s.head :=
  Instance.reaches 0 (push 0 ++ [.loadHead 0]) (by decide +kernel)

/-! ## Liveness -/

/-- The execution that runs the actions and then stays where it is. -/
def script (c : Config) (onEventfd : Bool) (actions : List Action) : (model c).Behavior :=
  .ofSchedule (s := initial c 0 onEventfd) ⟨0, onEventfd, rfl⟩ (actions[·]?)

def producerSteps (s : State) : List Action :=
  [.writeSlot, .storeHead, .countDrop, .endPoll, .notify] ++ s.tails.map .loadTail

def consumerSteps (c : Config) (s : State) : List Action :=
  [.storeTail, .handle, .wake, .timer] ++ (List.range (s.head + 1)).map .loadHead ++
    (List.range (s.slot c (s.from_ + s.batch.length)).length).map .copySlot

/-- None of the actions changes anything. -/
def still (c : Config) (s : State) (actions : List Action) : Bool :=
  actions.all fun a => (next c s a).all (· == s)

theorem still_step {c : Config} {s t : State} {l : List Action} {a : Action} (h : still c s l = true)
    (mem : a ∈ l) (e : next c s a = some t) : t = s := by
  have := List.all_eq_true.mp h a mem
  simpa [e] using this

theorem producer_still {c : Config} {s : State} (h : still c s (producerSteps s) = true) :
    ¬ (model c).Enabled Action.ofProducer s := by
  rintro ⟨a, t, ha, e, moved⟩
  refine moved (still_step h ?_ e)
  cases a <;> simp [Action.ofProducer, producerSteps] at ha ⊢
  case loadTail x =>
    simp only [next, Option.ite_none_right_eq_some] at e
    exact e.1.2

theorem consumer_still {c : Config} {s : State} (h : still c s (consumerSteps c s) = true) :
    ¬ (model c).Enabled Action.ofConsumer s := by
  rintro ⟨a, t, ha, e, moved⟩
  refine moved (still_step h ?_ e)
  cases a <;> simp [Action.ofConsumer, consumerSteps] at ha ⊢
  case loadHead x =>
    simp only [next, Option.ite_none_right_eq_some] at e
    omega
  case copySlot i =>
    simp only [next, Option.ite_none_right_eq_some, Option.map_eq_some_iff] at e
    obtain ⟨_, x, hx, _⟩ := e
    exact (List.getElem?_eq_some_iff.mp hx).1

theorem spread_still {c : Config} {s : State} (h : still c s [.headSpreads] = true) :
    ¬ (model c).Enabled (· = .headSpreads) s := by
  rintro ⟨a, t, rfl, e, moved⟩
  exact moved (still_step h (List.mem_singleton.mpr rfl) e)

section
variable {c : Config} {b : (model c).Behavior} {k : Nat} {s : State}
  (stays : ∀ i, k ≤ i → b.state i = s)
include stays

theorem producerRuns_of_still (h : still c s (producerSteps s) = true) : ProducerRuns c b :=
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ producer_still h).1

theorem consumerRuns_of_still (h : still c s (consumerSteps c s) = true) : ConsumerRuns c b :=
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ consumer_still h).1

theorem storesSpread_of_still (h : still c s [.headSpreads] = true) : StoresSpread c b :=
  (b.fair_of_disabled (k := k) fun i hi => stays i hi ▸ spread_still h).1

theorem not_pollsEnd (h : s.producer ≠ .waiting) : ¬ PollsEnd c b := fun p =>
  let ⟨j, hj, e⟩ := p k; h (stays j hj ▸ e)

theorem not_delivered (h : s.delivered.length < s.accepted) : ¬ Delivered c b := fun d => by
  obtain ⟨j, hj, e⟩ := d k s.delivered.length (by rw [stays k (Nat.le_refl k)]; exact h)
  rw [stays j hj] at e
  exact Nat.lt_irrefl _ e
end

theorem script_stays {c : Config} {mode : Bool} (actions : List Action) (i : Nat)
    (hi : actions.length ≤ i) :
    (script c mode actions).state i = (script c mode actions).state actions.length :=
  (model c).scheduled_stays _ actions i hi

/-- One event from `push` to its handling, with a consumer on the eventfd. All fairness
assumptions hold, so the premises of the liveness theorems hold together. -/
theorem fair_execution : ∃ b : (model small).Behavior, (b.state 0).onEventfd = true ∧
    ProducerRuns small b ∧ ConsumerRuns small b ∧ StoresSpread small b ∧
      ∃ i, (b.state i).delivered = [some 0] := by
  have stays := script_stays (c := small) (mode := true) (push 0 ++ [.loadHead 0, .endPoll, .notify,
    .wake, .loadHead 1, .copySlot 0, .storeTail, .handle, .loadHead 1])
  exact ⟨_, rfl, producerRuns_of_still stays (by decide +kernel),
    consumerRuns_of_still stays (by decide +kernel), storesSpread_of_still stays (by decide +kernel),
    _, by rw [stays _ (Nat.le_refl _)]; decide +kernel⟩

/-- If `push` waited for room in a full ring, a stopped consumer would stop the producer. -/
theorem blocking_push_stops_producer :
    ∃ b : (model { small with dropWhenFull := false }).Behavior, ProducerRuns _ b ∧ ¬ PollsEnd _ b := by
  have stays := script_stays (c := { small with dropWhenFull := false }) (mode := true)
    (push 0 ++ push 0 ++ [.endPoll, .notify, .offer])
  exact ⟨_, producerRuns_of_still stays (by decide +kernel), not_pollsEnd stays (by decide +kernel)⟩

/-- So would a blocking eventfd whose counter is full. -/
theorem blocking_eventfd_stops_producer :
    ∃ b : (model { small with eventfdNonblock := false }).Behavior,
      ProducerRuns _ b ∧ ¬ PollsEnd _ b := by
  have stays := script_stays (c := { small with eventfdNonblock := false }) (mode := true)
    (push 0 ++ [.endPoll, .notify] ++ push 0 ++ [.endPoll])
  exact ⟨_, producerRuns_of_still stays (by decide +kernel), not_pollsEnd stays (by decide +kernel)⟩

/-- `deliveryByNotification` needs `ProducerRuns`: a producer that stops before the notification
leaves the consumer asleep. -/
theorem producerRuns_needed : ∃ b : (model small).Behavior, (b.state 0).onEventfd = true ∧
    ConsumerRuns small b ∧ StoresSpread small b ∧ ¬ Delivered small b := by
  have stays := script_stays (c := small) (mode := true) (push 0 ++ [.loadHead 0, .headSpreads])
  exact ⟨_, rfl, consumerRuns_of_still stays (by decide +kernel),
    storesSpread_of_still stays (by decide +kernel), not_delivered stays (by decide +kernel)⟩

/-- Both need `ConsumerRuns`. -/
theorem consumerRuns_needed (mode : Bool) : ∃ b : (model small).Behavior,
    (b.state 0).onEventfd = mode ∧ ProducerRuns small b ∧ StoresSpread small b ∧
      ¬ Delivered small b := by
  have stays := script_stays (c := small) (mode := mode) (push 0 ++ [.endPoll, .notify, .headSpreads])
  exact ⟨_, rfl, producerRuns_of_still stays (by cases mode <;> decide +kernel),
    storesSpread_of_still stays (by cases mode <;> decide +kernel),
    not_delivered stays (by cases mode <;> decide +kernel)⟩

/-- Without the memory order of the eventfd an event waits for ever, although stores
spread in the end. -/
theorem unordered_eventfd_never_delivers : ∃ b : (model unorderedEventfd.config).Behavior,
    ProducerRuns _ b ∧ ConsumerRuns _ b ∧ StoresSpread _ b ∧ ¬ Delivered _ b := by
  have stays := script_stays (c := unorderedEventfd.config) (mode := true)
    (push 0 ++ [.endPoll, .notify, .loadHead 0, .wake, .loadHead 0, .headSpreads])
  exact ⟨_, producerRuns_of_still stays (by decide +kernel),
    consumerRuns_of_still stays (by decide +kernel), storesSpread_of_still stays (by decide +kernel),
    not_delivered stays (by decide +kernel)⟩

/-- The same if the eventfd is written before the events that it announces. -/
theorem notify_first_never_delivers : ∃ b : (model notifyFirst.config).Behavior,
    ProducerRuns _ b ∧ ConsumerRuns _ b ∧ StoresSpread _ b ∧ ¬ Delivered _ b := by
  have stays := script_stays (c := notifyFirst.config) (mode := true)
    [.offer, .notify, .loadTail 0, .loadHead 0, .wake, .loadHead 0, .writeSlot, .storeHead, .endPoll,
     .headSpreads]
  exact ⟨_, producerRuns_of_still stays (by decide +kernel),
    consumerRuns_of_still stays (by decide +kernel), storesSpread_of_still stays (by decide +kernel),
    not_delivered stays (by decide +kernel)⟩

/-- `deliveryByTimer` needs `StoresSpread`: a consumer on a timer could look for ever and never see
the event. -/
theorem storesSpread_needed : ∃ b : (model small).Behavior, (b.state 0).onEventfd = false ∧
    ProducerRuns small b ∧ ConsumerRuns small b ∧ ¬ Delivered small b := by
  let start : List Action := push 0 ++ [.endPoll, .notify]
  let schedule : Nat → Option Action := fun i =>
    if i < 6 then start[i]? else if i % 2 = 0 then some (.loadHead 0) else some .timer
  let b : (model small).Behavior := .ofSchedule (s := initial small 0 false) ⟨0, false, rfl⟩ schedule
  let looking := b.state 6
  let asleep := b.state 7
  have step : ∀ i, b.state (i + 1) = ((schedule i).bind (next small (b.state i))).getD (b.state i) :=
    fun _ => rfl
  have round : ∀ k, b.state (6 + 2 * k) = looking ∧ b.state (6 + 2 * k + 1) = asleep := by
    have look : ∀ k, b.state (6 + 2 * k) = looking → b.state (6 + 2 * k + 1) = asleep := by
      intro k h
      have : schedule (6 + 2 * k) = some (.loadHead 0) := by
        simp only [schedule]; rw [ite_eq_right (by omega), ite_eq_left (by omega)]
      rw [step, this, h]; decide +kernel
    intro k
    induction k with
    | zero => exact ⟨rfl, look 0 rfl⟩
    | succ k ih =>
      have : schedule (6 + 2 * k + 1) = some .timer := by
        simp only [schedule]; rw [ite_eq_right (by omega), ite_eq_right (by omega)]
      have h : b.state (6 + 2 * (k + 1)) = looking := by
        rw [show 6 + 2 * (k + 1) = 6 + 2 * k + 1 + 1 by omega, step, this, ih.2]; decide +kernel
      exact ⟨h, look _ h⟩
  refine ⟨b, rfl, fun i => ⟨6 + 2 * i, by omega, .inl ?_⟩, fun i => ⟨6 + 2 * i, by omega, .inr ?_⟩, ?_⟩
  · rw [(round i).1]; exact producer_still (by decide +kernel)
  · refine ⟨.loadHead 0, trivial, ?_⟩
    rw [(round i).1, (round i).2]; decide +kernel
  · intro d
    obtain ⟨j, hj, e⟩ := d 6 0 (by decide +kernel)
    have h := round ((j - 6) / 2)
    have : j = 6 + 2 * ((j - 6) / 2) ∨ j = 6 + 2 * ((j - 6) / 2) + 1 := by omega
    rcases this with q | q <;> rw [q] at e
    · rw [h.1] at e; revert e; decide +kernel
    · rw [h.2] at e; revert e; decide +kernel

end Verification.EventRing
