import Verification.ProbeLifecycle.Model

/-!
# What the probe life cycle has to satisfy

Definitions only. The theorems are in `Theorems.lean` and `Liveness.lean`; the
explorer evaluates the same definitions on finite instances.

The properties are about every result from the moment it is decided, also when
it is not emitted yet. Except where noted, each property is about one probe and has to hold
for all of them. `x` is a probe and `p` its number, which selects its timestamps
in `env`.
-/

namespace Verification.ProbeLifecycle

/-! ## Vocabulary -/

/-- The only measurement that probe `p` can yield from one ACK pair: T5 and T6 are
the receive times of the first copy of each ACK. It mentions no order of arrival. -/
def measurement (env : Env) (p q : Nat) : Timestamps :=
  { t1 := env.t1 p, t2 := env.t2 p
    t3 := (env.ack p q .first).t3, t4 := (env.ack p q .second).t4
    t5 := (env.ack p q .first).received, t6 := (env.ack p q .second).received }

def Timestamps.allPresent (t : Timestamps) : Prop :=
  t.t1 ≠ 0 ∧ t.t2 ≠ 0 ∧ t.t3 ≠ 0 ∧ t.t4 ≠ 0 ∧ t.t5 ≠ 0 ∧ t.t6 ≠ 0

/-- The send completion, a first ACK and a second ACK arrived, perhaps of
different pairs. -/
def Probe.allArrived (x : Probe) : Prop :=
  x.sendArrived = true ∧ x.firstArrived ≠ [] ∧ x.secondArrived ≠ []

/-- Both ACKs of one pair arrived. -/
def Probe.pairArrived (x : Probe) : Prop := ∃ q ∈ x.firstArrived, q ∈ x.secondArrived

/-- An ACK of pair `q` arrived. -/
def Probe.answered (x : Probe) (q : Nat) : Prop := q ∈ x.firstArrived ∨ q ∈ x.secondArrived

def Probe.hasOutcome (x : Probe) (o : Outcome) : Prop := ∃ r ∈ x.allResults, r.outcome = o

/-- The timestamps that the inputs which arrived supply, as far as they are of
pair `q`. -/
def supplied (env : Env) (p : Nat) (x : Probe) (q : Nat) : Timestamps :=
  let m := measurement env p q
  { t1 := if x.sendArrived then m.t1 else 0
    t2 := if x.sendArrived then m.t2 else 0
    t3 := if q ∈ x.firstArrived ∨ q ∈ x.secondArrived then m.t3 else 0
    t4 := if q ∈ x.secondArrived then m.t4 else 0
    t5 := if q ∈ x.firstArrived then m.t5 else 0
    t6 := if q ∈ x.secondArrived then m.t6 else 0 }

/-- `t` is what arrived of one pair; of a pair without an ACK only if there was
no ACK at all. -/
def exact (c : Config) (env : Env) (p : Nat) (x : Probe) (t : Timestamps) : Prop :=
  ∃ q ∈ List.range c.pairs, t = supplied env p x q ∧
    ((x.firstArrived = [] ∧ x.secondArrived = []) ∨ x.answered q)

/-- What the entry has to hold of pair `q`. -/
def suppliedPair (env : Env) (p : Nat) (x : Probe) (q : Nat) : AckPair :=
  let t := supplied env p x q
  { t3 := t.t3, t4 := t.t4, t5 := t.t5, t6 := t.t6
    first := decide (q ∈ x.firstArrived), second := decide (q ∈ x.secondArrived) }

/-- The entry holds every pair of which an ACK arrived, and no other. -/
def Probe.holdsAll (c : Config) (env : Env) (p : Nat) (x : Probe) : Prop :=
  (∀ q ∈ List.range c.pairs, x.answered q → suppliedPair env p x q ∈ x.entry.pairs) ∧
  (∀ k ∈ x.entry.pairs, ∃ q ∈ List.range c.pairs, x.answered q ∧ k = suppliedPair env p x q) ∧
  x.entry.pairs.Nodup

/-! ## Safety -/

/-- A probe gets at most one result. -/
def AtMostOnceResult (x : Probe) : Prop := x.allResults.length ≤ 1

/-- A success has all six timestamps, and the send completion and both ACKs did
reach the prober. -/
def CompleteBeforeSuccess (x : Probe) : Prop :=
  ∀ r ∈ x.allResults, r.outcome = .success → r.ts.allPresent ∧ x.allArrived

/-- A probe never has both a success and a failure. -/
def NoConflictingResults (x : Probe) : Prop :=
  ¬ (x.hasOutcome .success ∧ (x.hasOutcome .timeout ∨ x.hasOutcome .sendError))

/-- A probe with a result is not in the pending table. -/
def NoPendingAfterFinalization (x : Probe) : Prop := x.allResults ≠ [] → x.pending = false

/-- The timestamps of a success come from one ACK pair. -/
def SinglePairSuccess (c : Config) (env : Env) (p : Nat) (x : Probe) : Prop :=
  ∀ r ∈ x.allResults, r.outcome = .success →
    ∃ q ∈ List.range c.pairs, r.ts = measurement env p q

/-- The result does not depend on the order in which the inputs arrived: a
success shows a value that mentions no order, and once all three inputs have
arrived, in whatever order, the result is that success, at once. It needs a
responder that answers once. -/
def AckOrderIndependence (c : Config) (env : Env) (p : Nat) (x : Probe) : Prop :=
  SinglePairSuccess c env p x ∧ (x.allArrived → x.hasOutcome .success)

/-- Once T1, T2 and both ACKs of one pair have arrived, the result is a success,
at once, whatever arrived or was lost of another pair. -/
def CompletePairSucceeds (x : Probe) : Prop :=
  x.sendArrived = true → x.pairArrived → x.hasOutcome .success

/-- No probe vanishes: a registered probe is pending or has a result. -/
def NoLostProbe (x : Probe) : Prop := x.started = true → x.pending = true ∨ x.allResults ≠ []

/-- A send error is reported only for a send that did not succeed. -/
def SendErrorJustified (x : Probe) : Prop :=
  ∀ r ∈ x.allResults, r.outcome = .sendError → x.sending = false ∧ x.sendArrived = false

/-- A timeout is reported only for a stale probe that lacks an input, and a send
error only for a send that did not succeed. It needs a responder that answers once. -/
def FailuresAreJustified (c : Config) (x : Probe) : Prop :=
  (∀ r ∈ x.allResults, r.outcome = .timeout → c.timeout < x.age ∧ ¬ x.allArrived) ∧
  SendErrorJustified x

/-- The same for a responder that may answer more than once: one ACK of each of
two pairs is no measurement, so a timeout only says that no pair was complete. -/
def FailuresLackAPair (c : Config) (x : Probe) : Prop :=
  (∀ r ∈ x.allResults, r.outcome = .timeout →
    c.timeout < x.age ∧ ¬ (x.sendArrived = true ∧ x.pairArrived)) ∧
  SendErrorJustified x

/-- A pending probe holds exactly the timestamps of the inputs that arrived, apart
by ACK pair, and a success and a timeout exactly those of one pair: none is lost,
forged, or taken from a later copy, another pair or another probe. A send error
holds none. -/
def ExactTimestamps (c : Config) (env : Env) (p : Nat) (x : Probe) : Prop :=
  (if x.pending then exact c env p x x.entry.reported ∧ x.holdsAll c env p else x.entry = {}) ∧
  ∀ r ∈ x.allResults, if r.outcome = .sendError then r.ts = {} else exact c env p x r.ts

/-- Not part of the contract; it holds only with `serialLoop`. -/
def SendingIsPending (x : Probe) : Prop := x.sending = true → x.pending = true

/-! ## Assumptions about the environment -/

/-- Both ACKs of a pair carry the same T3. -/
def Env.SharesT3 (n : Nat) (c : Config) (env : Env) : Prop :=
  ∀ p < n, ∀ q < c.pairs, (env.ack p q .first).t3 = (env.ack p q .second).t3

/-- The ACKs of different pairs carry different T3. -/
def Env.DistinctT3 (n : Nat) (c : Config) (env : Env) : Prop :=
  ∀ p < n, ∀ q < c.pairs, ∀ r < c.pairs, (env.ack p q .first).t3 = (env.ack p r .first).t3 → q = r

/-- No timestamp of a genuine input is zero. -/
def Env.NonZero (n : Nat) (c : Config) (env : Env) : Prop :=
  ∀ p < n, ∀ q < c.pairs, (measurement env p q).allPresent

/-- The mechanisms of the contract are all there. -/
structure Config.Contract (c : Config) : Prop where
  registerBeforeSend : c.registerBeforeSend = true
  requireSend : c.requireSend = true
  checkSource : c.checkSource = true
  checkEvent : c.checkEvent = true
  matchPairs : c.matchPairs = true
  firstCopyWins : c.firstCopyWins = true
  removeOnFinalize : c.removeOnFinalize = true
  sendErrorNeedsEntry : c.sendErrorNeedsEntry = true
  /-- The responder may answer, and a pending probe has room for an answer. -/
  pairs : 0 < c.pairs
  keptPairs : 0 < c.keptPairs

/-! ## Liveness -/

section Liveness

variable {n : Nat} {c : Config} {env : Env}

/-- A send call returns. -/
def SendsReturn (b : (model n c env).Behavior) : Prop :=
  ∀ p : Fin n, b.WeakFair fun a => a = .sendOk p ∨ a = .sendFail p

/-- A result that was decided is emitted. -/
def ResultsEmitted (b : (model n c env).Behavior) : Prop :=
  ∀ p : Fin n, b.WeakFair (· = .emit p)

/-- Time passes. -/
def TimePasses (b : (model n c env).Behavior) : Prop := b.WeakFair fun a => ∃ d, a = .tick d

/-- The loop comes to the sweep again and again, however many sends it makes in
between. -/
def SweepRecurs (b : (model n c env).Behavior) : Prop := b.StrongFair (· = .sweep)

/-- Every registered probe gets a result, and it is emitted. -/
def Finalized (b : (model n c env).Behavior) : Prop :=
  ∀ (p : Fin n) (i : Nat), ((b.state i).get p).started = true →
    ∃ j, i ≤ j ∧ ((b.state j).get p).results ≠ []

end Liveness

end Verification.ProbeLifecycle
