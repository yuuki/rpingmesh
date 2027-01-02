import Verification.Lts

/-!
# Model: the life cycle of a probe in the prober

From the registration of a probe, through the send completion and the two ACKs,
to its one result. The model states the contract of docs/architecture.md
("6-timestamp protocol") and docs/design-notes.md. It is not extracted from the
code: `Replay.lean` compares recorded executions of internal/agent/prober.go
with it.

A step is what the prober does while it holds the lock of its pending table
(`pendingMu`). Where `atomicEmit` is false, as in the code, the emission of a
result is a step of its own. The environment is nondeterministic: an ACK may
arrive in any order, before the send call has returned, more than once, after
the probe was finalized, or never.

Nothing is bounded here: the number of probes `n`, the number of ACK pairs, the
stale timeout and all timestamps are parameters.
-/

namespace Verification.ProbeLifecycle

/-! ## Parameters -/

/-- The structure of the prober and its mechanisms. -/
structure Config where
  /-- A pending probe is stale when its age is greater than this. -/
  timeout : Nat
  /-- The responder answers one probe with at most this many ACK pairs: more
  than one when the network duplicated the probe itself. -/
  pairs : Nat
  /-- The ACK pairs that a pending probe can hold; the ACKs of others are dropped. -/
  keptPairs : Nat := 2
  /-- Sends and sweeps run on one goroutine, so they never overlap. -/
  serialLoop : Bool := false
  /-- A finalized probe makes room for a new one. -/
  recycle : Bool := false
  /-- A result is emitted in the step that finalizes the probe. -/
  atomicEmit : Bool := true
  /- The mechanisms of the contract. `Config.Contract` demands each of them;
  `Counterexamples.lean` shows what goes wrong without it. -/
  /-- The entry exists before the send starts. -/
  registerBeforeSend : Bool := true
  /-- Two ACKs without T1 and T2 are not complete. -/
  requireSend : Bool := true
  /-- ACKs of another responder are dropped. -/
  checkSource : Bool := true
  /-- So are events that are no ACK of the probe. -/
  checkEvent : Bool := true
  /-- ACKs with different T3 are not combined. -/
  matchPairs : Bool := true
  /-- A copy of an ACK changes nothing. -/
  firstCopyWins : Bool := true
  /-- A result removes the pending entry. -/
  removeOnFinalize : Bool := true
  /-- A failed send reports only a pending probe. -/
  sendErrorNeedsEntry : Bool := true
  deriving Repr, DecidableEq

/-- The six timestamps. 0 is "missing", as in the protocol. -/
structure Timestamps where
  t1 : Nat := 0
  t2 : Nat := 0
  t3 : Nat := 0
  t4 : Nat := 0
  t5 : Nat := 0
  t6 : Nat := 0
  deriving Repr, DecidableEq, Hashable, Inhabited

/-- The two ACKs of a pair. -/
inductive Ack where
  | first
  | second
  deriving Repr, DecidableEq, Hashable

/-- What an ACK adds to a measurement: T3 and T4 as it carries them, and the time
at which the prober receives it (T5 or T6). The first ACK carries no T4. -/
structure AckData where
  t3 : Nat
  t4 : Nat
  received : Nat
  deriving Repr, DecidableEq, Hashable

/-- The timestamps of the run, which the prober does not choose: those of the
send completion of each probe, and those of the first copy of each ACK of each
pair. The proofs hold for every such choice, so also for the real one. -/
structure Env where
  t1 : Nat → Nat
  t2 : Nat → Nat
  ack : Nat → Nat → Ack → AckData

/-! ## State -/

/-- The ACKs of one pair that a pending probe has collected. -/
structure AckPair where
  t3 : Nat := 0
  t4 : Nat := 0
  t5 : Nat := 0
  t6 : Nat := 0
  first : Bool := false
  second : Bool := false
  deriving Repr, DecidableEq, Hashable, Inhabited

/-- What a pending probe has collected: the pairs in the order in which they
answered. -/
structure Entry where
  t1 : Nat := 0
  t2 : Nat := 0
  sent : Bool := false
  pairs : List AckPair := []
  deriving Repr, DecidableEq, Hashable, Inhabited

inductive Outcome where
  | success
  | timeout
  | sendError
  deriving Repr, DecidableEq, Hashable

structure Result where
  outcome : Outcome
  ts : Timestamps
  deriving Repr, DecidableEq, Hashable

/-- One probe. -/
structure Probe where
  /-- It was registered. -/
  started : Bool := false
  /-- The send call has not returned yet. -/
  sending : Bool := false
  /-- It is in the pending table, with this entry. -/
  pending : Bool := false
  entry : Entry := {}
  /-- Finalized, but not emitted yet. -/
  emitting : List Result := []
  /-- Every result ever emitted. -/
  results : List Result := []
  /-- The time since the registration. It saturates just after the timeout, and
  stops at the result. -/
  age : Nat := 0
  /- History, which no step of the prober reads: the genuine inputs that arrived
  before the result. -/
  sendArrived : Bool := false
  firstArrived : List Nat := []
  secondArrived : List Nat := []
  deriving Repr, DecidableEq, Hashable, Inhabited

structure State (n : Nat) where
  probes : Vector Probe n
  deriving DecidableEq

def State.get {n : Nat} (s : State n) (p : Fin n) : Probe := s.probes[p.val]
def State.set {n : Nat} (s : State n) (p : Fin n) (x : Probe) : State n :=
  ⟨s.probes.set p.val x⟩
def State.map {n : Nat} (s : State n) (f : Probe → Probe) : State n := ⟨s.probes.map f⟩

/-! ## The prober -/

/-- Both ACKs of the pair are there. -/
def AckPair.complete (q : AckPair) : Bool := q.first && q.second

/-- Record what one ACK supplies; a copy changes nothing. -/
def AckPair.add (c : Config) (q : AckPair) : Ack → AckData → AckPair
  | .first, d =>
    if c.firstCopyWins && q.first then q
    else { q with t3 := d.t3, t5 := d.received, first := true }
  | .second, d =>
    if c.firstCopyWins && q.second then q
    else { q with t3 := if q.first then q.t3 else d.t3, t4 := d.t4, t6 := d.received,
                  second := true }

/-- An ACK goes to the pair with its T3, or else to a new one, or is dropped if
there is no room for one (`room` more pairs fit). -/
def addAck (c : Config) (ack : Ack) (d : AckData) : (room : Nat) → List AckPair → List AckPair
  | 0, _ => []
  | _ + 1, [] => [({} : AckPair).add c ack d]
  | room + 1, q :: rest =>
    if q.t3 = d.t3 || !c.matchPairs then q.add c ack d :: rest
    else q :: addAck c ack d room rest

def Entry.complete (c : Config) (e : Entry) : Bool :=
  (!c.requireSend || e.sent) && e.pairs.any (·.complete)

/-- The pair that a result shows: of the complete pairs the one that answered
first; when there is none, the one that answered first. -/
def reportedPair (pairs : List AckPair) : AckPair :=
  (pairs.find? (·.complete)).getD (pairs.head?.getD {})

/-- What a result shows of an entry. -/
def Entry.reported (e : Entry) : Timestamps :=
  let q := reportedPair e.pairs
  { t1 := e.t1, t2 := e.t2, t3 := q.t3, t4 := q.t4, t5 := q.t5, t6 := q.t6 }

/-- Every result of a probe, emitted or not. -/
def Probe.allResults (x : Probe) : List Result := x.results ++ x.emitting

/-- Decide the result and drop the entry, in one step. -/
def Probe.finalize (c : Config) (x : Probe) (r : Result) : Probe :=
  let x := if c.atomicEmit then { x with results := x.results ++ [r] }
           else { x with emitting := x.emitting ++ [r] }
  if c.removeOnFinalize then { x with pending := false, entry := {} } else x

/-- Store the entry that an input has changed; the last missing input completes
the probe. An input without an entry is dropped. -/
def Probe.update (c : Config) (x : Probe) (f : Entry → Entry) : Probe :=
  if x.pending then
    let x := { x with entry := f x.entry }
    if x.entry.complete c then x.finalize c ⟨.success, x.entry.reported⟩ else x
  else x

/-! ## History -/

/-- Insert into a sorted list without duplicates: the list stands for a set. -/
def insertPair (q : Nat) : List Nat → List Nat
  | [] => [q]
  | r :: rest => if q < r then q :: r :: rest else if q = r then r :: rest else r :: insertPair q rest

def Probe.arrived (x : Probe) : Ack → List Nat
  | .first => x.firstArrived
  | .second => x.secondArrived

/-- The send completion reached the prober. -/
def Probe.noteSend (x : Probe) : Probe :=
  if x.allResults.isEmpty then { x with sendArrived := true } else x

/-- A genuine ACK reached the prober. -/
def Probe.noteAck (x : Probe) (pair : Nat) (ack : Ack) : Probe :=
  if x.allResults.isEmpty then
    match ack with
    | .first => { x with firstArrived := insertPair pair x.firstArrived }
    | .second => { x with secondArrived := insertPair pair x.secondArrived }
  else x

/-! ## Steps -/

/-- Why an event that names a probe's sequence number (or nearly so) must have no
effect on the probe. -/
inductive Defect where
  | wrongGid
  | wrongQpn
  | badStatus
  | unknownAckType
  | notAnAck
  | oldEpoch
  deriving Repr, DecidableEq

inductive Action (n : Nat) where
  /-- Register the probe, then start the blocking send. -/
  | startProbe (p : Fin n)
  /-- A target with a malformed address: there is no probe and no result. -/
  | rejectTarget
  /-- The send call returns T1 and T2. -/
  | sendOk (p : Fin n)
  /-- The send call returns an error. The packet may be on the wire all the same,
  so ACKs can follow (and precede) it. -/
  | sendFail (p : Fin n)
  /-- One of the probe's own ACKs is processed. The same again is a copy of it,
  which is received at another time, `copyReceived`; it can come after the result. -/
  | ackArrives (p : Fin n) (pair : Nat) (ack : Ack) (copyReceived : Nat)
  /-- An event is processed that is not an ACK of the probe. It may carry any data. -/
  | strayEvent (p : Fin n) (ack : Ack) (defect : Defect) (data : AckData)
  /-- Time passes. -/
  | tick (d : Nat)
  /-- Every stale pending probe is reported as timed out, with the timestamps it
  has collected. -/
  | sweep
  /-- The goroutine that finalized the probe emits the result. -/
  | emit (p : Fin n)
  /-- A new probe takes the place of a finalized one. It has a new sequence
  number, so ACKs of the old probe are unknown from now on. -/
  | recycle (p : Fin n)
  deriving Repr, DecidableEq

def Probe.start (c : Config) (x : Probe) : Probe :=
  { x with started := true, sending := true, pending := x.pending || c.registerBeforeSend }

def Probe.sendOk (c : Config) (t1 t2 : Nat) (x : Probe) : Probe :=
  ({ x with sending := false, pending := x.pending || !c.registerBeforeSend } : Probe).noteSend.update c
    fun e => { e with t1 := t1, t2 := t2, sent := true }

def Probe.sendFail (c : Config) (x : Probe) : Probe :=
  let x := { x with sending := false }
  if c.sendErrorNeedsEntry && !x.pending then x else x.finalize c ⟨.sendError, {}⟩

def Probe.takeAck (c : Config) (ack : Ack) (d : AckData) (x : Probe) : Probe :=
  x.update c fun e => { e with pairs := addAck c ack d c.keptPairs e.pairs }

def Probe.ackArrives (c : Config) (pair : Nat) (ack : Ack) (d : AckData) (copyReceived : Nat)
    (x : Probe) : Probe :=
  (x.noteAck pair ack).takeAck c ack
    (if pair ∈ x.arrived ack then { d with received := copyReceived } else d)

def Config.drops (c : Config) : Defect → Bool
  | .wrongGid | .wrongQpn => c.checkSource
  | _ => c.checkEvent

def Probe.tick (c : Config) (d : Nat) (x : Probe) : Probe :=
  if x.pending then { x with age := min (x.age + d) (c.timeout + 1) } else x

def Probe.stale (c : Config) (x : Probe) : Bool := x.pending && decide (c.timeout < x.age)

def Probe.sweep (c : Config) (x : Probe) : Probe :=
  if x.stale c then x.finalize c ⟨.timeout, x.entry.reported⟩ else x

def Probe.emit (x : Probe) : Probe :=
  { x with results := x.results ++ x.emitting.take 1, emitting := x.emitting.drop 1 }

def Probe.recycle (x : Probe) : Probe :=
  { x with started := false, results := [], age := 0,
           sendArrived := false, firstArrived := [], secondArrived := [] }

/-- The loop that sends and sweeps is free to take its next step. -/
def State.loopIdle {n : Nat} (c : Config) (s : State n) : Bool :=
  !c.serialLoop || s.probes.all (!·.sending)

/-- What an action does, or `none` if it is not enabled. -/
def next {n : Nat} (c : Config) (env : Env) (s : State n) : Action n → Option (State n)
  | .startProbe p =>
    if !(s.get p).started && s.loopIdle c then some (s.set p ((s.get p).start c)) else none
  | .rejectTarget => if s.loopIdle c then some s else none
  | .sendOk p =>
    if (s.get p).sending then some (s.set p ((s.get p).sendOk c (env.t1 p) (env.t2 p))) else none
  | .sendFail p => if (s.get p).sending then some (s.set p ((s.get p).sendFail c)) else none
  | .ackArrives p pair ack copyReceived =>
    if (s.get p).started && decide (pair < c.pairs) then
      some (s.set p ((s.get p).ackArrives c pair ack (env.ack p pair ack) copyReceived))
    else none
  | .strayEvent p ack defect data =>
    if (s.get p).started then
      some (if c.drops defect then s else s.set p ((s.get p).takeAck c ack data))
    else none
  | .tick d => if 0 < d then some (s.map (·.tick c d)) else none
  | .sweep => if s.loopIdle c then some (s.map (·.sweep c)) else none
  | .emit p => if !(s.get p).emitting.isEmpty then some (s.set p (s.get p).emit) else none
  | .recycle p =>
    let x := s.get p
    if c.recycle && !x.results.isEmpty && x.emitting.isEmpty && !x.sending then
      some (s.set p x.recycle)
    else none

def initial (n : Nat) : State n := ⟨.replicate n {}⟩

/-- The life cycle of `n` probes. -/
abbrev model (n : Nat) (c : Config) (env : Env) : Lts where
  State := State n
  Action := Action n
  init s := s = initial n
  next := next c env

end Verification.ProbeLifecycle
