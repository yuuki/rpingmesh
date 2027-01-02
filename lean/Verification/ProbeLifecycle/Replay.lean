import Std.Data.HashMap
import Verification.ProbeLifecycle.Theorems

/-!
# Replay of recorded executions of the prober

A trace holds the steps of a real `Prober`, in the order in which they took effect,
each with its raw input and the pending entry after it
(internal/agent/prober_trace_test.go). The replay turns each step into an action of
the model, takes it with the `next` of the proofs, and compares what the code did
with what the model does. It decides itself whether an ACK is genuine: what the
code made of it is not in the trace.

What is checked at each step: the action is enabled; the entry in the pending table
is, in every field, that of the model, or both have none; a sweep expires the
probes that the model expires, and leaves as many; each emitted result
has the outcome and the timestamps that the model decided.

An accepted trace ends in a reachable state of the model (`Explained`), so the
theorems hold for it. That says nothing about executions that were not recorded.
-/

namespace Verification.ProbeLifecycle.Replay

/-! ## Traces -/

/-- A completion event as the prober gets it, and the receive time it uses (T5 or T6). -/
structure Completion where
  seq : Nat
  isSend : Bool
  isAck : Bool
  status : Int
  ackType : Nat
  gid : String
  qpn : Nat
  t3 : Nat
  t4 : Nat
  received : Nat

inductive Step where
  | register (seq at_ : Nat) (gid : String) (qpn : Nat) (entry : Option Entry)
  | sendOk (seq t1 t2 : Nat) (entry : Option Entry)
  | sendFailed (seq : Nat) (entry : Option Entry)
  | completion (e : Completion) (entry : Option Entry)
  | sweep (at_ : Nat) (expired : List Nat) (pending : Nat)
  | emit (seq : Nat) (result : Result)

/-! ## What the replay expects of the code

From docs/architecture.md, not from the trace: the code could have them wrong. -/

/-- A pending probe is stale after 30 s. -/
def staleAfterNs : Nat := 30000000000

/-- The ACKs of a probe and of one duplicate of it are kept. -/
def keptPairs : Nat := 2

/-- The code emits a result after it has released the lock. The tests also run sends
and sweeps in parallel, which the probe loop does not, so `serialLoop` is false. -/
def config (pairs : Nat) : Config :=
  { timeout := staleAfterNs, pairs := max 1 pairs, keptPairs := keptPairs, atomicEmit := false }

theorem config_contract (pairs : Nat) : (config pairs).Contract := by
  constructor <;> simp only [config, keptPairs] <;> omega

/-! ## Facts of a trace

Gathered before the replay: which probe a sequence number names, and the
timestamps that the environment chose (`Env`). -/

structure Target where
  gid : String
  qpn : Nat

/-- What an event is, by its raw fields only. -/
inductive Input where
  | genuine (p : Nat) (ack : Ack) (data : AckData)
  | stray (p : Nat) (ack : Ack) (defect : Defect) (data : AckData)
  /-- It names no probe of the trace, not even nearly. -/
  | unknown

structure Facts where
  targets : Array Target := #[]
  bySeq : Std.HashMap Nat Nat := {}
  /-- By the low half of the sequence number, without the epoch of the process. -/
  byCounter : Std.HashMap Nat Nat := {}
  sends : Std.HashMap Nat (Nat × Nat) := {}
  /-- T3 of the ACK pairs of a probe, in the order in which they answered. -/
  pairs : Std.HashMap Nat (Array Nat) := {}
  /-- The first copy of each genuine ACK, by probe, pair and ACK. -/
  acks : Std.HashMap (Nat × Nat × Ack) AckData := {}

def Facts.classify (f : Facts) (e : Completion) : Input :=
  let ack := if e.ackType = 2 then Ack.second else .first
  let data : AckData := { t3 := e.t3, t4 := if e.ackType = 2 then e.t4 else 0, received := e.received }
  match f.bySeq[e.seq]?, f.byCounter[e.seq % 2 ^ 32]? with
  | none, none => .unknown
  | none, some p => .stray p ack .oldEpoch data
  | some p, _ =>
    let target := f.targets.getD p ⟨"", 0⟩
    if e.isSend || !e.isAck then .stray p ack .notAnAck data
    else if e.status ≠ 0 then .stray p ack .badStatus data
    else if e.ackType ≠ 1 ∧ e.ackType ≠ 2 then .stray p ack .unknownAckType data
    else if e.gid ≠ target.gid then .stray p ack .wrongGid data
    else if e.qpn ≠ target.qpn then .stray p ack .wrongQpn data
    else .genuine p ack data

def Facts.pairOf (f : Facts) (p t3 : Nat) : Option Nat := (f.pairs.getD p #[]).findIdx? (· == t3)

def Facts.add (f : Facts) : Step → Except String Facts
  | .register seq _ gid qpn _ => do
    if f.bySeq.contains seq then throw s!"the sequence number {seq} is used twice"
    let p := f.targets.size
    return { f with targets := f.targets.push ⟨gid, qpn⟩, bySeq := f.bySeq.insert seq p,
                    byCounter := f.byCounter.insert (seq % 2 ^ 32) p }
  | .sendOk seq t1 t2 _ => return { f with sends := f.sends.insertIfNew (f.bySeq.getD seq 0) (t1, t2) }
  | .completion e _ => do
    let .genuine p ack data := f.classify e | return f
    let known := f.pairs.getD p #[]
    let f := if known.contains e.t3 then f else { f with pairs := f.pairs.insert p (known.push e.t3) }
    let some q := f.pairOf p e.t3 | return f
    match f.acks[(p, q, ack)]? with
    | none => return { f with acks := f.acks.insert (p, q, ack) data }
    | some first =>
      if first.t4 ≠ data.t4 then throw s!"two copies of one ACK of probe {e.seq} differ: T4 is {first.t4} and {data.t4}"
      return f
  | _ => return f

def Facts.pairCount (f : Facts) : Nat := f.pairs.fold (fun n _ known => max n known.size) 0

/-- The environment of the trace. An ACK that never came has a T3 that no other has. -/
def Facts.env (f : Facts) : Env where
  t1 p := (f.sends.getD p (1, 1)).1
  t2 p := (f.sends.getD p (1, 1)).2
  ack p q a :=
    let known := f.pairs.getD p #[]
    let t3 := known.getD q (known.foldl max 0 + 1 + q)
    { f.acks.getD (p, q, a) { t3, t4 := if a = .second then 1 else 0, received := 1 } with t3 }

/-! ## The replay -/

/-- A state of the model with the proof that it is reachable. -/
structure Run (n : Nat) (c : Config) (env : Env) where
  state : State n
  reachable : (model n c env).Reachable state

variable {n : Nat} {c : Config} {env : Env}

/-- One step of the model. -/
def Run.take (r : Run n c env) (a : Action n) : Except String (Run n c env) :=
  match h : next c env r.state a with
  | some t => .ok ⟨t, r.reachable.step h⟩
  | none => .error s!"the model does not allow {reprStr a}"

def same {α : Type} [DecidableEq α] [Repr α] (what : String) (code model : α) : Except String Unit :=
  if code = model then .ok ()
  else .error s!"{what}: the code has {reprStr code}, the model {reprStr model}"

/-- The entry of `p` in the model's pending table. -/
def Run.entry (r : Run n c env) (p : Fin n) : Option Entry :=
  let x := r.state.get p
  if x.pending then some x.entry else none

/-- Time passes until `at_`. A reading of the clock that an earlier step has
overtaken moves it no further. -/
def Run.advance (r : Run n c env) (clock : Option Nat) (at_ : Nat) :
    Except String (Run n c env × Option Nat) :=
  match clock with
  | none => .ok (r, some at_)
  | some before =>
    if before < at_ then return (← r.take (.tick (at_ - before)), some at_) else .ok (r, clock)

def Facts.probe (f : Facts) (n seq : Nat) : Except String (Fin n) :=
  match f.bySeq[seq]? with
  | some p => if h : p < n then .ok ⟨p, h⟩ else .error "probe out of range"
  | none => .error s!"no probe has the sequence number {seq}"

def Run.step (f : Facts) (r : Run n c env) (clock : Option Nat) :
    Step → Except String (Run n c env × Option Nat)
  | .register seq at_ _ _ entry => do
    let p ← f.probe n seq
    let (r, clock) ← r.advance clock at_
    let r ← r.take (.startProbe p)
    same "pending entry" entry (r.entry p)
    return (r, clock)
  | .sendOk seq t1 t2 entry => do
    let p ← f.probe n seq
    same "T1 and T2" (t1, t2) (env.t1 p, env.t2 p)
    let r ← r.take (.sendOk p)
    same "pending entry" entry (r.entry p)
    return (r, clock)
  | .sendFailed seq entry => do
    let p ← f.probe n seq
    let r ← r.take (.sendFail p)
    same "pending entry" entry (r.entry p)
    return (r, clock)
  | .completion e entry => do
    match f.classify e with
    | .genuine p ack data =>
      let some q := f.pairOf p e.t3 | throw "an ACK of no pair"
      if h : p < n then
        let r ← r.take (.ackArrives ⟨p, h⟩ q ack data.received)
        same "pending entry" entry (r.entry ⟨p, h⟩)
        return (r, clock)
      else throw "probe out of range"
    | .stray p ack defect data =>
      if h : p < n then
        let r ← r.take (.strayEvent ⟨p, h⟩ ack defect data)
        -- An entry under the sequence number of the event, which is not that of the probe.
        same "pending entry" entry (if defect = .oldEpoch then none else r.entry ⟨p, h⟩)
        return (r, clock)
      else throw "probe out of range"
    | .unknown =>
      same "pending entry" entry none
      return (r, clock)
  | .sweep at_ expired pending => do
    let (r, clock) ← r.advance clock at_
    let before := (List.finRange n).filter fun p => (r.state.get p).pending
    let r ← r.take .sweep
    let (left, gone) := before.partition fun p => (r.state.get p).pending
    let expired ← expired.mapM (f.probe n)
    same "expired probes" (expired.mergeSort (· ≤ ·)) gone
    same "probes left pending" pending left.length
    return (r, clock)
  | .emit seq result => do
    let p ← f.probe n seq
    same "result" (some result) (r.state.get p).emitting.head?
    return (← r.take (.emit p), clock)

/-! ## The verdict -/

/-- A trace that the model explains: an execution of the model that shows the same,
in an environment in which the theorems apply. -/
structure Explained where
  n : Nat
  pairs : Nat
  env : Env
  run : Run n (config pairs) env
  sharesT3 : env.SharesT3 n (config pairs)
  distinctT3 : env.DistinctT3 n (config pairs)
  nonZero : env.NonZero n (config pairs)

instance (n : Nat) (c : Config) (env : Env) : Decidable (env.SharesT3 n c) := by
  unfold Env.SharesT3; infer_instance
instance (n : Nat) (c : Config) (env : Env) : Decidable (env.DistinctT3 n c) := by
  unfold Env.DistinctT3; infer_instance
instance (n : Nat) (c : Config) (env : Env) : Decidable (env.NonZero n c) := by
  unfold Env.NonZero Timestamps.allPresent; infer_instance

/-- Every probe of an accepted trace satisfies the contract. -/
theorem Explained.safe (e : Explained) (p : Fin e.n) :
    let x := e.run.state.get p
    AtMostOnceResult x ∧ NoConflictingResults x ∧ NoPendingAfterFinalization x ∧
      CompleteBeforeSuccess x ∧ SinglePairSuccess (config e.pairs) e.env p x :=
  have hc := config_contract e.pairs
  ⟨atMostOnceResult hc e.sharesT3 e.distinctT3 e.run.reachable p,
   noConflictingResults hc e.sharesT3 e.distinctT3 e.run.reachable p,
   noPendingAfterFinalization hc e.sharesT3 e.distinctT3 e.run.reachable p,
   completeBeforeSuccess hc e.sharesT3 e.distinctT3 e.nonZero e.run.reachable p,
   singlePairSuccess hc e.sharesT3 e.distinctT3 e.run.reachable p⟩

/-- Steps are numbered by their line in the file; line 1 is the header. -/
def atLine {α : Type} (i : Nat) (r : Except String α) : Except String α :=
  r.mapError (s!"line {i + 2}: {·}")

def check (steps : Array Step) : Except String Explained := do
  let mut facts : Facts := {}
  for h : i in [0:steps.size] do
    facts ← atLine i (facts.add steps[i])
  let n := facts.targets.size
  let pairs := facts.pairCount
  let env := facts.env
  if h : env.SharesT3 n (config pairs) ∧ env.DistinctT3 n (config pairs) ∧
      env.NonZero n (config pairs) then
    let mut run : Run n (config pairs) env := ⟨initial n, .init rfl⟩
    let mut clock := none
    for h : i in [0:steps.size] do
      (run, clock) ← atLine i (run.step facts clock steps[i])
    for p in List.finRange n do
      unless (run.state.get p).emitting.isEmpty do
        throw s!"the result of probe {p} was decided and never emitted"
    return { n, pairs, env, run, sharesT3 := h.1, distinctT3 := h.2.1, nonZero := h.2.2 }
  else throw "an ACK or a send completion carries a timestamp 0, which the protocol rules out"

end Verification.ProbeLifecycle.Replay
