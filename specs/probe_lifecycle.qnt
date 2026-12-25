// The life cycle of a probe in the prober: from the registration of the
// probe, through the send completion and the two ACKs, to its one result.
//
// The model states the contract of docs/architecture.md ("6-timestamp
// protocol") and docs/design-notes.md, not the code of internal/agent. The
// code is compared with it by internal/agent/prober_mbt_test.go. README.md in
// this directory explains the properties, the assumptions and how to run the
// checks; checks.json lists every check with its expected outcome.
//
// A step is atomic when the prober holds the lock of its pending table for all
// of it. The environment (network, responder, RNIC, clock) is
// nondeterministic: an ACK may arrive in any order, before the send call has
// returned, more than once, after the probe was finalized, or never.

module probe_lifecycle {

  // ------------------------------------------------------------------ types

  type ProbeId = int

  // What a probe has to receive before it is complete.
  type Input = SendDone | FirstAck | SecondAck

  type Outcome = Success | Timeout | SendError

  // The six timestamps. 0 is "missing", as in the protocol.
  type Timestamps = { t1: int, t2: int, t3: int, t4: int, t5: int, t6: int }

  type Result = { outcome: Outcome, ts: Timestamps }

  // Why an event that names a probe's sequence number (or nearly so) must have
  // no effect on the probe.
  type Defect = WrongGid | WrongQpn | BadStatus | UnknownAckType | SendEvent | OldEpoch

  type State = {
    // The prober.
    sending: Set[ProbeId],                // the send call has not returned yet
    pending: Set[ProbeId],                // the pending table
    stamps: ProbeId -> Timestamps,        // collected so far, by pending probe
    got: ProbeId -> Set[Input],           // inputs applied, by pending probe
    results: ProbeId -> List[Result],     // every result ever recorded
    // The environment.
    age: ProbeId -> int,                  // ticks since the registration
    // History, read by the properties only.
    started: Set[ProbeId],                // every probe registered so far
    arrived: ProbeId -> Set[Input],       // genuine inputs before the result
  }

  // -------------------------------------------------------------- constants

  // The size of the instance.
  const PROBES: Set[ProbeId]
  // A pending probe is stale when its age is greater than this many ticks.
  const TIMEOUT: int

  // Assumptions about the environment and the structure of the prober.
  //
  // The ACK pairs that the responder sends for one probe. One pair is the
  // assumption; copies of its ACKs are always possible. A second pair (the
  // network duplicated the probe itself) carries other timestamps.
  const PAIRS: Set[int]
  // Sends and sweeps run on one goroutine, so they never overlap.
  const SERIAL_LOOP: bool
  // A finalized probe makes room for a new one, so executions are infinite.
  const RECYCLE: bool

  // Mechanisms of the contract. Every one is true in the contract; an instance
  // that turns one off must violate the property that the mechanism protects.
  const REGISTER_BEFORE_SEND: bool   // the entry exists before the send starts
  const REQUIRE_SEND: bool           // two ACKs without T1/T2 are not complete
  const CHECK_SOURCE: bool           // ACKs of another responder are dropped
  const FIRST_T3_WINS: bool          // T3 is the first ACK's, in either order
  const REMOVE_ON_FINALIZE: bool     // a result removes the pending entry
  const SEND_ERROR_NEEDS_ENTRY: bool // a failed send reports only a pending probe

  // ------------------------------------------------------------- timestamps
  //
  // Timestamps are tags that say where a value came from: the probe, the
  // timestamp and the ACK pair. The two hosts' clocks are unrelated in the
  // protocol, so no property compares values of different clocks.

  pure val MISSING: Timestamps = { t1: 0, t2: 0, t3: 0, t4: 0, t5: 0, t6: 0 }
  pure val FORGED: int = -1

  pure def tag(p: ProbeId, pair: int, k: int): int = 1000 * p + 100 * pair + k

  // The only measurement that probe p can yield from one ACK pair. It does not
  // mention an order of arrival.
  pure def measurement(p: ProbeId, pair: int): Timestamps = {
    t1: tag(p, 0, 1), t2: tag(p, 0, 2), t3: tag(p, pair, 3),
    t4: tag(p, pair, 4), t5: tag(p, pair, 5), t6: tag(p, pair, 6),
  }

  // The T3 that the second ACK repeats. It equals the first ACK's T3 unless
  // the responder misbehaves; the model always makes it different, so a
  // result shows which ACK its T3 came from.
  pure def repeatedT3(p: ProbeId, pair: int): int = tag(p, pair, 33)

  pure def forgedMeasurement(p: ProbeId): Timestamps =
    { ...measurement(p, 0), t3: FORGED, t4: FORGED, t5: FORGED, t6: FORGED }

  // ------------------------------------------------------------- the prober

  pure val ALL_INPUTS: Set[Input] = Set(SendDone, FirstAck, SecondAck)
  pure val ACKS: Set[Input] = Set(FirstAck, SecondAck)
  pure val DEFECTS: Set[Defect] = Set(WrongGid, WrongQpn, BadStatus, UnknownAckType, SendEvent, OldEpoch)

  pure def complete(got: Set[Input]): bool =
    if (REQUIRE_SEND) got == ALL_INPUTS else ACKS.subseteq(got)

  // Record the timestamps that one input supplies.
  pure def collect(ts: Timestamps, got: Set[Input], input: Input, m: Timestamps, secondT3: int): Timestamps =
    match input {
      | SendDone => { ...ts, t1: m.t1, t2: m.t2 }
      | FirstAck => { ...ts, t3: m.t3, t5: m.t5 }
      | SecondAck =>
          val t3 = if (FIRST_T3_WINS and got.contains(FirstAck)) ts.t3 else secondT3
          { ...ts, t3: t3, t4: m.t4, t6: m.t6 }
    }

  // Record the result of p and drop its entry, in one step.
  pure def finalize(s: State, p: ProbeId, outcome: Outcome, ts: Timestamps): State = {
    val recorded = { ...s, results: s.results.setBy(p, l => l.append({ outcome: outcome, ts: ts })) }
    if (REMOVE_ON_FINALIZE)
      { ...recorded, pending: s.pending.exclude(Set(p)), stamps: s.stamps.set(p, MISSING), got: s.got.set(p, Set()) }
    else recorded
  }

  // Apply one input to the entry of p; the last missing one completes it. An
  // input without an entry is dropped.
  pure def apply(s: State, p: ProbeId, input: Input, m: Timestamps, secondT3: int): State =
    if (not(s.pending.contains(p))) s
    else {
      val ts = collect(s.stamps.get(p), s.got.get(p), input, m, secondT3)
      val got = s.got.get(p).union(Set(input))
      val updated = { ...s, stamps: s.stamps.set(p, ts), got: s.got.set(p, got) }
      if (complete(got)) finalize(updated, p, Success, ts) else updated
    }

  // History: a genuine input of p reached the prober before p had a result.
  pure def note(s: State, p: ProbeId, input: Input): State =
    if (s.results.get(p).length() > 0) s
    else { ...s, arrived: s.arrived.setBy(p, a => a.union(Set(input))) }

  pure def stale(s: State): Set[ProbeId] = s.pending.filter(p => s.age.get(p) > TIMEOUT)

  // ------------------------------------------------------------------ steps

  var s: State

  action init = s' = {
    sending: Set(), pending: Set(),
    stamps: PROBES.mapBy(_ => MISSING), got: PROBES.mapBy(_ => Set()),
    results: PROBES.mapBy(_ => List()),
    age: PROBES.mapBy(_ => 0),
    started: Set(), arrived: PROBES.mapBy(_ => Set()),
  }

  // The loop that sends and sweeps is free to take its next step.
  def loopIdle: bool = SERIAL_LOOP implies s.sending == Set()

  // The prober registers p and calls the send, which blocks until the send
  // completion.
  action startProbe(p: ProbeId): bool = all {
    not(s.started.contains(p)),
    loopIdle,
    s' = { ...s,
      started: s.started.union(Set(p)),
      sending: s.sending.union(Set(p)),
      pending: if (REGISTER_BEFORE_SEND) s.pending.union(Set(p)) else s.pending },
  }

  // The target has a malformed address: there is no probe and no result.
  action rejectTarget: bool = all { loopIdle, s' = s }

  // The send call returns T1 and T2.
  action sendOk(p: ProbeId): bool = all {
    s.sending.contains(p),
    val returned = { ...s, sending: s.sending.exclude(Set(p)) }
    val registered = if (REGISTER_BEFORE_SEND) returned else { ...returned, pending: returned.pending.union(Set(p)) }
    s' = registered.note(p, SendDone).apply(p, SendDone, measurement(p, 0), 0),
  }

  // The send call returns an error. After a timeout of the send completion the
  // packet may still be on the wire, so ACKs can follow (and precede) it. The
  // result carries no timestamps.
  action sendFail(p: ProbeId): bool = all {
    s.sending.contains(p),
    val returned = { ...s, sending: s.sending.exclude(Set(p)) }
    s' = if (SEND_ERROR_NEEDS_ENTRY and not(s.pending.contains(p))) returned
         else finalize(returned, p, SendError, MISSING),
  }

  // One of the probe's own ACKs is processed. A copy, and an ACK that comes
  // after the result, are the same step again.
  action ackArrives(p: ProbeId, ack: Input, pair: int): bool = all {
    s.started.contains(p),
    s' = s.note(p, ack).apply(p, ack, measurement(p, pair), repeatedT3(p, pair)),
  }

  // An event is processed that is not an ACK of the probe, although it carries
  // its sequence number (for OldEpoch: its counter, with the epoch of an
  // earlier process).
  action strayEvent(p: ProbeId, ack: Input, defect: Defect): bool = all {
    s.started.contains(p),
    s' = if (not(CHECK_SOURCE) and Set(WrongGid, WrongQpn).contains(defect))
           apply(s, p, ack, forgedMeasurement(p), FORGED)
         else s,
  }

  // Time passes. Ages saturate at the first stale one, which keeps the model
  // finite; an age stops at the result.
  action tick: bool = all {
    s.pending.exists(p => s.age.get(p) <= TIMEOUT),
    s' = { ...s, age: PROBES.mapBy(p =>
      if (s.pending.contains(p) and s.age.get(p) <= TIMEOUT) s.age.get(p) + 1 else s.age.get(p)) },
  }

  // The periodic sweep reports every stale pending probe as timed out, with
  // the timestamps it has collected.
  action sweep: bool = all {
    loopIdle,
    s' = stale(s).fold(s, (acc, p) => finalize(acc, p, Timeout, s.stamps.get(p))),
  }

  // A new probe takes the place of a finalized one (with a new sequence
  // number, so ACKs of the old probe are unknown from now on).
  action recycle(p: ProbeId): bool = all {
    RECYCLE,
    s.results.get(p).length() > 0,
    not(s.sending.contains(p)),
    s' = { ...s, started: s.started.exclude(Set(p)), results: s.results.set(p, List()),
      age: s.age.set(p, 0), arrived: s.arrived.set(p, Set()) },
  }

  action step = any {
    nondet p = oneOf(PROBES)
    startProbe(p),
    rejectTarget,
    nondet p = oneOf(PROBES)
    sendOk(p),
    nondet p = oneOf(PROBES)
    sendFail(p),
    nondet p = oneOf(PROBES)
    nondet ack = oneOf(ACKS)
    nondet pair = oneOf(PAIRS)
    ackArrives(p, ack, pair),
    nondet p = oneOf(PROBES)
    nondet ack = oneOf(ACKS)
    nondet defect = oneOf(DEFECTS)
    strayEvent(p, ack, defect),
    tick,
    sweep,
    nondet p = oneOf(PROBES)
    recycle(p),
  }

  // The same steps for random sampling, which picks an alternative at random:
  // the steps that lead to a success or a timeout are listed once more, so the
  // traces of the model-based test hold more of both. Not used by the model
  // checkers.
  action sampleStep = any {
    nondet p = oneOf(PROBES)
    sendOk(p),
    nondet p = oneOf(PROBES)
    nondet ack = oneOf(ACKS)
    nondet pair = oneOf(PAIRS)
    ackArrives(p, ack, pair),
    tick,
    step,
    step,
  }

  // ------------------------------------------------- safety: required set

  def resultsOf(p: ProbeId): List[Result] = s.results.get(p)
  def hasOutcome(p: ProbeId, outcomes: Set[Outcome]): bool =
    resultsOf(p).indices().exists(i => outcomes.contains(resultsOf(p)[i].outcome))
  def everyResult(p: ProbeId, holds: Result => bool): bool =
    resultsOf(p).indices().forall(i => holds(resultsOf(p)[i]))
  pure def allPresent(ts: Timestamps): bool =
    Set(ts.t1, ts.t2, ts.t3, ts.t4, ts.t5, ts.t6).forall(t => t != 0)

  // A probe is finalized at most once.
  val AtMostOnceResult: bool = PROBES.forall(p => resultsOf(p).length() <= 1)

  // A success has all six timestamps, and the send completion and both ACKs
  // did reach the prober.
  val CompleteBeforeSuccess: bool = PROBES.forall(p =>
    p.everyResult(r => r.outcome == Success implies
      and { allPresent(r.ts), s.arrived.get(p) == ALL_INPUTS }))

  // A probe never has both a success and a failure.
  val NoConflictingResults: bool = PROBES.forall(p =>
    not(p.hasOutcome(Set(Success)) and p.hasOutcome(Set(Timeout, SendError))))

  // A finalized probe is not in the pending table.
  val NoPendingAfterFinalization: bool = PROBES.forall(p =>
    resultsOf(p).length() > 0 implies not(s.pending.contains(p)))

  // The result does not depend on the order in which the inputs arrived:
  // - the timestamps of a success are those of one ACK pair, a value that
  //   mentions no order;
  // - once all three inputs have arrived, in whatever order, the result is
  //   that success, at once.
  val AckOrderIndependence: bool = PROBES.forall(p => and {
    p.everyResult(r => r.outcome == Success implies PAIRS.exists(pair => r.ts == measurement(p, pair))),
    s.arrived.get(p) == ALL_INPUTS implies p.hasOutcome(Set(Success)),
  })

  // ----------------------------------------------------- safety: additions

  // No probe vanishes: each one is pending or has a result.
  val NoLostProbe: bool = s.started.forall(p =>
    s.pending.contains(p) or resultsOf(p).length() > 0)

  // A timeout is reported only for a stale probe that lacks an input, and a
  // send error only for a send that did not succeed.
  val FailuresAreJustified: bool = PROBES.forall(p => p.everyResult(r => and {
    r.outcome == Timeout implies and { s.age.get(p) > TIMEOUT, s.arrived.get(p) != ALL_INPUTS },
    r.outcome == SendError implies and { not(s.sending.contains(p)), not(s.arrived.get(p).contains(SendDone)) },
  }))

  // Every timestamp that is recorded, also in a failure and in an incomplete
  // measurement, is missing or was taken for this probe at its place.
  def authentic(p: ProbeId, ts: Timestamps): bool = PAIRS.exists(_ => and {
    Set(0, tag(p, 0, 1)).contains(ts.t1),
    Set(0, tag(p, 0, 2)).contains(ts.t2),
    PAIRS.map(pair => tag(p, pair, 3)).union(PAIRS.map(pair => repeatedT3(p, pair))).union(Set(0)).contains(ts.t3),
    PAIRS.map(pair => tag(p, pair, 4)).union(Set(0)).contains(ts.t4),
    PAIRS.map(pair => tag(p, pair, 5)).union(Set(0)).contains(ts.t5),
    PAIRS.map(pair => tag(p, pair, 6)).union(Set(0)).contains(ts.t6),
  })
  val AuthenticTimestamps: bool = PROBES.forall(p => and {
    p.authentic(s.stamps.get(p)),
    p.everyResult(r => p.authentic(r.ts)),
  })

  // Only for SERIAL_LOOP: nothing finalizes a probe whose send has not
  // returned. A prober that reports a failed send without looking at its
  // pending table relies on this.
  val SendingIsPending: bool = s.sending.subseteq(s.pending)

  // --------------------------------------------------------------- liveness

  action sendReturns(p: ProbeId): bool = any { sendOk(p), sendFail(p) }

  // The assumptions: a send call returns, time passes, and the loop comes to
  // the sweep again and again, however many sends it makes in between. There
  // is no assumption about ACKs.
  temporal SendsReturn: bool = PROBES.forall(p => sendReturns(p).weakFair(s))
  temporal TimePasses: bool = tick.weakFair(s)
  temporal SweepRecurs: bool = sweep.strongFair(s)

  temporal Finalized: bool = PROBES.forall(p =>
    always(s.started.contains(p) implies eventually(resultsOf(p).length() > 0)))

  // Every probe gets a result.
  temporal EventualFinalization: bool =
    (SendsReturn and TimePasses and SweepRecurs) implies Finalized

  // The same claim with one assumption weakened or left out: each is false.
  temporal FinalizedWithoutSends: bool = (TimePasses and SweepRecurs) implies Finalized
  temporal FinalizedWithoutTime: bool = (SendsReturn and SweepRecurs) implies Finalized
  temporal FinalizedWithoutSweep: bool = (SendsReturn and TimePasses) implies Finalized
  temporal FinalizedWithWeakSweep: bool = (SendsReturn and TimePasses and sweep.weakFair(s)) implies Finalized

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  val NeverSuccessBeforeSendReturns: bool = PROBES.forall(p =>
    not(s.sending.contains(p) and s.got.get(p) == ACKS))
  val NeverSecondAckFirst: bool = PROBES.forall(p =>
    not(s.got.get(p) == Set(SendDone, SecondAck)))
  val NeverAllSucceed: bool = not(PROBES.forall(p => p.hasOutcome(Set(Success))))
  val NeverPartialTimeout: bool = PROBES.forall(p => p.everyResult(r =>
    not(r.outcome == Timeout and r.ts.t1 != 0 and r.ts.t4 != 0)))
  val NeverSendErrorAfterAcks: bool = PROBES.forall(p =>
    not(p.hasOutcome(Set(SendError)) and s.arrived.get(p) == ACKS))
  val NeverEveryOutcome: bool = not(Set(Success, Timeout, SendError).forall(o =>
    PROBES.exists(p => p.hasOutcome(Set(o)))))
}

// ---------------------------------------------------------------- instances

// The contract: sends and sweeps may overlap.
module contract {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = false, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The prober as built: one loop sends and sweeps, and a failed send is
// reported without looking at the pending table. The traces of the
// model-based test come from this instance.
module prober {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

// The prober with endless probes, for liveness.
module prober_endless {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

// One probe, small enough for Apalache to cover the whole depth of the graph.
module contract_one_probe {
  import probe_lifecycle(PROBES = Set(1), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = false, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The network duplicates a probe, so the responder answers it twice.
module two_ack_pairs {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0, 1), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

// Each of the following lacks one mechanism.

module late_registration {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = false, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

module acks_suffice {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = false, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

module any_source {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = false, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

module last_t3_wins {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = false,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}

module entry_kept {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = true, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = false, SEND_ERROR_NEEDS_ENTRY = false).*
}

// The prober's unconditional report of a failed send, without its single loop.
module overlapping_sweep {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, PAIRS = Set(0), SERIAL_LOOP = false, RECYCLE = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true, FIRST_T3_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}
