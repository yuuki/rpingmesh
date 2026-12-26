// The life cycle of a probe in the prober: from the registration of the
// probe, through the send completion and the two ACKs, to its one result.
//
// The model states the contract of docs/architecture.md ("6-timestamp
// protocol") and docs/design-notes.md, not the code of internal/agent. The
// code is compared with it by internal/agent/prober_mbt_test.go. README.md in
// this directory explains the properties, the assumptions and how to run the
// checks; checks.json lists every check with its expected outcome.
//
// A step is what the prober does while it holds the lock of its pending table.
// The prober emits a result after it has released the lock: that is a step of
// its own where ATOMIC_EMIT is false. The environment (network, responder,
// RNIC, clock) is nondeterministic: an ACK may arrive in any order, before the
// send call has returned, more than once, after the probe was finalized, or
// never.

module probe_lifecycle {

  // ------------------------------------------------------------------ types

  type ProbeId = int

  // What a probe has to receive before it is complete.
  type Input = SendDone | FirstAck | SecondAck

  type Outcome = Success | Timeout | SendError

  // The six timestamps. 0 is "missing", as in the protocol.
  type Timestamps = { t1: int, t2: int, t3: int, t4: int, t5: int, t6: int }

  // The ACKs of one pair that a pending probe has collected.
  type AckPair = { t3: int, t4: int, t5: int, t6: int, first: bool, second: bool }

  // What a pending probe has collected. The pairs fill the slots 0, 1, ... in
  // the order in which each answered first; a slot without an ACK is free.
  type Entry = { t1: int, t2: int, sent: bool, pairs: int -> AckPair }

  type Result = { outcome: Outcome, ts: Timestamps }

  // Why an event that names a probe's sequence number (or nearly so) must have
  // no effect on the probe.
  type Defect = WrongGid | WrongQpn | BadStatus | UnknownAckType | NotAnAck | OldEpoch

  type State = {
    // The prober.
    sending: Set[ProbeId],                // the send call has not returned yet
    pending: Set[ProbeId],                // the pending table
    entry: ProbeId -> Entry,              // collected so far, by pending probe
    stamps: ProbeId -> Timestamps,        // what a result would show of it now
    emitting: ProbeId -> List[Result],    // finalized, but not emitted yet
    results: ProbeId -> List[Result],     // every result ever emitted
    // The environment.
    age: ProbeId -> int,                  // ticks since the registration
    started: Set[ProbeId],                // every probe registered so far
    arrived: ProbeId -> Set[Input],       // genuine inputs before the result
    arrivedFirst: ProbeId -> Set[int],    // the pairs whose first ACK is among them
    arrivedSecond: ProbeId -> Set[int],   // the pairs whose second ACK is
  }

  // -------------------------------------------------------------- constants

  // The size of the instance.
  const PROBES: Set[ProbeId]
  // A pending probe is stale when its age is greater than this many ticks.
  const TIMEOUT: int

  // Assumptions about the environment and the structure of the prober.
  //
  // The ACK pairs that the responder sends for one probe: more than one when
  // the network duplicated the probe itself. Each pair carries timestamps of
  // its own. Copies of an ACK are always possible.
  const PAIRS: Set[int]
  // Both ACKs of a pair carry the same T3.
  const PAIR_SHARES_T3: bool
  // The ACKs of different pairs carry different T3.
  const PAIRS_DIFFER_IN_T3: bool
  // Every second ACK has T4 = 0, which means "missing". Assumed not to happen.
  const ACKS_LACK_T4: bool
  // Sends and sweeps run on one goroutine, so they never overlap.
  const SERIAL_LOOP: bool
  // A finalized probe makes room for a new one, so executions are infinite.
  const RECYCLE: bool
  // A result is emitted in the step that finalizes the probe. A simplification:
  // the instance separate_emit shows that the properties do not need it.
  const ATOMIC_EMIT: bool

  // Mechanisms of the contract. Every one is true in the contract; without any
  // one of them a property is violated.
  const REGISTER_BEFORE_SEND: bool   // the entry exists before the send starts
  const REQUIRE_SEND: bool           // two ACKs without T1/T2 are not complete
  const CHECK_SOURCE: bool           // ACKs of another responder are dropped
  const CHECK_EVENT: bool            // so are events that are no ACK of the probe
  const MATCH_PAIRS: bool            // ACKs with different T3 are not combined
  const FIRST_COPY_WINS: bool        // a copy of an ACK changes nothing
  const REMOVE_ON_FINALIZE: bool     // a result removes the pending entry
  const SEND_ERROR_NEEDS_ENTRY: bool // a failed send reports only a pending probe
  // The ACK pairs that a pending probe can hold. The contract needs two; the
  // ACKs of any further pair are dropped, which bounds the state.
  const KEPT_PAIRS: int

  // ------------------------------------------------------------- timestamps
  //
  // Timestamps are tags that say where a value came from: the probe, the
  // timestamp and the ACK pair. The two hosts' clocks are unrelated in the
  // protocol, so no property compares values of different clocks.

  pure val MISSING: Timestamps = { t1: 0, t2: 0, t3: 0, t4: 0, t5: 0, t6: 0 }
  pure val FORGED: int = -1

  pure def tag(p: ProbeId, pair: int, k: int): int = 1000 * p + 100 * pair + k

  // The T3 that names an ACK pair.
  pure def pairT3(p: ProbeId, pair: int): int = tag(p, if (PAIRS_DIFFER_IN_T3) pair else 0, 3)

  // The only measurement that probe p can yield from one ACK pair: T5 and T6
  // are the receive times of the first copy of each ACK. It does not mention an
  // order of arrival.
  pure def measurement(p: ProbeId, pair: int): Timestamps = {
    t1: tag(p, 0, 1), t2: tag(p, 0, 2), t3: pairT3(p, pair),
    t4: tag(p, pair, 4), t5: tag(p, pair, 5), t6: tag(p, pair, 6),
  }

  // What an ACK of the pair carries, and when it is received.
  pure def ackOf(p: ProbeId, ack: Input, pair: int): Timestamps = {
    val m = measurement(p, pair)
    { ...m, t3: if (ack == SecondAck and not(PAIR_SHARES_T3)) tag(p, pair, 33) else m.t3,
      t4: if (ACKS_LACK_T4) 0 else m.t4 }
  }

  // A copy of an ACK carries the same T3 and T4, but the prober takes T5 and T6
  // when it receives the copy, which is later.
  pure def receivedLater(m: Timestamps): Timestamps = { ...m, t5: m.t5 + 50, t6: m.t6 + 50 }

  pure def forgedMeasurement(p: ProbeId): Timestamps =
    { ...measurement(p, 0), t3: FORGED, t4: FORGED, t5: FORGED, t6: FORGED }

  // ------------------------------------------------------------- the prober

  pure val ALL_INPUTS: Set[Input] = Set(SendDone, FirstAck, SecondAck)
  pure val ACKS: Set[Input] = Set(FirstAck, SecondAck)
  pure val DEFECTS: Set[Defect] = Set(WrongGid, WrongQpn, BadStatus, UnknownAckType, NotAnAck, OldEpoch)

  pure val SLOTS: Set[int] = 0.to(KEPT_PAIRS - 1)
  pure val NO_ACK: AckPair = { t3: 0, t4: 0, t5: 0, t6: 0, first: false, second: false }
  pure val EMPTY: Entry = { t1: 0, t2: 0, sent: false, pairs: SLOTS.mapBy(_ => NO_ACK) }

  pure def bothAcks(e: Entry, slot: int): bool = e.pairs.get(slot).first and e.pairs.get(slot).second
  pure def isFree(pair: AckPair): bool = not(pair.first or pair.second)

  pure def complete(e: Entry): bool =
    and { REQUIRE_SEND implies e.sent, SLOTS.exists(slot => bothAcks(e, slot)) }

  // What a result shows of an entry: T1, T2 and one ACK pair. Of the complete
  // pairs it is the one that answered first; when there is none, the one that
  // answered first.
  pure def reported(e: Entry): Timestamps = {
    val slot = SLOTS.fold(KEPT_PAIRS, (best, i) => if (i < best and bothAcks(e, i)) i else best)
    val shown = e.pairs.get(if (slot == KEPT_PAIRS) 0 else slot)
    { t1: e.t1, t2: e.t2, t3: shown.t3, t4: shown.t4, t5: shown.t5, t6: shown.t6 }
  }

  // Record the timestamps that one ACK supplies; a copy changes nothing.
  pure def addAck(pair: AckPair, ack: Input, m: Timestamps): AckPair =
    if (FIRST_COPY_WINS and (if (ack == FirstAck) pair.first else pair.second)) pair
    else if (ack == FirstAck) { ...pair, t3: m.t3, t5: m.t5, first: true }
    else { ...pair, t3: if (pair.first) pair.t3 else m.t3, t4: m.t4, t6: m.t6, second: true }

  // Record the timestamps that one input supplies. An ACK goes to the slot of
  // the pair with its T3, or else to the first free one, or is dropped.
  pure def collect(e: Entry, input: Input, m: Timestamps): Entry = {
    pure def fits(slot: int): bool =
      or { isFree(e.pairs.get(slot)), e.pairs.get(slot).t3 == m.t3, not(MATCH_PAIRS) }
    if (input == SendDone) { ...e, t1: m.t1, t2: m.t2, sent: true }
    else { ...e, pairs: SLOTS.mapBy(slot =>
      if (fits(slot) and SLOTS.forall(i => i < slot implies not(fits(i)))) addAck(e.pairs.get(slot), input, m)
      else e.pairs.get(slot)) }
  }

  // Every result of p, emitted or not.
  pure def allResults(s: State, p: ProbeId): List[Result] = s.results.get(p).concat(s.emitting.get(p))
  pure def finalized(s: State, p: ProbeId): bool = s.allResults(p).length() > 0

  // Decide the result of p and drop its entry, in one step.
  pure def finalize(s: State, p: ProbeId, outcome: Outcome, ts: Timestamps): State = {
    val result = { outcome: outcome, ts: ts }
    val recorded =
      if (ATOMIC_EMIT) { ...s, results: s.results.setBy(p, l => l.append(result)) }
      else { ...s, emitting: s.emitting.setBy(p, l => l.append(result)) }
    if (REMOVE_ON_FINALIZE)
      { ...recorded, pending: s.pending.exclude(Set(p)), entry: s.entry.set(p, EMPTY), stamps: s.stamps.set(p, MISSING) }
    else recorded
  }

  // Apply one input to the entry of p; the last missing one completes it. An
  // input without an entry is dropped.
  pure def apply(s: State, p: ProbeId, input: Input, m: Timestamps): State =
    if (not(s.pending.contains(p))) s
    else {
      val e = collect(s.entry.get(p), input, m)
      val shown = reported(e)
      val updated = { ...s, entry: s.entry.set(p, e), stamps: s.stamps.set(p, shown) }
      if (complete(e)) finalize(updated, p, Success, shown) else updated
    }

  // A genuine input of p reached the prober before p was finalized. For an
  // ACK, pair is the ACK pair it belongs to.
  pure def note(s: State, p: ProbeId, input: Input, pair: int): State =
    if (s.finalized(p)) s
    else { ...s,
      arrived: s.arrived.setBy(p, a => a.union(Set(input))),
      arrivedFirst: if (input == FirstAck) s.arrivedFirst.setBy(p, a => a.union(Set(pair))) else s.arrivedFirst,
      arrivedSecond: if (input == SecondAck) s.arrivedSecond.setBy(p, a => a.union(Set(pair))) else s.arrivedSecond }

  pure def stale(s: State): Set[ProbeId] = s.pending.filter(p => s.age.get(p) > TIMEOUT)

  // ------------------------------------------------------------------ steps

  var s: State

  action init = s' = {
    sending: Set(), pending: Set(),
    entry: PROBES.mapBy(_ => EMPTY), stamps: PROBES.mapBy(_ => MISSING),
    emitting: PROBES.mapBy(_ => List()), results: PROBES.mapBy(_ => List()),
    age: PROBES.mapBy(_ => 0),
    started: Set(), arrived: PROBES.mapBy(_ => Set()),
    arrivedFirst: PROBES.mapBy(_ => Set()), arrivedSecond: PROBES.mapBy(_ => Set()),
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
    s' = registered.note(p, SendDone, 0).apply(p, SendDone, measurement(p, 0)),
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

  // One of the probe's own ACKs is processed. The same step again is a copy of
  // it, which is received later; it can also come after the result.
  action ackArrives(p: ProbeId, ack: Input, pair: int): bool = all {
    s.started.contains(p),
    val sent = ackOf(p, ack, pair)
    val received = if ((if (ack == FirstAck) s.arrivedFirst else s.arrivedSecond).get(p).contains(pair)) receivedLater(sent) else sent
    s' = s.note(p, ack, pair).apply(p, ack, received),
  }

  // An event is processed that is not an ACK of the probe, although it carries
  // its sequence number (for OldEpoch: its counter, with the epoch of an
  // earlier process).
  action strayEvent(p: ProbeId, ack: Input, defect: Defect): bool = all {
    s.started.contains(p),
    val dropped = if (Set(WrongGid, WrongQpn).contains(defect)) CHECK_SOURCE else CHECK_EVENT
    s' = if (dropped) s else apply(s, p, ack, forgedMeasurement(p)),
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

  // The goroutine that finalized p emits the result.
  action emit(p: ProbeId): bool = all {
    s.emitting.get(p).length() > 0,
    s' = { ...s, results: s.results.setBy(p, l => l.append(s.emitting.get(p).head())),
      emitting: s.emitting.setBy(p, l => l.tail()) },
  }

  // A new probe takes the place of a finalized one (with a new sequence
  // number, so ACKs of the old probe are unknown from now on).
  action recycle(p: ProbeId): bool = all {
    RECYCLE,
    s.results.get(p).length() > 0,
    s.emitting.get(p).length() == 0,
    not(s.sending.contains(p)),
    s' = { ...s, started: s.started.exclude(Set(p)), results: s.results.set(p, List()),
      age: s.age.set(p, 0), arrived: s.arrived.set(p, Set()),
      arrivedFirst: s.arrivedFirst.set(p, Set()), arrivedSecond: s.arrivedSecond.set(p, Set()) },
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
    emit(p),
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

  // The properties are about every result from the moment it is decided, also
  // when it is not emitted yet.
  def resultsOf(p: ProbeId): List[Result] = s.allResults(p)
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

  // A probe never has both a success and a failure. AtMostOnceResult implies
  // this; it is checked on its own because it is a requirement of its own.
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

  // The timestamps of a success come from one ACK pair, however many pairs the
  // responder sent: T3 and T4 of different pairs do not belong together.
  val SinglePairSuccess: bool = PROBES.forall(p => p.everyResult(r =>
    r.outcome == Success implies PAIRS.exists(pair => r.ts == measurement(p, pair))))

  // A probe of which T1, T2 and both ACKs of one pair have arrived is a
  // success, at once, whatever arrived or was lost of another pair.
  def pairArrived(p: ProbeId): bool = s.arrivedFirst.get(p).intersect(s.arrivedSecond.get(p)) != Set()
  val CompletePairSucceeds: bool = PROBES.forall(p =>
    (s.arrived.get(p).contains(SendDone) and pairArrived(p)) implies p.hasOutcome(Set(Success)))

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

  // The same when the responder may have answered twice: one ACK of each of two
  // pairs is no measurement, so a timeout only says that no pair was complete.
  val FailuresLackAPair: bool = PROBES.forall(p => p.everyResult(r => and {
    r.outcome == Timeout implies
      and { s.age.get(p) > TIMEOUT, not(s.arrived.get(p).contains(SendDone) and pairArrived(p)) },
    r.outcome == SendError implies and { not(s.sending.contains(p)), not(s.arrived.get(p).contains(SendDone)) },
  }))

  // The timestamps that the inputs of p supply that arrived, as far as they are
  // of the given ACK pair.
  def supplied(p: ProbeId, pair: int): Timestamps = {
    val m = measurement(p, pair)
    val sent = s.arrived.get(p).contains(SendDone)
    val first = s.arrivedFirst.get(p).contains(pair)
    val second = s.arrivedSecond.get(p).contains(pair)
    {
      t1: if (sent) m.t1 else 0, t2: if (sent) m.t2 else 0,
      t3: if (first or second) m.t3 else 0,
      t4: if (second) m.t4 else 0,
      t5: if (first) m.t5 else 0,
      t6: if (second) m.t6 else 0,
    }
  }
  def answered(p: ProbeId): Set[int] = s.arrivedFirst.get(p).union(s.arrivedSecond.get(p))
  // ts is what arrived of one pair; of a pair without an ACK only if there was
  // no ACK at all.
  def exact(p: ProbeId, ts: Timestamps): bool = PAIRS.exists(pair => and {
    ts == supplied(p, pair),
    answered(p) == Set() or answered(p).contains(pair),
  })
  // The entry of p holds every pair of which an ACK arrived, and no other.
  def holdsAll(p: ProbeId): bool = {
    val pairs = s.entry.get(p).pairs
    and {
      SLOTS.filter(slot => not(isFree(pairs.get(slot)))).size() == answered(p).size(),
      answered(p).forall(pair => SLOTS.exists(slot =>
        val q = pairs.get(slot)
        val ts = supplied(p, pair)
        and { q.t3 == ts.t3, q.t4 == ts.t4, q.t5 == ts.t5, q.t6 == ts.t6,
              q.first == s.arrivedFirst.get(p).contains(pair),
              q.second == s.arrivedSecond.get(p).contains(pair) })),
    }
  }

  // A pending probe holds exactly the timestamps of the inputs that arrived,
  // apart by ACK pair, and a success and a timeout exactly those of one pair:
  // none is lost, forged, taken from a later copy, of another pair or of
  // another probe. A send error holds none.
  val ExactTimestamps: bool = PROBES.forall(p => and {
    if (s.pending.contains(p)) p.exact(s.stamps.get(p)) and p.holdsAll()
    else s.stamps.get(p) == MISSING and s.entry.get(p) == EMPTY,
    p.everyResult(r => if (r.outcome == SendError) r.ts == MISSING else p.exact(r.ts)),
  })

  // Not part of the contract; it holds only with SERIAL_LOOP. Nothing finalizes
  // a probe whose send has not returned.
  val SendingIsPending: bool = s.sending.subseteq(s.pending)

  // --------------------------------------------------------------- liveness

  action sendReturns(p: ProbeId): bool = any { sendOk(p), sendFail(p) }

  // The assumptions: a send call returns, a decided result is emitted, time
  // passes, and the loop comes to the sweep again and again, however many sends
  // it makes in between. There is no assumption about ACKs.
  temporal SendsReturn: bool = PROBES.forall(p => sendReturns(p).weakFair(s))
  temporal ResultsEmitted: bool = PROBES.forall(p => emit(p).weakFair(s))
  temporal TimePasses: bool = tick.weakFair(s)
  temporal SweepRecurs: bool = sweep.strongFair(s)

  temporal Finalized: bool = PROBES.forall(p =>
    always(s.started.contains(p) implies eventually(s.results.get(p).length() > 0)))

  // Every probe gets a result, and it is emitted.
  temporal EventualFinalization: bool =
    (SendsReturn and ResultsEmitted and TimePasses and SweepRecurs) implies Finalized

  // The same claim with one assumption weakened or left out: each is false.
  temporal FinalizedWithoutSends: bool = (ResultsEmitted and TimePasses and SweepRecurs) implies Finalized
  temporal FinalizedWithoutEmits: bool = (SendsReturn and TimePasses and SweepRecurs) implies Finalized
  temporal FinalizedWithoutTime: bool = (SendsReturn and ResultsEmitted and SweepRecurs) implies Finalized
  temporal FinalizedWithoutSweep: bool = (SendsReturn and ResultsEmitted and TimePasses) implies Finalized
  temporal FinalizedWithWeakSweep: bool = (SendsReturn and ResultsEmitted and TimePasses and sweep.weakFair(s)) implies Finalized

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  val NeverSuccessBeforeSendReturns: bool = PROBES.forall(p =>
    not(s.sending.contains(p) and s.pending.contains(p) and s.arrived.get(p) == ACKS))
  val NeverSecondAckFirst: bool = PROBES.forall(p =>
    not(s.pending.contains(p) and s.arrived.get(p) == Set(SendDone, SecondAck)))
  val NeverAllSucceed: bool = not(PROBES.forall(p => p.hasOutcome(Set(Success))))
  val NeverPartialTimeout: bool = PROBES.forall(p => p.everyResult(r =>
    not(r.outcome == Timeout and r.ts.t1 != 0 and r.ts.t4 != 0)))
  val NeverSendErrorAfterAcks: bool = PROBES.forall(p =>
    not(p.hasOutcome(Set(SendError)) and s.arrived.get(p) == ACKS))
  val NeverEveryOutcome: bool = not(Set(Success, Timeout, SendError).forall(o =>
    PROBES.exists(p => p.hasOutcome(Set(o)))))
  // Only with more than one ACK pair.
  val NeverSuccessBesideHalfPair: bool = PROBES.forall(p =>
    not(p.hasOutcome(Set(Success)) and
      s.arrivedFirst.get(p) != s.arrivedSecond.get(p)))
  val NeverTwoCompletePairs: bool = PROBES.forall(p =>
    not(s.pending.contains(p) and s.arrivedFirst.get(p) == PAIRS and s.arrivedSecond.get(p) == PAIRS))
}

// ---------------------------------------------------------------- instances

// The contract: sends and sweeps may overlap. The traces of the model-based
// test come from this instance.
module contract {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The contract when one loop sends and sweeps, as the prober runs today.
module prober {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = true, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// Both with endless probes, for liveness. Two probes are too few: a sweep that
// waits until every pending probe is stale would pass.
module contract_endless {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = true, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module prober_endless {
  import probe_lifecycle(PROBES = Set(1, 2, 3), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = true, RECYCLE = true, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The contract with a gap between the end of a pending entry and its result,
// in which every other step can happen.
module separate_emit {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = false,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// One probe, small enough for Apalache to cover the whole depth of the graph.
// The responder answers with one ACK pair, so room for a second one is never
// needed; without it, Apalache takes half the time.
module contract_one_probe {
  import probe_lifecycle(PROBES = Set(1), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 1,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The contract when the network duplicates a probe, so the responder answers it
// twice. The model-based test replays traces of this instance too.
module two_ack_pairs {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0, 1), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// Each of the following is the contract without one assumption.

// The network delivers a probe three times, which is more than the contract
// keeps apart. The probes are independent, and one of them has 1,657 states:
// two would have the square of that.
module three_ack_pairs {
  import probe_lifecycle(PROBES = Set(1), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0, 1, 2), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The two ACKs of a pair carry different T3.
module split_t3 {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = false, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The two pairs of a duplicated probe carry the same T3.
module equal_t3 {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0, 1), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = false, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// The responder, or a corrupted packet, supplies a T4 of zero.
module zero_t4 {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = true,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// Each of the following is the contract without one mechanism.

module late_registration {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = false, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module acks_suffice {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = false, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module any_source {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = false,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module any_event {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = false, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// Two ACK pairs, but the ACKs are combined without a look at T3.
module any_pair {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0, 1), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = false, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

// Two ACK pairs, but the prober waits only for the pair that answered first.
module one_pair_kept {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0, 1), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 1,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module last_copy_wins {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = false,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = true).*
}

module entry_kept {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = false, SEND_ERROR_NEEDS_ENTRY = true).*
}

module unchecked_send_error {
  import probe_lifecycle(PROBES = Set(1, 2), TIMEOUT = 1, ACKS_LACK_T4 = false,
    PAIRS = Set(0), PAIR_SHARES_T3 = true, PAIRS_DIFFER_IN_T3 = true, KEPT_PAIRS = 2,
    SERIAL_LOOP = false, RECYCLE = false, ATOMIC_EMIT = true,
    REGISTER_BEFORE_SEND = true, REQUIRE_SEND = true, CHECK_SOURCE = true,
    CHECK_EVENT = true, MATCH_PAIRS = true, FIRST_COPY_WINS = true,
    REMOVE_ON_FINALIZE = true, SEND_ERROR_NEEDS_ENTRY = false).*
}
