// The responder's asynchronous ACK pairs: how a received probe is answered with
// a first ACK, whose send completion supplies T4, and a second ACK that carries
// T4, while no thread waits for a completion.
//
// The model is independent of the model of the probe life cycle (lean/) and cq_polling.qnt; they meet
// only in the assumptions and guarantees that RESPONDER_ACK.md in this directory
// lists, with the properties and the mapping to the code. checks.json lists
// every check with its expected outcome.
//
// Four parties take steps in any order: the RNIC with the network (the
// environment), the CQ poller thread, the responder goroutine and the goroutine
// that stops both. A step is what one of them does to state that another party
// can see.

module responder_ack {

  // ------------------------------------------------------------------ types

  // One received copy of a probe. If the network duplicates a probe, its copies
  // are two of these.
  type ProbeId = int
  type SlotId = int

  type AckKind = First | Second

  // What an ACK carries. A timestamp is a tag that names the event it was taken
  // at, and 0 is none.
  type Packet = { probe: ProbeId, t3: int, t4: int }

  // SendSlotMode in types.zig.
  type Mode = Sync | AsyncFirst | AsyncSecond

  // A send slot. The address is the address handle (AH) and the remote QPN of
  // the prober, named by its probe; 0 when no AH is stored.
  type Slot = { inUse: bool, ah: ProbeId, mode: Mode, first: Packet, second: Packet }

  // A send work request (WR). It names a slot, not a probe: the RNIC reads the
  // slot's buffer when it executes the WR. "probe" is for the properties only.
  type Wr = { slot: SlotId, kind: AckKind, ah: ProbeId, probe: ProbeId }

  // A completion: of the receive of wr.probe, or of the send wr.
  type Cqe = { recv: bool, wr: Wr, ok: bool }

  // Where the responder goroutine is. Trying needs a slot. Posted and Awaiting are for variants.
  type ResponderAt = Ready | Trying | Allocated | Prepared | Rejected | Cleaned | Posted | Awaiting | Stopped

  // Where the poller is: between two polls, in one, posting the second ACKs of
  // the poll that ended, or gone.
  type PollerAt = Check | InPoll | Flush | Exited

  // What the stopping goroutine has done last. QpKept: ibv_destroy_qp failed.
  type StopAt = NotStopping | StopChClosed | RunningCleared | PollerJoined | QpDestroyed | QpKept | Destroyed

  // An ACK as the RNIC sent it: the contents and the address, and the WR's probe.
  type Sent = { kind: AckKind, pkt: Packet, ah: ProbeId, probe: ProbeId }

  // What happened to a probe. Counts stop at 2.
  type History = {
    posted1: int, posted2: int,   // WRs that ibv_post_send accepted
    sent1: int, sent2: int,       // ACKs that the RNIC put on the wire
    ok1: int, ok2: int,           // completions with success
    seen1: bool,                  // the poller has read the first ACK's success
    counted: int,                 // times the pair was added to async_ack_failures
    dropped: int,                 // times it was given up before a WR was accepted
  }

  type State = {
    // The RNIC and the network.
    sq: List[Wr],                 // posted, not executed yet
    cq: List[Cqe],                // completions that the poller has not read
    qpAlive: bool,
    sqStopped: bool,              // the QP is in the send queue error state (SQE)
    wire: Set[Sent],
    delivered: Set[(AckKind, ProbeId)], // reached the prober's RNIC
    // The queue, shared by the poller and the responder.
    slots: SlotId -> Slot,
    // The poller.
    poller: PollerAt,
    polled: int,                  // completions read in this poll
    pending: List[{ slot: SlotId, t4: int }], // PendingSecondAcks
    sendFailed: bool,             // it has read an error in this poll
    releasing: SlotId,            // it is about to free this slot; 0 is none
    // Between the poller and the responder.
    ring: List[ProbeId],
    // The responder.
    responder: ResponderAt,
    probe: ProbeId,               // the probe it answers; 0 is none
    slot: SlotId,                 // the slot it holds; 0 is none
    // The stopping goroutine.
    stop: StopAt,
    // For the properties.
    repairFailed: bool,           // the last try to leave SQE failed
    arrived: Set[ProbeId],
    hist: ProbeId -> History,
  }

  // -------------------------------------------------------------- constants

  // The size of the instance.
  const PROBES: Set[ProbeId]
  const SLOTS: Set[SlotId]
  const RING_CAPACITY: int
  // One poll of the CQ reads at most this many completions.
  const POLL_BATCH: int
  // A probe that is finished makes room for a new one: executions are infinite.
  const RECYCLE: bool

  // What the environment may do.
  const FAILURES: bool           // any verb and any send can fail
  const LOSSES: bool             // the network can lose an ACK
  const POLL_CONSUMES: bool      // reading a completion removes it from the CQ

  // Mechanisms of the implementation. Every one is true in it; without any one
  // of them a property is violated.
  const SECOND_AFTER_FIRST: bool // post the second ACK once the first completed
  const CHECK_STATUS: bool       // ... and completed with success
  const STAMP_T4: bool           // write T4 into the staged second ACK
  const T4_PER_SLOT: bool        // keep T4 with the slot it belongs to
  const KEEP_SLOT: bool          // free the slot only after the second ACK
  const PUBLISH_FIRST: bool      // set the slot's mode before posting
  const FREE_LAST: bool          // clear AH and mode, then mark the slot free
  const ASYNC: bool              // do not wait for the completion
  const BOUNDED_WAIT: bool       // give up on a free slot after 1 s
  const STOP_ENDS_WAIT: bool     // a stop ends the wait for a slot
  const DROP_WHEN_FULL: bool     // a full event ring drops the event
  const JOIN_THREADS: bool       // both threads are gone before the QP goes
  const AHS_AFTER_QP: bool       // destroy the last AHs after the QP
  const REPAIR: bool             // leave SQE after an error
  const KEEP_AHS: bool           // keep them if the QP could not be destroyed
  const AHS_AT_STOP: bool        // destroy the AHs of the slots still in use
  // The ways in which a slot is given back: "ah" (no AH), "post" (first ACK
  // rejected), "first" (first ACK failed), "flush" (second ACK rejected) and
  // "second" (second ACK completed).
  const RELEASES: Set[str]

  // ---------------------------------------------------------------- helpers

  var s: State

  pure val NO_PACKET: Packet = { probe: 0, t3: 0, t4: 0 }
  pure val FREE_SLOT: Slot = { inUse: false, ah: 0, mode: Sync, first: NO_PACKET, second: NO_PACKET }
  pure val NEW: History = { posted1: 0, posted2: 0, sent1: 0, sent2: 0, ok1: 0, ok2: 0,
    seen1: false, counted: 0, dropped: 0 }

  // The receive completion of p, and the send completion of one of its ACKs.
  pure def t3Of(p: ProbeId): int = 10 * p + 3
  pure def sendTime(w: Wr): int = 10 * w.probe + (if (w.kind == First) 4 else 5)

  pure def inc(n: int): int = if (n < 2) n + 1 else n
  pure def minOf(xs: Set[int]): int = xs.fold(1000, (m, x) => if (x < m) x else m)

  pure def posted(h: History, k: AckKind): History =
    if (k == First) { ...h, posted1: inc(h.posted1) } else { ...h, posted2: inc(h.posted2) }

  // releaseSendSlot destroys the AH, resets the mode and marks the slot free.
  // The other party can run before the last step. The buffer of a free slot
  // means nothing, so the model empties it.
  pure def clean(slots: SlotId -> Slot, i: SlotId): SlotId -> Slot =
    slots.setBy(i, x => { ...x, ah: 0, mode: Sync })
  pure def free(slots: SlotId -> Slot, i: SlotId): SlotId -> Slot =
    slots.setBy(i, x => { ...x, inUse: false, first: NO_PACKET, second: NO_PACKET })
  pure def release1(slots: SlotId -> Slot, i: SlotId): SlotId -> Slot =
    if (FREE_LAST) clean(slots, i) else free(slots, i)
  pure def release2(slots: SlotId -> Slot, i: SlotId): SlotId -> Slot =
    if (FREE_LAST) free(slots, i) else clean(slots, i)

  def stopSeen: bool = s.stop != NotStopping
  def running: bool = Set(NotStopping, StopChClosed).contains(s.stop)
  def freeSlots: Set[SlotId] = SLOTS.filter(i => not(s.slots.get(i).inUse))

  // Send WRs whose completion nobody has read: the RNIC may use their slots.
  def outstanding: List[Wr] = s.sq.concat(s.cq.select(e => not(e.recv)).foldl(List(), (l, e) => l.append(e.wr)))

  action init = all {
    s' = {
      sq: List(), cq: List(), qpAlive: true, sqStopped: false, wire: Set(), delivered: Set(),
      slots: SLOTS.mapBy(_ => FREE_SLOT),
      poller: Check, polled: 0, pending: List(), sendFailed: false, releasing: 0,
      ring: List(),
      responder: Ready, probe: 0, slot: 0,
      stop: NotStopping,
      repairFailed: false, arrived: Set(), hist: PROBES.mapBy(_ => NEW),
    }
  }

  // ---- the environment

  // The RNIC receives a probe. Probes are alike, so the new one takes the
  // lowest free name.
  action probeArrives: bool = all {
    s.qpAlive,
    PROBES.exclude(s.arrived).size() > 0,
    val p = minOf(PROBES.exclude(s.arrived))
    s' = { ...s, arrived: s.arrived.union(Set(p)),
      cq: s.cq.append({ recv: true, wr: { slot: 0, kind: First, ah: 0, probe: p }, ok: true }) },
  }

  // The RNIC executes the oldest WR: it reads the slot's buffer, sends the ACK
  // and adds a completion. A completion with an error does not tell whether
  // the ACK was sent. One with success says nothing about its delivery. An error
  // can stop the send queue: every WR is then flushed, that is, it completes
  // with an error and is not sent.
  action rnicSends(ok: bool, sent: bool, arrives: bool, stops: bool): bool = all {
    s.qpAlive,
    s.sq.length() > 0,
    ok implies sent,
    FAILURES or ok,
    arrives implies sent,
    LOSSES or arrives == sent,
    s.sqStopped implies not(sent) and stops,
    stops implies not(ok),
    val w = s.sq.head()
    val x = s.slots.get(w.slot)
    val ack = { kind: w.kind, pkt: if (w.kind == First) x.first else x.second, ah: w.ah, probe: w.probe }
    s' = { ...s, sq: s.sq.tail(), cq: s.cq.append({ recv: false, wr: w, ok: ok }), sqStopped: stops,
      wire: if (sent) s.wire.union(Set(ack)) else s.wire,
      delivered: if (arrives) s.delivered.union(Set((w.kind, w.probe))) else s.delivered,
      hist: s.hist.setBy(w.probe, h =>
        if (w.kind == First) { ...h, sent1: if (sent) inc(h.sent1) else h.sent1, ok1: if (ok) inc(h.ok1) else h.ok1 }
        else { ...h, sent2: if (sent) inc(h.sent2) else h.sent2, ok2: if (ok) inc(h.ok2) else h.ok2 }) },
  }

  action rnicStep: bool = {
    nondet ok = oneOf(Set(true, false))
    nondet sent = oneOf(Set(true, false))
    nondet arrives = oneOf(Set(true, false))
    nondet stops = oneOf(Set(true, false))
    rnicSends(ok, sent, arrives, stops)
  }

  // A finished probe is forgotten, so that a new one can take its name.
  action recycle(p: ProbeId): bool = all {
    RECYCLE,
    finished(p),
    s' = { ...s, arrived: s.arrived.exclude(Set(p)), hist: s.hist.set(p, NEW),
      wire: s.wire.filter(w => w.probe != p), delivered: s.delivered.filter(d => d._2 != p) },
  }

  // ---- the CQ poller

  def ringAccepts: bool = s.ring.length() < RING_CAPACITY

  // Read one completion and handle it. A probe goes into the event ring. The
  // completion of an ACK is handled by the mode of its slot alone.
  action pollerTakes: bool = all {
    s.poller == Check and running or s.poller == InPoll and s.polled < POLL_BATCH,
    s.releasing == 0,
    s.cq.length() > 0,
    val e = s.cq.head()
    val w = e.wr
    all {
      e.recv implies ringAccepts or DROP_WHEN_FULL,
      val read = { ...s, cq: if (POLL_CONSUMES) s.cq.tail() else s.cq, poller: InPoll, polled: s.polled + 1,
        sendFailed: s.sendFailed or not(e.ok) }
      s' =
        if (e.recv) {
          if (ringAccepts) { ...read, ring: s.ring.append(w.probe) }
          else { ...read, hist: s.hist.setBy(w.probe, h => { ...h, dropped: inc(h.dropped) }) }
        } else if (s.slots.get(w.slot).mode == AsyncFirst) {
          if (e.ok or not(CHECK_STATUS)) { ...read,
            pending: if (SECOND_AFTER_FIRST) s.pending.append({ slot: w.slot, t4: sendTime(w) }) else s.pending,
            releasing: if (KEEP_SLOT) 0 else w.slot,
            hist: s.hist.setBy(w.probe, h => { ...h, seen1: h.seen1 or e.ok }) }
          else { ...read, releasing: if (RELEASES.contains("first")) w.slot else 0,
            hist: s.hist.setBy(w.probe, h => { ...h, counted: inc(h.counted) }) }
        } else if (s.slots.get(w.slot).mode == AsyncSecond) { ...read,
          releasing: if (RELEASES.contains("second")) w.slot else 0,
          hist: if (e.ok) s.hist else s.hist.setBy(w.probe, h => { ...h, counted: inc(h.counted) }) }
        // A synchronous send: its result would go to the mailbox.
        else { ...read, releasing: w.slot }
    },
  }

  // The two steps of releaseSendSlot. A negative number marks the second one.
  action pollerCleans: bool = all {
    s.releasing > 0,
    s' = { ...s, slots: release1(s.slots, s.releasing), releasing: -s.releasing },
  }

  action pollerFrees: bool = all {
    s.releasing < 0,
    s' = { ...s, slots: release2(s.slots, -s.releasing), releasing: 0 },
  }

  // The poll ends when it has read a full batch or finds nothing more.
  action pollerEndsPoll: bool = all {
    s.poller == InPoll,
    s.releasing == 0,
    s.polled == POLL_BATCH or s.cq.length() == 0,
    not(REPAIR and s.sendFailed),
    s' = { ...s, polled: 0, sendFailed: false, poller: if (s.pending.length() > 0) Flush else Check },
  }

  // The same after an error: before anything else is posted, the poller looks at
  // the state of the QP and moves it from SQE to RTS. Either call can fail.
  action pollerRepairs(done: bool): bool = all {
    REPAIR,
    s.poller == InPoll,
    s.releasing == 0,
    s.sendFailed,
    s.polled == POLL_BATCH or s.cq.length() == 0,
    s.sqStopped or done,
    s' = { ...s, polled: 0, sendFailed: false, poller: if (s.pending.length() > 0) Flush else Check,
      sqStopped: s.sqStopped and not(done), repairFailed: not(done) },
  }

  // Post the second ACK of the next slot, with T4. Without an AH, or if
  // ibv_post_send rejects it, the pair has failed.
  action pollerPostsSecond(accepted: bool): bool = all {
    s.poller == Flush,
    s.releasing == 0,
    FAILURES or accepted,
    val i = s.pending.head().slot
    val x = s.slots.get(i)
    val t4 = if (not(STAMP_T4)) 0 else if (T4_PER_SLOT) s.pending.head().t4
      else s.pending[s.pending.length() - 1].t4
    val p = x.second.probe
    val done = { ...s, pending: s.pending.tail(), poller: if (s.pending.length() > 1) Flush else Check }
    val postable = accepted and x.ah != 0
    s' = { ...done,
      slots: if (x.ah == 0) s.slots
        else s.slots.set(i, { ...x, second: { ...x.second, t4: t4 }, mode: AsyncSecond }),
      sq: if (postable) s.sq.append({ slot: i, kind: Second, ah: x.ah, probe: p }) else s.sq,
      releasing: if (not(postable) and RELEASES.contains("flush")) i else 0,
      hist: if (p == 0) s.hist else s.hist.setBy(p, h =>
        if (postable) posted(h, Second) else { ...h, counted: inc(h.counted) }) },
  }

  // The poller reads the running flag before each poll.
  action pollerExits: bool = all {
    s.poller == Check,
    s.releasing == 0,
    not(running),
    s' = { ...s, poller: Exited },
  }

  action pollerStep: bool = any {
    pollerTakes,
    pollerCleans,
    pollerFrees,
    pollerEndsPoll,
    nondet done = oneOf(Set(true, false))
    pollerRepairs(done),
    nondet accepted = oneOf(Set(true, false))
    pollerPostsSecond(accepted),
    pollerExits,
  }

  // ---- the responder goroutine

  // Take the next probe from the event ring.
  action responderTakes: bool = all {
    s.responder == Ready,
    not(stopSeen),
    s.ring.length() > 0,
    s' = { ...s, responder: Trying, probe: s.ring.head(), ring: s.ring.tail() },
  }

  action responderStops: bool = all {
    s.responder == Ready,
    stopSeen,
    s' = { ...s, responder: Stopped },
  }

  // allocSendSlot takes the first free slot.
  action responderAllocates: bool = all {
    s.responder == Trying,
    freeSlots.size() > 0,
    val i = minOf(freeSlots)
    s' = { ...s, responder: Allocated, slot: i, slots: s.slots.setBy(i, x => { ...x, inUse: true }) },
  }

  // Drop the probe before a WR was accepted, and go on with the next one.
  def droppedNow: State = { ...s, responder: Ready, probe: 0, slot: 0,
    hist: s.hist.setBy(s.probe, h => { ...h, dropped: inc(h.dropped) }) }

  // Every slot is in use, and the deadline of 1 s passes.
  action responderGivesUp: bool = all {
    BOUNDED_WAIT,
    s.responder == Trying,
    freeSlots.size() == 0,
    s' = droppedNow,
  }

  // The same, but a stop ends the wait.
  action responderStopsTrying: bool = all {
    STOP_ENDS_WAIT,
    s.responder == Trying,
    freeSlots.size() == 0,
    stopSeen,
    s' = droppedNow,
  }

  // Create the AH, write both ACKs into the slot and set its mode.
  action responderPrepares: bool = all {
    s.responder == Allocated,
    val pkt = { probe: s.probe, t3: t3Of(s.probe), t4: 0 }
    s' = { ...s, responder: Prepared, slots: s.slots.setBy(s.slot, x =>
      { ...x, ah: s.probe, first: pkt, second: pkt, mode: if (PUBLISH_FIRST) AsyncFirst else x.mode }) },
  }

  // ibv_create_ah fails: there is nothing on the slot yet.
  action responderHasNoAh: bool = all {
    FAILURES,
    s.responder == Allocated,
    s' = { ...droppedNow, slots: if (RELEASES.contains("ah")) free(s.slots, s.slot) else s.slots },
  }

  // Post the first ACK. The slot belongs to the RNIC and the poller now.
  action responderPosts: bool = all {
    s.responder == Prepared,
    val w = { slot: s.slot, kind: First, ah: s.slots.get(s.slot).ah, probe: s.probe }
    val one = posted(s.hist.get(s.probe), First)
    val after = if (not(PUBLISH_FIRST)) Posted else if (ASYNC) Ready else Awaiting
    s' = { ...s, responder: after,
      probe: if (after == Ready) 0 else s.probe, slot: if (after == Ready) 0 else s.slot,
      sq: if (SECOND_AFTER_FIRST) s.sq.append(w) else s.sq.append(w).append({ ...w, kind: Second }),
      hist: s.hist.set(s.probe, if (SECOND_AFTER_FIRST) one else posted(one, Second)) },
  }

  // ibv_post_send rejects it: no completion will come, so the responder still
  // owns the slot and gives it back.
  action responderIsRejected: bool = all {
    FAILURES,
    s.responder == Prepared,
    s' = if (RELEASES.contains("post")) { ...s, responder: Rejected } else droppedNow,
  }

  action responderCleans: bool = all {
    s.responder == Rejected,
    s' = { ...s, responder: Cleaned, slots: release1(s.slots, s.slot) },
  }

  action responderFrees: bool = all {
    s.responder == Cleaned,
    s' = { ...droppedNow, slots: release2(s.slots, s.slot) },
  }

  // Only without PUBLISH_FIRST: the mode follows the post.
  action responderPublishes: bool = all {
    s.responder == Posted,
    s' = { ...s, responder: Ready, probe: 0, slot: 0,
      slots: s.slots.setBy(s.slot, x => { ...x, mode: AsyncFirst }) },
  }

  // Only without ASYNC: wait until the poller has read the completion.
  action responderHasWaited: bool = all {
    s.responder == Awaiting,
    s.hist.get(s.probe).seen1 or s.hist.get(s.probe).counted > 0,
    s' = { ...s, responder: Ready, probe: 0, slot: 0 },
  }

  // Every step of the responder except the one that needs the clock.
  action responderStep: bool = any {
    responderTakes, responderStops, responderAllocates, responderStopsTrying, responderPrepares,
    responderHasNoAh, responderPosts, responderIsRejected, responderCleans, responderFrees,
    responderPublishes, responderHasWaited,
  }

  // ---- stopping: the responder first, then the poller, then the QP

  action requestStop: bool = all {
    s.stop == NotStopping,
    s' = { ...s, stop: StopChClosed },
  }

  action clearRunning: bool = all {
    s.stop == StopChClosed,
    JOIN_THREADS implies s.responder == Stopped,
    s' = { ...s, stop: RunningCleared },
  }

  pure def noAhs(slots: SlotId -> Slot): SlotId -> Slot = SLOTS.mapBy(i => { ...slots.get(i), ah: 0 })

  action joinPoller: bool = all {
    s.stop == RunningCleared,
    JOIN_THREADS implies s.poller == Exited,
    s' = { ...s, stop: PollerJoined, slots: if (AHS_AFTER_QP) s.slots else noAhs(s.slots) },
  }

  // The WRs and completions of the QP go with it. If the call fails, the RNIC
  // may still execute them.
  action destroyQp(done: bool): bool = all {
    s.stop == PollerJoined,
    FAILURES or done,
    s' = if (done) { ...s, stop: QpDestroyed, qpAlive: false, sq: List(), cq: List() }
         else { ...s, stop: QpKept },
  }

  action destroyRest: bool = all {
    Set(QpDestroyed, QpKept).contains(s.stop),
    s' = { ...s, stop: Destroyed,
      slots: if (s.stop == QpDestroyed and AHS_AT_STOP or s.stop == QpKept and not(KEEP_AHS)) noAhs(s.slots) else s.slots },
  }

  // Every step of stopping except the request, which may never come.
  action stopStep: bool = any {
    clearRunning,
    joinPoller,
    nondet done = oneOf(Set(true, false))
    destroyQp(done),
    destroyRest,
  }

  action step = any {
    probeArrives,
    rnicStep,
    nondet p = oneOf(PROBES)
    recycle(p),
    pollerStep,
    responderStep,
    responderGivesUp,
    requestStop,
    stopStep,
  }

  // ----------------------------------------------------------------- safety

  pure def count(l: List[int], x: int): int = l.select(y => y == x).length()

  // Who relies on slot i: each WR that is outstanding, the responder, the
  // second ACK that waits for the end of a poll, and the poller that frees it.
  def claims(i: SlotId): int =
    outstanding.select(w => w.slot == i).length()
      + (if (s.slot == i) 1 else 0)
      + s.pending.select(x => x.slot == i).length()
      + (if (s.releasing == i or s.releasing == -i) 1 else 0)

  // p is with someone who still has to do something for it.
  def underWay(p: ProbeId): bool = or {
    s.cq.select(e => e.wr.probe == p).length() > 0,
    s.sq.select(w => w.probe == p).length() > 0,
    count(s.ring, p) > 0,
    s.probe == p,
    s.pending.select(x => s.slots.get(x.slot).second.probe == p).length() > 0,
  }
  def finished(p: ProbeId): bool = s.arrived.contains(p) and not(underWay(p))

  // The second ACK is posted only after the poller has read the successful
  // completion of the first ACK of the same probe.
  val AckCausality: bool = PROBES.forall(p =>
    s.hist.get(p).posted2 > 0 implies (s.hist.get(p).seen1 and s.hist.get(p).ok1 == 1))

  // Every ACK on the wire carries the timestamps of the probe that it answers:
  // T3 in both, and T4, of that pair's own first ACK, in the second. None is 0,
  // except T4 in the first ACK.
  val TimestampConsistency: bool = s.wire.forall(w =>
    w.pkt == { probe: w.probe, t3: t3Of(w.probe), t4: if (w.kind == First) 0 else 10 * w.probe + 4 })

  // Every ACK goes to the prober that sent the probe.
  val AddressedToProber: bool = s.wire.forall(w => w.ah == w.probe)

  // Each ACK of a received probe is posted, sent and completed with success at
  // most once.
  val AtMostOnceAck: bool = PROBES.forall(p => {
    val h = s.hist.get(p)
    Set(h.posted1, h.posted2, h.sent1, h.sent2, h.ok1, h.ok2).forall(n => n <= 1)
  })

  // At most one party relies on a slot. In particular a slot has at most one
  // outstanding WR.
  val ExclusiveSlotOwnership: bool = SLOTS.forall(i => claims(i) <= 1)

  // A slot that somebody relies on cannot be allocated, and the buffer of an
  // outstanding WR still holds the ACK that was posted.
  val NoPrematureReuse: bool = and {
    SLOTS.forall(i => claims(i) > 0 implies s.slots.get(i).inUse),
    outstanding.indices().forall(j => {
      val w = outstanding[j]
      val x = s.slots.get(w.slot)
      (if (w.kind == First) x.first else x.second).probe == w.probe
    }),
  }

  // The other direction: a slot that is in use has somebody who will free it.
  val NoLeakedSlot: bool = SLOTS.forall(i => (s.qpAlive and s.slots.get(i).inUse) implies claims(i) > 0)

  // The AH of an outstanding WR exists, and is the one the WR was posted with.
  val AhOutlivesWr: bool = outstanding.indices().forall(j =>
    s.slots.get(outstanding[j].slot).ah == outstanding[j].ah)

  // The send queue, which has one entry per slot, always has room.
  val SendQueueHasRoom: bool = outstanding.length() <= SLOTS.size()

  // No probe vanishes. One that nobody works on was either answered, or
  // counted as a failed pair, or dropped, which is counted or logged too:
  // exactly one of these.
  val EveryProbeAccounted: bool = PROBES.forall(p => {
    val h = s.hist.get(p)
    and {
      h.ok2 + h.counted + h.dropped <= 1,
      (finished(p) and s.qpAlive) implies h.ok2 + h.counted + h.dropped == 1,
    }
  })

  // A send queue that stopped is noticed: the error that tells the poller is in
  // the CQ or was read in this poll, or the last repair failed. In that case
  // the next send fails and leads to the next one.
  val StoppedQueueNoticed: bool = (s.sqStopped and s.qpAlive) implies or {
    s.sendFailed,
    s.cq.select(e => not(e.ok)).length() > 0,
    s.repairFailed,
  }

  // The QP and the AHs go only when nobody uses them.
  val NoUseAfterDestroy: bool =
    Set(QpDestroyed, QpKept, Destroyed).contains(s.stop) implies (s.responder == Stopped and s.poller == Exited)

  // A stop leaves no AH behind, unless the QP could not be destroyed.
  val NoAhAfterDestroy: bool =
    (s.stop == Destroyed and not(s.qpAlive)) implies SLOTS.forall(i => s.slots.get(i).ah == 0)

  // --------------------------------------------------------------- liveness

  // The assumptions. The threads get to run:
  temporal PollerRuns: bool = pollerStep.weakFair(s)
  temporal ResponderRuns: bool = responderStep.weakFair(s)
  temporal StopRuns: bool = stopStep.weakFair(s)
  // The deadline of the wait for a slot passes:
  temporal DeadlinePasses: bool = responderGivesUp.weakFair(s)
  // The RNIC completes every WR, with success or an error:
  temporal SendsComplete: bool = rnicStep.weakFair(s)

  temporal ProbesHandled: bool = and {
    always(s.probe != 0 implies eventually(s.probe == 0)),
    PROBES.forall(p => always(count(s.ring, p) > 0 implies eventually(count(s.ring, p) == 0 or stopSeen))),
  }
  temporal SlotsReturn: bool = SLOTS.forall(i =>
    always(s.slots.get(i).inUse implies eventually(not(s.slots.get(i).inUse) or stopSeen)))
  // The same for the slots that the responder has handed over.
  temporal PostedSlotsReturn: bool = SLOTS.forall(i =>
    always((s.slots.get(i).inUse and s.slot != i) implies eventually(not(s.slots.get(i).inUse) or stopSeen)))
  temporal Finished: bool = PROBES.forall(p =>
    always(s.arrived.contains(p) implies eventually(finished(p) or stopSeen)))
  temporal Answered: bool = PROBES.forall(p => always(s.arrived.contains(p) implies
    eventually(s.hist.get(p).ok2 > 0 or s.hist.get(p).dropped > 0 or stopSeen)))
  temporal TornDown: bool = always(stopSeen implies eventually(s.stop == Destroyed))

  // The responder gets done with every probe that it took, and takes the next
  // one, although no send may ever complete and the poller may never run
  // again: there is no assumption about either. It may need the deadline.
  temporal NonBlockingResponder: bool = (ResponderRuns and DeadlinePasses) implies ProbesHandled

  // Every slot returns to the free pool, unless the agent stops.
  temporal EventualReclamation: bool =
    (PollerRuns and ResponderRuns and SendsComplete) implies SlotsReturn

  // The poller alone returns the slots that were posted, also when the
  // responder is stuck and the event ring is full.
  temporal ReclamationByPoller: bool = (PollerRuns and SendsComplete) implies PostedSlotsReturn

  // A send queue that stopped runs again, or the attempt to restart it failed.
  // The next failed send makes the next attempt.
  temporal EventualRepair: bool = PollerRuns implies
    always(s.sqStopped implies eventually(not(s.sqStopped) or s.repairFailed or stopSeen))

  // Every probe that arrives is answered, counted or dropped in the end.
  temporal EventualOutcome: bool =
    (PollerRuns and ResponderRuns and SendsComplete and DeadlinePasses) implies Finished

  // If no verb and no send fails, both ACKs of every probe that is not dropped
  // are sent. They may still be lost in the network.
  temporal EventualAnswer: bool =
    (PollerRuns and ResponderRuns and SendsComplete and DeadlinePasses) implies Answered

  // A stop ends with everything destroyed, although no send may ever complete
  // and without the deadline.
  temporal EventualTeardown: bool = (PollerRuns and ResponderRuns and StopRuns) implies TornDown

  // The claims with one assumption left out: each is false.
  temporal HandledWithoutDeadline: bool = ResponderRuns implies ProbesHandled
  temporal ReclaimedWithoutCompletions: bool = (PollerRuns and ResponderRuns) implies SlotsReturn
  temporal ReclaimedWithoutPoller: bool = (ResponderRuns and SendsComplete) implies SlotsReturn

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  // Two pairs are in flight, one with its second ACK and one with its first.
  val NeverInterleaves: bool = not(s.sq.select(w => w.kind == Second).length() > 0
    and s.sq.select(w => w.kind == First).length() > 0)
  // One poll reads the completions of two first ACKs.
  val NeverTwoPending: bool = s.pending.length() < 2
  // The poller reads the completion while the responder is with the next probe.
  val NeverParallel: bool = not(s.poller == Flush and s.responder == Prepared)
  val NeverOutOfSlots: bool = not(s.responder == Trying and freeSlots.size() == 0)
  val NeverRingDrop: bool = not(PROBES.exists(p => s.hist.get(p).dropped > 0 and s.hist.get(p).posted1 == 0
    and s.ring.length() == RING_CAPACITY and s.poller == InPoll))
  // A stop finds a pair half done, whose second ACK is never sent.
  val NeverStopCutsPair: bool = not(s.stop == Destroyed and PROBES.exists(p =>
    s.hist.get(p).ok1 == 1 and s.hist.get(p).posted2 == 0 and s.hist.get(p).counted == 0))
  val NeverAllAnswered: bool = not(PROBES.forall(p => s.hist.get(p).ok2 == 1))
  // The completion reports an error although the ACK was sent.
  val NeverSentButFailed: bool = PROBES.forall(p => s.hist.get(p).sent2 == s.hist.get(p).ok2)
  // An error stops the send queue while a second ACK waits to be posted.
  val NeverStopped: bool = not(s.sqStopped and s.pending.length() > 0)
  val NeverDestroyed: bool = s.stop != Destroyed
  // Not a property: a send completion says nothing about the delivery.
  val SuccessMeansDelivered: bool = PROBES.forall(p => and {
    s.hist.get(p).ok1 > 0 implies s.delivered.contains((First, p)),
    s.hist.get(p).ok2 > 0 implies s.delivered.contains((Second, p)),
  })
}

// ---------------------------------------------------------------- instances

// The implementation: three probes compete for two slots, and anything may fail.
module responder {
  import responder_ack(PROBES = Set(1, 2, 3), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// The same with endless probes, for liveness.
module responder_endless {
  import responder_ack(PROBES = Set(1, 2, 3), SLOTS = Set(1), RING_CAPACITY = 1, POLL_BATCH = 2,
    RECYCLE = true, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// An event ring that is too small for a burst.
module tiny_ring {
  import responder_ack(PROBES = Set(1, 2, 3), SLOTS = Set(1), RING_CAPACITY = 1, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// No verb and no send fails.
module no_failures {
  import responder_ack(PROBES = Set(1, 2, 3), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = false, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// The network loses ACKs.
module lossy_network {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = true, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// A provider that returns a completion again and again, as some versions of
// rdma_rxe do in the extended API.
module repeated_completions {
  import responder_ack(PROBES = Set(1), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = false,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// The implementation without one mechanism.

// Post both ACKs at once.
module eager_second {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = false, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Post the second ACK even if the first one failed.
module unchecked_status {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = false, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Leave T4 as it was staged.
module unstamped_t4 {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = false, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Keep one T4 for all slots of a poll.
module shared_t4 {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = false,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Free the slot as soon as the first ACK completed.
module early_release {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = false, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Set the slot's mode after the post.
module late_mode {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = false, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Mark a slot free before its AH and mode are cleared.
module free_before_clean {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = false, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Wait for the completion of the first ACK, as a synchronous send does.
module sync_wait {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = false,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Wait for a free slot without a deadline.
module endless_wait {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = false, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Do not look for a stop while waiting for a slot.
module deaf_wait {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = false, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// The poller waits until the event ring has room.
module blocking_ring {
  import responder_ack(PROBES = Set(1, 2, 3), SLOTS = Set(1), RING_CAPACITY = 1, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = false, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Destroy the QP while the threads may still run.
module no_join {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = false,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Destroy the last AHs before the QP.
module ahs_before_qp {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = false, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Destroy them although the QP could not be destroyed.
module ahs_despite_qp {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = false, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Leave the AHs of the slots still in use when the queue goes.
module ahs_left {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = false, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Leave the send queue stopped.
module no_repair {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = false,
    RELEASES = Set("ah", "post", "first", "flush", "second")).*
}

// Keep the slot when ibv_create_ah failed.
module leak_without_ah {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("post", "first", "flush", "second")).*
}

// Keep the slot when the first ACK was rejected.
module leak_rejected_first {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "first", "flush", "second")).*
}

// Keep the slot when the first ACK completed with an error.
module leak_failed_first {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "flush", "second")).*
}

// Keep the slot when the second ACK was rejected.
module leak_rejected_second {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "second")).*
}

// Keep the slot when the second ACK completed.
module leak_finished_pair {
  import responder_ack(PROBES = Set(1, 2), SLOTS = Set(1, 2), RING_CAPACITY = 2, POLL_BATCH = 2,
    RECYCLE = false, FAILURES = true, LOSSES = false, POLL_CONSUMES = true,
    SECOND_AFTER_FIRST = true, CHECK_STATUS = true, STAMP_T4 = true, T4_PER_SLOT = true,
    KEEP_SLOT = true, PUBLISH_FIRST = true, FREE_LAST = true, ASYNC = true,
    BOUNDED_WAIT = true, STOP_ENDS_WAIT = true, DROP_WHEN_FULL = true, JOIN_THREADS = true,
    AHS_AFTER_QP = true, KEEP_AHS = true, AHS_AT_STOP = true, REPAIR = true,
    RELEASES = Set("ah", "post", "first", "flush")).*
}
