// CQ polling: how a completion gets from the completion queue (CQ) of the RNIC
// through the Zig poller thread and the event ring to the Go consumer, while
// either side sleeps whenever it has nothing to do, and how both are stopped.
//
// The model is independent of the model of the probe life cycle (lean/): a completion here is only an
// identity, not a probe or an ACK. CQ_POLLING.md in this directory explains the
// properties, the assumptions and the mapping to the code; checks.json lists
// every check with its expected outcome.
//
// Four parties take steps in any order: the RNIC with its driver and the kernel
// (the environment), the poller thread, the Go consumer and the goroutine that
// stops both. A step is one call whose effect another party can see.

module cq_polling {

  // ------------------------------------------------------------------ types

  type CompletionId = int

  // Where the poller thread is. Check reads the running flag. Drain is between
  // two polls of the CQ, and InPoll inside one.
  type PollerAt = Check | Arm | Drain | InPoll | Notify | WaitEvent | BusySleep | Exited

  // Where the Go consumer is. Starting has not read the queue's mode yet.
  type ConsumerAt = Starting | Polling | Handling | Idle | Stopped

  // Where the stopping goroutine is: the names say what it has done last.
  type StopAt = NotStopping | StopChClosed | RunningCleared | WakeWritten | PollerJoined | Destroyed

  type State = {
    // The RNIC, its driver and the kernel.
    cq: List[CompletionId],       // completions that nobody has read
    armed: bool,                  // the next completion raises an event
    inFlight: int,                // events raised, but not readable yet
    channel: int,                 // events readable from the completion channel
    // The poller thread.
    poller: PollerAt,
    usesEvents: bool,             // event mode; false in busy mode
    polled: int,                  // completions read in this poll of the CQ
    pushed: bool,                 // put into the ring, but not notified yet
    unacked: bool,                // an event was read, but not acknowledged
    // Between the poller and the consumer.
    ring: List[CompletionId],
    eventfd: bool,                // the counter of the ring's eventfd is not 0
    // The Go consumer.
    consumer: ConsumerAt,
    onEventfd: bool,              // it sleeps on the eventfd, not on a timer
    batch: List[CompletionId],    // taken from the ring, but not handled yet
    waiterClosed: bool,
    // The stopping goroutine.
    stop: StopAt,
    running: bool,                // the poller's flag
    wakeFd: bool,                 // the poller's shutdown eventfd was written
    // History, which no step reads (except to recycle a completion).
    arrived: Set[CompletionId],
    taken: CompletionId -> int,   // times the poller has read it, up to 2
    handled: CompletionId -> int, // times the consumer has handled it, up to 2
    dropped: Set[CompletionId],   // found the ring full
    armedThisTurn: bool,          // the poller armed since it last woke up
    emptyAfterArm: bool,          // and has found the CQ empty after that
  }

  // -------------------------------------------------------------- constants

  // The size of the instance. A silent completion gives the consumer nothing:
  // a send completion, or a receive completion that the poller discards.
  const RECVS: Set[CompletionId]
  const SILENT: Set[CompletionId]
  const RING_CAPACITY: int
  const CONSUMER_BATCH: int
  // One poll of the CQ reads at most this many completions.
  const POLL_BATCH: int
  // The environment holds back a step that would raise one more event than this.
  const MAX_EVENTS: int
  // The modes in which the queue may start: true is event mode.
  const START_MODES: Set[bool]
  // A processed completion makes room for a new one: executions are infinite.
  const RECYCLE: bool

  // What the environment may do or provide.
  const ARM_CAN_FAIL: bool       // ibv_req_notify_cq can fail after the start
  const EVENTS_CAN_BE_LOST: bool // an armed CQ can fail to raise its event
  const POLL_CONSUMES: bool      // reading a completion removes it from the CQ
  const HAS_WAKE_FD: bool        // the poller's shutdown eventfd exists
  const HAS_RING_FD: bool        // the ring's eventfd exists
  const HAS_TIMEOUT: bool        // the poller's sleep in poll() ends after 100 ms

  // Mechanisms of the implementation. Every one is true in it; without any one
  // of them a property is violated.
  const ARM_FIRST: bool          // arm the CQ, then drain it
  const DRAIN_UNTIL_EMPTY: bool  // read the CQ until it is empty
  const NOTIFY_EACH_POLL: bool   // write the ring's eventfd after each poll of the CQ
  const STOP_ENDS_DRAIN: bool    // read the running flag before each poll of the CQ
  const NOTIFY_IN_BUSY: bool     // write the ring's eventfd in busy mode too
  const POLL_UNTIL_EMPTY: bool   // the consumer sleeps only after an empty poll
  const ACK_EVENTS: bool         // acknowledge every event that was read
  const CLOSE_WAITER: bool       // stopping wakes the consumer
  const JOIN_POLLER: bool        // the poller has exited before the CQ goes

  pure val ALL: Set[CompletionId] = RECVS.union(SILENT)

  // ------------------------------------------------------------------ steps

  var s: State

  pure def inc(n: int): int = if (n < 2) n + 1 else n
  pure def raised(s: State): int = s.inFlight + s.channel

  // createQueue arms once to find out whether the provider can do it.
  action init = {
    nondet events = oneOf(START_MODES)
    s' = {
      cq: List(), armed: events, inFlight: 0, channel: 0,
      poller: Check, usesEvents: events, polled: 0, pushed: false, unacked: false,
      ring: List(), eventfd: false,
      consumer: Starting, onEventfd: false, batch: List(), waiterClosed: false,
      stop: NotStopping, running: true, wakeFd: false,
      arrived: Set(), taken: ALL.mapBy(_ => 0), handled: ALL.mapBy(_ => 0), dropped: Set(),
      armedThisTurn: false, emptyAfterArm: false,
    }
  }

  // ---- the environment

  // The RNIC adds a completion. An armed CQ raises one event for it, which
  // becomes readable later. Until the CQ is destroyed this can always happen.
  action complete(c: CompletionId): bool = all {
    not(s.arrived.contains(c)),
    s.stop != Destroyed,
    s.armed implies raised(s) < MAX_EVENTS,
    s' = { ...s, cq: s.cq.append(c), arrived: s.arrived.union(Set(c)), armed: false,
      inFlight: if (s.armed) s.inFlight + 1 else s.inFlight },
  }

  // The same, but the provider fails to raise the event.
  action completeSilently(c: CompletionId): bool = all {
    EVENTS_CAN_BE_LOST,
    s.armed,
    not(s.arrived.contains(c)),
    s.stop != Destroyed,
    s' = { ...s, cq: s.cq.append(c), arrived: s.arrived.union(Set(c)), armed: false },
  }

  // An event reaches the completion channel, whose descriptor turns readable.
  action deliverEvent: bool = all {
    s.inFlight > 0,
    s' = { ...s, inFlight: s.inFlight - 1, channel: s.channel + 1 },
  }

  // A processed completion is forgotten, so that a new one can take its name.
  action recycle(c: CompletionId): bool = all {
    RECYCLE,
    done(c),
    s' = { ...s, arrived: s.arrived.exclude(Set(c)), dropped: s.dropped.exclude(Set(c)),
      taken: s.taken.set(c, 0), handled: s.handled.set(c, 0) },
  }

  // ---- the poller thread

  // Both loops read the running flag at the top.
  action pollerCheck: bool = all {
    s.poller == Check,
    s' = { ...s, poller:
      if (not(s.running)) Exited else if (s.usesEvents and ARM_FIRST) Arm else Drain },
  }

  // ibv_req_notify_cq asks for one event for the next completion. A provider
  // may raise it at once if the CQ holds completions already; that is not
  // guaranteed, so both can happen.
  action pollerArm(atOnce: bool): bool = all {
    s.poller == Arm,
    atOnce implies s.cq.length() > 0 and raised(s) < MAX_EVENTS,
    s' = { ...s, armed: not(atOnce), inFlight: if (atOnce) s.inFlight + 1 else s.inFlight,
      poller: if (ARM_FIRST) Drain else WaitEvent,
      armedThisTurn: true, emptyAfterArm: false },
  }

  // It fails: the poller changes to busy mode for good. The CQ keeps the state
  // it had. The consumer is not told.
  action pollerArmFails: bool = all {
    ARM_CAN_FAIL,
    s.poller == Arm,
    s' = { ...s, usesEvents: false, poller: Check },
  }

  // Where the poller goes at the end of a drain.
  def afterDrain: PollerAt = if (not(s.usesEvents)) BusySleep else if (ARM_FIRST) WaitEvent else Arm
  def notifies: bool = s.usesEvents or NOTIFY_IN_BUSY

  // Where it goes after a poll that read something, and its notification.
  def afterPoll: PollerAt = if (NOTIFY_EACH_POLL and DRAIN_UNTIL_EMPTY) Drain else afterDrain
  def seesStop: bool = STOP_ENDS_DRAIN and not(s.running)

  // Read one completion: the first of a poll, or the next one. One of the
  // consumer's goes into the ring, or is dropped if the ring is full.
  action pollerTake: bool = all {
    or {
      s.poller == Drain and not(seesStop),
      s.poller == InPoll and s.polled < POLL_BATCH,
    },
    s.cq.length() > 0,
    val c = s.cq.head()
    val isPush = RECVS.contains(c) and s.ring.length() < RING_CAPACITY
    s' = { ...s,
      cq: if (POLL_CONSUMES) s.cq.tail() else s.cq,
      taken: s.taken.setBy(c, inc),
      ring: if (isPush) s.ring.append(c) else s.ring,
      dropped: if (RECVS.contains(c) and not(isPush)) s.dropped.union(Set(c)) else s.dropped,
      pushed: s.pushed or isPush,
      polled: s.polled + 1, poller: InPoll },
  }

  // A poll ends when it has read a full batch or finds nothing more. The next
  // one follows, after the notification if this one filled the ring.
  action pollerEndsPoll: bool = all {
    s.poller == InPoll,
    s.polled == POLL_BATCH or s.cq.length() == 0,
    val now = NOTIFY_EACH_POLL or not(DRAIN_UNTIL_EMPTY)
    s' = { ...s, polled: 0, pushed: s.pushed and notifies,
      poller: if (not(now)) Drain else if (s.pushed and notifies) Notify else afterPoll },
  }

  // The poll that finds the CQ empty ends the drain.
  action pollerFindsEmpty: bool = all {
    s.poller == Drain,
    not(seesStop),
    s.cq.length() == 0,
    s' = { ...s, poller: if (s.pushed) Notify else afterDrain, emptyAfterArm: s.armedThisTurn },
  }

  // So does a stop. The poller does not sleep then: the CQ may not be empty.
  action pollerSeesStop: bool = all {
    s.poller == Drain,
    seesStop,
    s' = { ...s, poller: Exited },
  }

  // One write to the ring's eventfd for everything pushed since the last one.
  action pollerNotify: bool = all {
    s.poller == Notify,
    s' = { ...s, eventfd: HAS_RING_FD, pushed: false, poller: afterPoll },
  }

  // poll() returns because a descriptor is readable. An event is read and
  // acknowledged; the shutdown eventfd is never read, so it stays readable.
  action pollerWakes: bool = all {
    s.poller == WaitEvent,
    s.channel > 0 or s.wakeFd,
    s' = { ...s, channel: if (s.channel > 0) s.channel - 1 else 0,
      unacked: s.unacked or (s.channel > 0 and not(ACK_EVENTS)),
      poller: Check, armedThisTurn: false, emptyAfterArm: false },
  }

  // poll() returns after 100 ms, or early because of a signal.
  action pollerTimesOut: bool = all {
    HAS_TIMEOUT,
    s.poller == WaitEvent,
    s' = { ...s, poller: Check, armedThisTurn: false, emptyAfterArm: false },
  }

  // The sleep of 50 us in busy mode ends.
  action pollerSleepEnds: bool = all {
    s.poller == BusySleep,
    s' = { ...s, poller: Check },
  }

  // Every step of the poller except the timeout.
  action pollerStep: bool = any {
    pollerCheck,
    nondet atOnce = oneOf(Set(true, false))
    pollerArm(atOnce),
    pollerArmFails,
    pollerTake,
    pollerEndsPoll,
    pollerFindsEmpty,
    pollerSeesStop,
    pollerNotify,
    pollerWakes,
    pollerSleepEnds,
  }

  // ---- the Go consumer

  def stopSeen: bool = s.stop != NotStopping

  // The consumer follows the mode that the queue had when it was created. The
  // poller runs already, so it may have changed to busy mode before or after.
  action consumerStarts: bool = all {
    s.consumer == Starting,
    s' = { ...s, consumer: Polling, onEventfd: s.usesEvents and HAS_RING_FD },
  }

  // Take a batch from the ring, or go to sleep if there is none.
  action consumerPolls: bool = all {
    s.consumer == Polling,
    val n = if (s.ring.length() < CONSUMER_BATCH) s.ring.length() else CONSUMER_BATCH
    s' = if (stopSeen) { ...s, consumer: Stopped }
         else if (n == 0) { ...s, consumer: Idle }
         else { ...s, consumer: Handling, batch: s.ring.slice(0, n), ring: s.ring.slice(n, s.ring.length()) },
  }

  // Handle one completion of the batch. A stop discards the rest.
  action consumerHandles: bool = all {
    s.consumer == Handling,
    s' = if (stopSeen) { ...s, consumer: Stopped }
         else { ...s, batch: s.batch.tail(), handled: s.handled.setBy(s.batch.head(), inc),
           consumer: if (s.batch.length() > 1) Handling else if (POLL_UNTIL_EMPTY) Polling else Idle },
  }

  // The read of the eventfd returns and sets the counter to 0.
  action consumerWakes: bool = all {
    s.consumer == Idle,
    s.onEventfd,
    s.eventfd,
    s' = { ...s, eventfd: false, consumer: Polling },
  }

  // The read fails because the waiter was closed.
  action consumerWaitFails: bool = all {
    s.consumer == Idle,
    s.onEventfd,
    s.waiterClosed,
    s' = { ...s, consumer: Stopped },
  }

  // Without an eventfd the consumer sleeps 100 us at a time.
  action consumerTimer: bool = all {
    s.consumer == Idle,
    not(s.onEventfd),
    s' = { ...s, consumer: if (stopSeen) Stopped else Polling },
  }

  action consumerStep: bool = any {
    consumerStarts, consumerPolls, consumerHandles, consumerWakes, consumerWaitFails, consumerTimer,
  }

  // ---- stopping: the consumer first, then the poller, then the CQ

  action requestStop: bool = all {
    s.stop == NotStopping,
    s' = { ...s, stop: StopChClosed },
  }

  // A goroutine of its own closes the waiter when it sees the stop.
  action closeWaiter: bool = all {
    CLOSE_WAITER,
    stopSeen,
    not(s.waiterClosed),
    s' = { ...s, waiterClosed: true },
  }

  action clearRunning: bool = all {
    s.stop == StopChClosed,
    s.consumer == Stopped,
    s' = { ...s, stop: RunningCleared, running: false },
  }

  action writeWakeFd: bool = all {
    s.stop == RunningCleared,
    s' = { ...s, stop: WakeWritten, wakeFd: HAS_WAKE_FD },
  }

  action joinPoller: bool = all {
    s.stop == WakeWritten,
    JOIN_POLLER implies s.poller == Exited,
    s' = { ...s, stop: PollerJoined },
  }

  // ibv_destroy_cq waits until every event that was read is acknowledged.
  action destroyCq: bool = all {
    s.stop == PollerJoined,
    not(s.unacked),
    s' = { ...s, stop: Destroyed },
  }

  // Every step of stopping except the request, which may never come.
  action stopStep: bool = any { closeWaiter, clearRunning, writeWakeFd, joinPoller, destroyCq }

  action step = any {
    nondet c = oneOf(ALL)
    complete(c),
    nondet c = oneOf(ALL)
    completeSilently(c),
    deliverEvent,
    nondet c = oneOf(ALL)
    recycle(c),
    pollerStep,
    pollerTimesOut,
    consumerStep,
    requestStop,
    stopStep,
  }

  // ----------------------------------------------------------------- safety

  pure def holds(l: List[CompletionId], c: CompletionId): bool = l.indices().exists(i => l[i] == c)

  // Nothing is left to do for c: the consumer handled it, it had nothing for
  // the consumer, or it was dropped (and counted) because the ring was full.
  def done(c: CompletionId): bool = or {
    s.handled.get(c) > 0,
    s.dropped.contains(c),
    SILENT.contains(c) and s.taken.get(c) > 0,
  }

  // The poller never sleeps while the CQ holds a completion, unless something
  // will wake it that is no timeout: an event, or the shutdown eventfd.
  val NoLostWakeup: bool =
    (s.poller == WaitEvent and s.cq.length() > 0) implies (raised(s) > 0 or s.wakeFd)

  // The same for the consumer: it never sleeps on the eventfd while the ring
  // holds a completion, unless the eventfd is readable, the poller will write it
  // after the current poll of the CQ, or the waiter is closed or about to be.
  val NoLostConsumerWakeup: bool =
    (s.consumer == Idle and s.onEventfd and s.ring.length() > 0) implies
      or { s.eventfd, s.pushed and Set(InPoll, Notify).contains(s.poller), stopSeen }

  // The poller sleeps only after it armed the CQ and then, not before, found it
  // empty.
  val ArmBeforeDrain: bool = s.poller == WaitEvent implies (s.armedThisTurn and s.emptyAfterArm)

  // While the poller sleeps, the CQ is armed or has raised an event that the
  // poller has not read. So a completion of the future wakes it, too.
  val SleepsArmed: bool = s.poller == WaitEvent implies (s.armed or raised(s) > 0)

  // The poller reads a completion once, and the consumer handles it at most
  // once: never one that has nothing for it or that was dropped.
  val NoDuplicateProcessing: bool = ALL.forall(c => and {
    s.taken.get(c) <= 1,
    s.handled.get(c) <= (if (SILENT.contains(c) or s.dropped.contains(c)) 0 else 1),
  })

  // No completion vanishes: one that arrived is in the CQ, in the ring, in the
  // consumer's batch, or done. Exactly one of them, so it is in no two places.
  val NoLostCompletion: bool = s.arrived.forall(c =>
    Set(0, 1, 2, 3).filter(i =>
      if (i == 0) s.cq.holds(c) else if (i == 1) s.ring.holds(c)
      else if (i == 2) s.batch.holds(c) else done(c)).size() == 1)

  // Busy mode never sleeps on the completion channel, and it is final.
  val FallbackNeverWaits: bool = not(s.usesEvents) implies not(Set(Arm, WaitEvent).contains(s.poller))

  // The CQ, the rings and their descriptors go only when nobody uses them.
  val NoUseAfterDestroy: bool = s.stop == Destroyed implies (s.poller == Exited and s.consumer == Stopped)

  // --------------------------------------------------------------- liveness

  // The assumptions. The threads get to run, and a sleep of fixed length ends:
  temporal PollerRuns: bool = pollerStep.weakFair(s)
  temporal ConsumerRuns: bool = consumerStep.weakFair(s)
  temporal StopRuns: bool = stopStep.weakFair(s)
  // An event that was raised becomes readable:
  temporal EventsArrive: bool = deliverEvent.weakFair(s)
  // The sleep in poll() ends after its timeout:
  temporal TimeoutsFire: bool = pollerTimesOut.weakFair(s)
  // There is no assumption that the CQ is ever empty: completions may arrive
  // for ever as fast as the poller reads them.

  temporal Processed: bool = ALL.forall(c =>
    always(s.arrived.contains(c) implies eventually(done(c) or stopSeen)))
  temporal ProcessedInBusyMode: bool = ALL.forall(c =>
    always((s.arrived.contains(c) and not(s.usesEvents)) implies eventually(done(c) or stopSeen)))
  temporal ShutDown: bool = always(stopSeen implies eventually(s.stop == Destroyed))

  // Every completion is processed, unless the agent stops. Events do that
  // alone: there is no assumption that a timeout ever fires.
  temporal EventualProcessing: bool =
    (PollerRuns and ConsumerRuns and EventsArrive) implies Processed

  // Timeouts do it alone, too: there is no assumption that an event that was
  // raised ever arrives. This is the safety net, which takes up to 100 ms.
  temporal ProcessingByTimeout: bool =
    (PollerRuns and ConsumerRuns and TimeoutsFire) implies Processed

  // Once the poller is in busy mode, every completion is processed, with
  // neither events nor timeouts, also if the consumer sleeps on the eventfd.
  temporal FallbackProgress: bool =
    (PollerRuns and ConsumerRuns) implies ProcessedInBusyMode

  // A stop ends with the CQ destroyed, with neither events nor timeouts.
  temporal EventualShutdown: bool =
    (PollerRuns and ConsumerRuns and StopRuns) implies ShutDown

  // The same when timeouts fire, which a poller without a wake_fd needs.
  temporal ShutdownByTimeout: bool =
    (PollerRuns and ConsumerRuns and StopRuns and TimeoutsFire) implies ShutDown

  // The claims with one assumption left out: each is false.
  temporal ProcessedWithoutPoller: bool = (ConsumerRuns and EventsArrive and TimeoutsFire) implies Processed
  temporal ProcessedWithoutConsumer: bool = (PollerRuns and EventsArrive and TimeoutsFire) implies Processed
  temporal ProcessedWithoutWakeups: bool = (PollerRuns and ConsumerRuns) implies Processed

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  // A completion lands between the last, empty poll and the sleep.
  val NeverRacesWithSleep: bool = not(s.poller == WaitEvent and s.cq.length() > 0)
  // An event wakes the poller for a completion that it has read already.
  val NeverSpuriousEvent: bool = not(s.poller == WaitEvent and s.channel > 0 and s.cq.length() == 0)
  val NeverTwoEvents: bool = s.channel < 2
  // The poller fell back while the consumer still sleeps on the eventfd.
  val NeverFallbackUnderSleeper: bool =
    not(not(s.usesEvents) and s.consumer == Idle and s.onEventfd and s.ring.length() > 0)
  // The queue fell back before the consumer read its mode.
  val NeverFallbackBeforeStart: bool = not(not(s.usesEvents) and s.consumer == Starting)
  val NeverDrops: bool = s.dropped == Set()
  // The poller goes to sleep although it was told to stop.
  val NeverSleepsWhenStopped: bool = not(s.poller == WaitEvent and s.stop == WakeWritten)
  // A stop ends a drain although the CQ still holds completions.
  val NeverStopCutsDrain: bool = not(s.poller == Exited and s.cq.length() > 0)
  val NeverDestroyed: bool = s.stop != Destroyed
}

// ---------------------------------------------------------------- instances

// The implementation, in event mode or in busy mode from the start; arming may
// fail at any time later.
module poller {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true, false), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The same with endless completions, for liveness.
module poller_endless {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true, false), RECYCLE = true, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// A ring that is too small for a burst, and a consumer that takes two at a time.
module small_ring {
  import cq_polling(RECVS = Set(1, 2, 3), SILENT = Set(), RING_CAPACITY = 2, CONSUMER_BATCH = 2, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The implementation if the sleep in poll() had no timeout: only events wake the
// poller.
module no_timeout {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = false,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The ring has no eventfd, so the consumer polls the ring on a timer.
module no_ring_fd {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = false, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The poller has no shutdown eventfd: only the timeout can end its last sleep.
module no_wake_fd {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = false, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// A provider that does not raise every event it owes.
module lost_events {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = true, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// A provider that returns a completion again and again, as some versions of
// rdma_rxe do in the extended API.
module repeated_completions {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = false,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The implementation without one mechanism.

// Drain the CQ, then arm it.
module drain_first {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = false, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Sleep after one poll of the CQ, without another look at it.
module single_poll {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = false, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Write the ring's eventfd only once the CQ is empty.
module notify_when_empty {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true, false), RECYCLE = true, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = false, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Read the running flag only once the CQ is empty.
module stop_when_empty {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true, false), RECYCLE = true, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = false,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Leave out the eventfd in busy mode.
module silent_busy_mode {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = true, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = false, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// The consumer sleeps after one batch, without another look at the ring.
module single_batch {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = false,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Events are read, but not acknowledged.
module unacked_events {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = false, CLOSE_WAITER = true, JOIN_POLLER = true).*
}

// Stopping does not wake the consumer.
module waiter_left_open {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = false, JOIN_POLLER = true).*
}

// Destroy the CQ without waiting for the poller.
module no_join {
  import cq_polling(RECVS = Set(1, 2), SILENT = Set(3), RING_CAPACITY = 2, CONSUMER_BATCH = 1, POLL_BATCH = 2, MAX_EVENTS = 2,
    START_MODES = Set(true), RECYCLE = false, ARM_CAN_FAIL = false, EVENTS_CAN_BE_LOST = false, POLL_CONSUMES = true,
    HAS_WAKE_FD = true, HAS_RING_FD = true, HAS_TIMEOUT = true,
    ARM_FIRST = true, DRAIN_UNTIL_EMPTY = true, NOTIFY_EACH_POLL = true, STOP_ENDS_DRAIN = true,
    NOTIFY_IN_BUSY = true, POLL_UNTIL_EMPTY = true,
    ACK_EVENTS = true, CLOSE_WAITER = true, JOIN_POLLER = false).*
}
