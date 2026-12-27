// The event ring: how completion events get from the Zig poller thread (the only
// producer) to the Go consumer through a ring of slots, two counters and an
// eventfd, on a machine whose threads do not see each other's writes at once.
//
// The model is independent of the other models. EVENT_RING.md in this directory
// explains the properties, the memory model, the assumptions and the mapping to
// the code; checks.json lists every check with its expected outcome.
//
// The producer and the consumer take steps in any order. A step is one access
// to memory that the other side can see: writing a slot, publishing it, reading
// a slot and releasing it are steps of their own.
//
// An event is identified by its position: the number of events that the ring
// accepted before it. A position never repeats. The code sees only the counter,
// which is the position modulo COUNTER_MOD.

module event_ring {

  // ------------------------------------------------------------------ types

  type Position = int

  // Where the producer is. Waiting is between two polls of the CQ, Between is
  // inside a poll, between two pushes. The others name the next access of push().
  type ProducerAt = Waiting | LoadTail | WriteSlot | StoreHead | CountDrop | Between | WriteEventfd

  // Where the consumer is. Handling is outside the ring, Idle is asleep.
  type ConsumerAt = LoadHead | CopySlot | StoreTail | Handling | Idle

  type State = {
    // Shared memory.
    head: Position,               // the last value stored: events published
    tail: Position,               // the last value stored: slots released
    // What a read of a slot by the consumer may return, oldest first. The first
    // is the last write that the consumer has to see; it need not see the rest.
    slots: int -> List[Position],
    tails: Set[Position],         // stored values that the producer may still load
    dropCount: int,
    eventfd: int,                 // the counter in the kernel
    eventfdHead: Position,        // head at the last write of the eventfd, or NOTHING
    // The producer.
    producer: ProducerAt,
    seenTail: Position,           // the tail that it loaded last
    seenReads: Position,          // reads before this one happen before its next step
    pushes: int,                  // in this poll of the CQ
    unannounced: bool,            // it published after its last write of the eventfd
    // The consumer.
    consumer: ConsumerAt,
    onEventfd: bool,              // it sleeps on the eventfd, not on a timer
    seenHead: Position,           // it will not load an older head than this
    seenWrites: Position,         // writes before this one happen before its next step
    from: Position,               // the first position of the batch
    take: int,                    // the size of the batch
    batch: List[Position],        // what it read from the slots
    // History, which no step reads.
    offered: int,                 // calls of push()
    delivered: List[Position],    // what the consumer handled
    raced: bool,                  // two unordered accesses to one slot, one a write
  }

  // -------------------------------------------------------------- constants

  // The size of the instance.
  const CAPACITY: int
  const COUNTER_MOD: int         // 2^64 in the code
  const CONSUMER_BATCH: int      // one poll of the ring takes at most this many
  const POLL_BATCH: int          // one poll of the CQ pushes at most this many
  const EVENTFD_MAX: int         // the largest value of the eventfd's counter
  const STARTS: Set[int]         // values at which both counters may start
  const OFFERS: int              // the number of events
  const ENDLESS: bool            // no such limit: executions are infinite
  const EVENTFD_MODES: Set[bool] // whether the consumer sleeps on the eventfd

  // The memory model. If true, every load returns the last value stored and
  // orders everything before it. If false, only what the four constants below
  // say is ordered, and a load may return an old value.
  const SEQUENTIAL: bool
  const HEAD_RELEASE: bool       // the producer stores head with .release
  const HEAD_ACQUIRE: bool       // the consumer loads head with .acquire
  const TAIL_RELEASE: bool       // the consumer stores tail with .release
  const TAIL_ACQUIRE: bool       // the producer loads tail with .acquire
  // The kernel orders a write of the eventfd before the read that returns it.
  const EVENTFD_ORDERS: bool

  // Mechanisms of the implementation. Every one is true in it; without any one
  // of them a property is violated.
  const CHECK_FULL: bool         // push() looks whether the ring is full
  const DROP_WHEN_FULL: bool     // and drops the event then; it does not wait
  const COUNT_DROPS: bool        // and counts it
  const WRITE_FIRST: bool        // write the slot, then publish it
  const COPY_FIRST: bool         // copy the slots, then release them
  const NOTIFY_LAST: bool        // write the eventfd after the events it announces
  const EVENTFD_NONBLOCK: bool   // a write of a full eventfd fails; it does not wait

  pure val NOTHING: Position = -1  // the zeroes of a slot that was never written

  // ---------------------------------------------------------- pure functions

  // What the code computes from the counters.
  pure def slotOf(p: Position): int = (p % COUNTER_MOD) % CAPACITY
  pure def distance(a: Position, b: Position): int =
    ((a % COUNTER_MOD) - (b % COUNTER_MOD) + COUNTER_MOD) % COUNTER_MOD

  pure def larger(a: int, b: int): int = if (a > b) a else b
  pure def smaller(a: int, b: int): int = if (a < b) a else b

  // The consumer now has to see every write before a position. Only the last
  // one of those to each slot can still be read.
  pure def seeWrites(slots: int -> List[Position], before: Position): int -> List[Position] =
    slots.keys().mapBy(i => {
      val l = slots.get(i)
      val old = l.indices().filter(j => l[j] < before).size()
      if (old > 1) l.slice(old - 1, l.length()) else l
    })

  // Endless instances forget what no property needs: all but the last two
  // deliveries, and drops that were counted. If all positions are past a full
  // lap of the counters they move back by one, which changes no step.
  pure def forget(s: State): State = if (not(ENDLESS)) s else {
    val n = larger(s.delivered.length() - 2, 0)
    val short = { ...s, delivered: s.delivered.slice(n, s.delivered.length()),
      offered: s.offered - n - s.dropCount, dropCount: 0 }
    val inSlots = short.slots.keys().map(i => short.slots.get(i).foldl(Set(), (a, p) => a.union(Set(p)))).flatten()
    val inLists = short.delivered.concat(short.batch).foldl(inSlots, (a, p) => a.union(Set(p)))
    val used = inLists.union(short.tails).union(Set(short.eventfdHead, short.seenTail, short.seenReads,
      short.seenHead, short.seenWrites, short.from, short.tail)).filter(p => p != NOTHING)
    pure def back(p: Position): Position = if (p == NOTHING) p else p - COUNTER_MOD
    if (used.exists(p => p < COUNTER_MOD)) short else { ...short,
      head: back(short.head), tail: back(short.tail),
      slots: short.slots.keys().mapBy(i => short.slots.get(i).foldl(List(), (a, p) => a.append(back(p)))),
      tails: short.tails.map(p => back(p)), eventfdHead: back(short.eventfdHead),
      seenTail: back(short.seenTail), seenReads: back(short.seenReads),
      seenHead: back(short.seenHead), seenWrites: back(short.seenWrites), from: back(short.from),
      batch: short.batch.foldl(List(), (a, p) => a.append(back(p))),
      delivered: short.delivered.foldl(List(), (a, p) => a.append(back(p))) }
  }

  // ------------------------------------------------------------------ steps

  var s: State

  action init = {
    nondet start = oneOf(STARTS)
    nondet mode = oneOf(EVENTFD_MODES)
    s' = {
      head: start, tail: start, slots: 0.to(CAPACITY - 1).mapBy(_ => List(NOTHING)), tails: Set(start),
      dropCount: 0, eventfd: 0, eventfdHead: NOTHING,
      producer: Waiting, seenTail: start, seenReads: start, pushes: 0, unannounced: false,
      consumer: LoadHead, onEventfd: mode, seenHead: start, seenWrites: start,
      from: start, take: 0, batch: List(),
      offered: 0, delivered: List(), raced: false,
    }
  }

  // ---- the environment

  // The poller has read a completion that Go needs, and calls push().
  action offer: bool = all {
    or {
      s.producer == Waiting,
      s.producer == Between and s.pushes < POLL_BATCH,
    },
    ENDLESS or s.offered < OFFERS,
    s' = { ...s, offered: s.offered + 1, pushes: s.pushes + 1,
      producer: if (NOTIFY_LAST or s.producer == Between) LoadTail else WriteEventfd },
  }

  // A store reaches the other thread, which cannot load an older value from now
  // on. This orders nothing else.
  action headSpreads: bool = all {
    not(SEQUENTIAL),
    s.seenHead < s.head,
    s' = { ...s, seenHead: s.head },
  }

  action tailSpreads: bool = all {
    not(SEQUENTIAL),
    s.tails != Set(s.tail),
    s' = { ...s, tails: Set(s.tail) },
  }

  // ---- the producer: push()

  // Load tail, and compare. A tail that is too old makes the ring look fuller.
  action producerLoadsTail(t: Position): bool = all {
    s.producer == LoadTail,
    val isFull = CHECK_FULL and distance(s.head, t) >= CAPACITY
    s' = { ...s, seenTail: t, tails: s.tails.filter(x => x >= t),
      seenReads: if (SEQUENTIAL or (TAIL_RELEASE and TAIL_ACQUIRE)) t else s.seenReads,
      producer:
        if (isFull) (if (DROP_WHEN_FULL) CountDrop else LoadTail)
        else if (WRITE_FIRST) WriteSlot else StoreHead },
  }

  // The reads of slots that the consumer has done.
  def readsDone: Position =
    if (Set(CopySlot, StoreTail).contains(s.consumer)) s.from + s.batch.length() else s.tail

  // Write the event into its slot.
  action producerWritesSlot: bool = all {
    s.producer == WriteSlot,
    val p = if (WRITE_FIRST) s.head else s.head - 1
    val i = slotOf(p)
    val races = not(SEQUENTIAL) and s.seenReads.to(readsDone - 1).exists(r => slotOf(r) == i)
    s' = { ...s, slots: s.slots.setBy(i, l => if (SEQUENTIAL) List(p) else l.append(p)),
      raced: s.raced or races,
      producer: if (WRITE_FIRST) StoreHead else Between },
  }

  // Publish it.
  action producerStoresHead: bool = all {
    s.producer == StoreHead,
    s' = { ...s, head: s.head + 1, unannounced: NOTIFY_LAST,
      producer: if (WRITE_FIRST) Between else WriteSlot },
  }

  action producerCountsDrop: bool = all {
    s.producer == CountDrop,
    s' = forget({ ...s, dropCount: if (COUNT_DROPS) s.dropCount + 1 else s.dropCount, producer: Between }),
  }

  // The poll of the CQ ends, always after a bounded number of pushes.
  action producerEndsPoll: bool = all {
    s.producer == Between,
    s' = { ...s, pushes: 0, producer: if (s.unannounced) WriteEventfd else Waiting },
  }

  // notify(). A write that would exceed the largest value fails and is ignored:
  // the eventfd is readable then.
  action producerNotifies: bool = all {
    s.producer == WriteEventfd,
    EVENTFD_NONBLOCK or s.eventfd < EVENTFD_MAX,
    s' = { ...s, eventfd: smaller(s.eventfd + 1, EVENTFD_MAX), eventfdHead: s.head, unannounced: false,
      producer: if (NOTIFY_LAST) Waiting else LoadTail },
  }

  action producerStep: bool = any {
    nondet t = oneOf(if (SEQUENTIAL) Set(s.tail) else s.tails)
    producerLoadsTail(t),
    producerWritesSlot,
    producerStoresHead,
    producerCountsDrop,
    producerEndsPoll,
    producerNotifies,
  }

  // ---- the consumer: poll(), and the wait for the next event

  // Load head, and compute how much there is to take.
  action consumerLoadsHead(h: Position): bool = all {
    s.consumer == LoadHead,
    val n = smaller(distance(h, s.tail), CONSUMER_BATCH)
    val writes = if (SEQUENTIAL or (HEAD_RELEASE and HEAD_ACQUIRE)) larger(s.seenWrites, h) else s.seenWrites
    s' = { ...s, seenHead: h, seenWrites: writes, slots: s.slots.seeWrites(writes), take: n,
      consumer: if (n == 0) Idle else if (COPY_FIRST) CopySlot else StoreTail },
  }

  // Copy one slot of the batch. Without ordering it may hold an older event.
  action consumerCopiesSlot(j: int): bool = all {
    s.consumer == CopySlot,
    val l = s.slots.get(slotOf(s.from + s.batch.length()))
    all {
      l.indices().contains(j),
      s' = { ...s, batch: s.batch.append(l[j]),
        raced: s.raced or (not(SEQUENTIAL) and l[l.length() - 1] >= s.seenWrites),
        consumer:
          if (s.batch.length() + 1 < s.take) CopySlot else if (COPY_FIRST) StoreTail else Handling },
    },
  }

  // Release the slots of the batch.
  action consumerStoresTail: bool = all {
    s.consumer == StoreTail,
    val t = s.tail + s.take
    s' = { ...s, tail: t, tails: if (SEQUENTIAL) Set(t) else s.tails.union(Set(t)),
      consumer: if (COPY_FIRST) Handling else CopySlot },
  }

  // The agent handles the whole batch, then polls again.
  action consumerHandles: bool = all {
    s.consumer == Handling,
    s' = forget({ ...s, delivered: s.delivered.concat(s.batch), batch: List(), take: 0, from: s.tail,
      consumer: LoadHead }),
  }

  // The read of the eventfd returns and sets the counter to 0. It also shows
  // the consumer what the producer did before its last write of the eventfd.
  action consumerWakes: bool = all {
    s.consumer == Idle,
    s.onEventfd,
    s.eventfd > 0,
    val seen = if (EVENTFD_ORDERS) s.eventfdHead else NOTHING
    val writes = larger(s.seenWrites, seen)
    s' = { ...s, eventfd: 0, eventfdHead: NOTHING, seenHead: larger(s.seenHead, seen),
      seenWrites: writes, slots: s.slots.seeWrites(writes), consumer: LoadHead },
  }

  // Without an eventfd the consumer sleeps 100 us at a time.
  action consumerTimer: bool = all {
    s.consumer == Idle,
    not(s.onEventfd),
    s' = { ...s, consumer: LoadHead },
  }

  action consumerStep: bool = any {
    nondet h = oneOf(if (SEQUENTIAL) Set(s.head) else s.seenHead.to(s.head))
    consumerLoadsHead(h),
    nondet j = oneOf(0.to(OFFERS))
    consumerCopiesSlot(j),
    consumerStoresTail,
    consumerHandles,
    consumerWakes,
    consumerTimer,
  }

  action step = any { offer, headSpreads, tailSpreads, producerStep, consumerStep }

  // ----------------------------------------------------------------- safety

  // Everything the consumer has read, in the order in which it did.
  def read: List[Position] = s.delivered.concat(s.batch)
  // Events that left the ring, but were not handled yet.
  def held: int = if (s.consumer == Handling) s.batch.length() else 0
  def accepted: int = s.delivered.length() + held + s.head - s.tail

  // Positions before this one are in their slots, or were there.
  def written: Position =
    if (WRITE_FIRST) (if (s.producer == StoreHead) s.head + 1 else s.head)
    else (if (s.producer == WriteSlot) s.head - 1 else s.head)

  // The consumer reads events in the order in which the ring accepted them.
  val FIFO: bool = read.indices().forall(i => read.indices().forall(j => i < j implies read[i] <= read[j]))

  // It reads no event twice.
  val NoDuplicateDelivery: bool =
    read.indices().forall(i => read.indices().forall(j => i < j implies read[i] != read[j]))

  // It reads only events that were published: no empty slot, and none that the
  // producer is still writing.
  val NoPhantomRead: bool = s.batch.indices().forall(i => s.batch[i] != NOTHING and s.batch[i] < s.head)

  // The three together, and more: it reads every event that it passes.
  val ExactDelivery: bool =
    read.indices().forall(i => read[i] == s.from - s.delivered.length() + i)

  // The last write to the slot of an event that the consumer has still to read,
  // or has not released, is that event.
  val NoPrematureOverwrite: bool =
    smaller(s.tail, readsDone).to(written - 1).forall(p => {
      val l = s.slots.get(slotOf(p))
      l[l.length() - 1] == p
    })

  // The ring never holds more events than it has slots, and never less than none.
  val BoundedCapacity: bool = s.tail <= s.head and written - s.tail <= CAPACITY

  // The code computes the true number of events from counters that wrap around,
  // also from an old value of the other side's counter.
  val ExactOccupancy: bool = and {
    distance(s.head, s.seenTail) == s.head - s.seenTail,
    distance(s.seenHead, s.tail) == s.seenHead - s.tail,
  }

  // Every event that was offered is in exactly one place: handled, held by the
  // consumer, in the ring, dropped and counted, or in a push() that has not
  // decided yet.
  val EventConservation: bool = {
    val undecided = if (Set(LoadTail, WriteSlot, StoreHead, CountDrop).contains(s.producer)) 1 else 0
    s.offered == accepted + s.dropCount + undecided
  }

  // An event is dropped only if the ring was full according to the last tail
  // that the producer loaded.
  val DropsAreJustified: bool = s.producer == CountDrop implies s.head - s.seenTail == CAPACITY

  // Accesses to a slot by the two sides are ordered, so a slot that is no atomic
  // variable is never read while it is written. Only this makes a copy of 80
  // bytes one step.
  val NoDataRace: bool = not(s.raced)

  // The consumer never sleeps on the eventfd while the ring holds an event,
  // unless the eventfd is readable since the last event was published, or the
  // producer will write it at the end of the current poll of the CQ.
  val NoLostConsumerWakeup: bool =
    (s.consumer == Idle and s.onEventfd and s.head > s.tail) implies
      or { s.eventfd > 0 and s.eventfdHead == s.head, s.unannounced }

  // --------------------------------------------------------------- liveness

  // The assumptions. Both sides get to run, and a sleep of fixed length ends:
  temporal ProducerRuns: bool = producerStep.weakFair(s)
  temporal ConsumerRuns: bool = consumerStep.weakFair(s)
  // A store reaches the other thread in the end:
  temporal StoresSpread: bool = headSpreads.weakFair(s) and tailSpreads.weakFair(s)

  temporal Delivered: bool = 0.to(OFFERS - 1).forall(i =>
    always(accepted > i implies eventually(s.delivered.length() > i)))
  // For endless instances, which forget deliveries. The ring is bounded and
  // FIFO, so an event is delivered if deliveries never cease before it.
  temporal Flowing: bool = always(s.head > s.tail implies eventually(s.consumer == Handling))
  temporal PollsEnd: bool = always(s.producer != Waiting implies eventually(s.producer == Waiting))

  // Every event that the ring accepted is handled.
  temporal EventualDelivery: bool = (ProducerRuns and ConsumerRuns and StoresSpread) implies Delivered
  temporal SteadyDelivery: bool = (ProducerRuns and ConsumerRuns and StoresSpread) implies Flowing

  // A consumer on the eventfd does not need the third assumption: the eventfd
  // itself shows it the new head.
  temporal DeliveryByNotification: bool = (ProducerRuns and ConsumerRuns) implies Delivered

  // The producer gets done with every poll of the CQ, each push() and the
  // notification included, whatever the consumer does or does not do.
  temporal NonBlockingProducer: bool = ProducerRuns implies PollsEnd

  // The claims with one assumption left out: each is false.
  temporal DeliveredWithoutProducer: bool = (ConsumerRuns and StoresSpread) implies Delivered
  temporal DeliveredWithoutConsumer: bool = (ProducerRuns and StoresSpread) implies Delivered

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  // The counter of the producer has wrapped around, that of the consumer not.
  val NeverWraps: bool = not(s.head % COUNTER_MOD < s.tail % COUNTER_MOD)
  val NeverFull: bool = s.head - s.tail < CAPACITY
  // An event is dropped although the consumer has made room by now.
  val NeverDropsWithRoom: bool = not(s.producer == CountDrop and s.head - s.tail < CAPACITY)
  // The producer has filled a slot again, and the consumer need not see it.
  val NeverUnseenWrite: bool = s.slots.keys().forall(i => s.slots.get(i).length() < 2)
  // An event is published between the last, empty poll and the sleep.
  val NeverRacesWithSleep: bool = not(s.consumer == Idle and s.onEventfd and s.head > s.tail)
  // The eventfd wakes the consumer for an event that it has taken already.
  val NeverSpuriousWakeup: bool = not(s.consumer == Idle and s.eventfd > 0 and s.head == s.tail)
  // The write of the eventfd fails.
  val NeverFullEventfd: bool = not(s.producer == WriteEventfd and s.eventfd == EVENTFD_MAX)
  // One poll leaves a part of the ring for the next one.
  val NeverPartialBatch: bool = not(s.consumer == StoreTail and s.head - s.tail > s.take)
}

// ---------------------------------------------------------------- instances

// The implementation, on a machine with acquire and release. The counters start
// anywhere, so every alignment of the wraparound occurs.
module ring {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// The same with endless events: the counters wrap around again and again.
module ring_endless {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0), OFFERS = 5, ENDLESS = true, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// A larger ring whose size is no multiple of the consumer's batch.
module ring_of_four {
  import event_ring(CAPACITY = 4, COUNTER_MOD = 8, CONSUMER_BATCH = 3, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0), OFFERS = 5, ENDLESS = true, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Counters that count further than two laps of the ring.
module wide_counter {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 8, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0), OFFERS = 5, ENDLESS = true, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// A consumer on the eventfd only.
module ring_on_eventfd {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// The implementation if memory were sequentially consistent.
module sequential {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = true, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// The implementation without one memory order.

// Publish with a relaxed store.
module relaxed_publish {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = false, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Look for events with a relaxed load.
module relaxed_look {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = false, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Release slots with a relaxed store.
module relaxed_release {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = false, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Look for free slots with a relaxed load.
module relaxed_reclaim {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = false,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// All four at once, but memory is sequentially consistent: no fault is seen.
module relaxed_sequential {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = true, HEAD_RELEASE = false, HEAD_ACQUIRE = false, TAIL_RELEASE = false, TAIL_ACQUIRE = false,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// A kernel whose eventfd carries a number, but no order.
module unordered_eventfd {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = false, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// The implementation without one mechanism.

// Write without a look at tail.
module unchecked_full {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = false, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Wait for a free slot.
module blocking_push {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = false, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Drop without counting.
module uncounted_drops {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = false,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Publish, then write the slot.
module publish_first {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = false, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Release the slots, then copy them. A relaxed store of tail allows the machine
// to do the same.
module release_first {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = false, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// Write the eventfd at the start of a poll of the CQ.
module notify_first {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = false, EVENTFD_NONBLOCK = true).*
}

// An eventfd without EFD_NONBLOCK.
module blocking_eventfd {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = false).*
}

// Counters that cannot tell a full ring from an empty one.
module narrow_counter {
  import event_ring(CAPACITY = 2, COUNTER_MOD = 2, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}

// A capacity that is no power of two: the slots jump when the counters wrap.
module odd_capacity {
  import event_ring(CAPACITY = 3, COUNTER_MOD = 4, CONSUMER_BATCH = 2, POLL_BATCH = 2, EVENTFD_MAX = 1,
    STARTS = Set(0, 1, 2, 3), OFFERS = 5, ENDLESS = false, EVENTFD_MODES = Set(true, false),
    SEQUENTIAL = false, HEAD_RELEASE = true, HEAD_ACQUIRE = true, TAIL_RELEASE = true, TAIL_ACQUIRE = true,
    EVENTFD_ORDERS = true, CHECK_FULL = true, DROP_WHEN_FULL = true, COUNT_DROPS = true,
    WRITE_FIRST = true, COPY_FIRST = true, NOTIFY_LAST = true, EVENTFD_NONBLOCK = true).*
}
