# The event ring

The Zig poller thread hands completion events to Go through a ring of slots. The
poller is the only producer and one goroutine is the only consumer. They share
the slots, two counters (`head`, `tail`) and an eventfd, but no lock. Whether this
works depends on the order of the memory accesses on both sides, and on which of
them the other side is sure to see. `Verification/EventRing/` states what must hold for every interleaving
and proves it, without the assumption that memory is sequentially consistent.

- All properties below hold for the model, for a ring of any size, counters of any width beyond one lap, batches of any size and
  any number of events, with acquire/release as well as with sequentially consistent memory.
- Each of the four memory orders in `push` and `poll` is needed. A model that
  assumes sequential consistency does not notice if they are missing, and neither do tests on x86-64.
- A consumer that sleeps on the eventfd relies on the kernel to order the write
  of the eventfd before the read. Linux does so, with a lock.

These are statements about the model. [The comparison with the code](#comparison-with-the-code) is a test.

## The model

Writing a slot, publishing it, reading a slot and releasing it are steps of their
own, and so are the load of the other side's counter, the count of a drop and the
two ends of the eventfd. An event is identified by its *position*, the number of
events that the ring accepted before it. The steps use only what the code has: a
counter, which is the position modulo `counterMod`. Capacity, counter range and batch
sizes are parameters. `code_contract` shows that the sizes of the code satisfy the premises: 2^k slots with k < 64, and
counters modulo 2^64. `slotOf_mask` shows that the bit mask of the code gives the same slot.

### Memory

Every shared variable but the eventfd and `drop_count` has one writer, so its
values form one sequence. The model keeps, for each side, which of them it may
still read:

- **Sequential consistency** (`sequential`): a load returns the last value,
  and everything before the store is visible.
- **Acquire/release**: a load may return an old value, but
  never one older than the last one it returned. Only if the store is a release
  and the load an acquire does the reader also see what the writer did before the
  store. Otherwise a slot may still show its old content.
- `headSpreads` and `tailSpreads` make a store visible to the other side at
  some point, without ordering anything else.

The slots are not atomic. Two accesses to one slot, one of them a write, that
nothing orders are a data race, which is undefined behaviour. `NoDataRace` rules this out.
It is also what allows the model to copy an event of 80 bytes in one step.

### What the model says about weak memory

The weak behaviour above is written into the model by hand, as sets of values that a load
may return. It is not derived from a formal C11 model.

- **Covered:** old values, missing or present acquire/release order, order that is
  passed on through the eventfd, and data races on slots. In the implementation
  every load of the *other* side's counter is an acquire and every store of a counter
  is a release. For such programs this description is meant to allow what
  the C11 model, which Zig follows, allows.
- **Not covered:** reads that take effect after a later store of the same thread,
  as relaxed operations permit. The relaxed instances therefore allow fewer
  executions than a real machine. Their counterexamples are real; that a relaxed instance
  keeps a property means nothing. That is why `relaxed_release`
  shows a race and not the lost event that follows from it. `release_first` shows
  that event: it does in the program what the machine may do.
- **Not covered:** the compiler, the generated machine code, and the correctness of
  Zig's atomics. A tool for that is a C11 model checker such as GenMC, or a
  litmus test with herd7. Neither was run.

## Properties

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `Fifo` | The consumer reads events in the order in which the ring accepted them. |
| `NoDuplicateDelivery` | It reads no event twice. |
| `NoPhantomRead` | It reads only events that were published: no empty slot, and none that is still being written. |
| `ExactDelivery` | The three together, and no gap: it reads exactly the accepted events, one after the other. |
| `NoPrematureOverwrite` | The slot of an event that the consumer has still to read, or has not released, holds that event. |
| `BoundedCapacity` | The ring holds between 0 and `capacity` events, counting one that is written but not published. |
| `ExactOccupancy` | `head - tail`, computed from counters that wrap around, is the true number, also with an old value of the other side's counter. |
| `EventConservation` | Offered = handled + held by the consumer + in the ring + `drop_count` + the one in a `push` that has not decided yet. |
| `DropsAreJustified` | An event is dropped only if the ring was full according to the last `tail` that the producer loaded. |
| `NoDataRace` | The accesses of the two sides to a slot are ordered. |
| `NoLostConsumerWakeup` | If the consumer sleeps on the eventfd while the ring holds an event, the eventfd was written after the last event was published, or the producer will write it at the end of the current poll of the CQ. |

Liveness needs fairness. Each property names only what it needs.

| Property | Meaning | Assumes |
|----------|---------|---------|
| `nonBlockingProducer` | The producer finishes every poll of the CQ, with every `push` and the notification, whether the ring is full or not. | `ProducerRuns`. **Nothing about the consumer** |
| `deliveryByNotification` | With a consumer on the eventfd, every accepted event is handled. | `ProducerRuns`, `ConsumerRuns` |
| `deliveryByTimer` | With a consumer on a timer, every accepted event is handled. | `ConsumerRuns`, `StoresSpread` |

## Who guarantees what

What the environment has to provide:

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| One producer | there is one `producer` | `agent.go` creates a ring for each queue, and a queue has one poller thread |
| One consumer | there is one `consumer` | Each ring is given to one prober or responder, whose only `runRingLoop` polls it |
| A write of the eventfd is ordered before the read that returns it | `eventfdOrders` | Linux: [`eventfd_write` and `eventfd_read`](https://github.com/torvalds/linux/blob/master/fs/eventfd.c) take the same lock, also when the write fails with `EAGAIN`. `eventfd(2)` does not promise it |
| An eventfd stays readable until it is read, and a read resets it to 0 | `wake` | [`eventfd(2)`](https://man7.org/linux/man-pages/man2/eventfd.2.html) |
| A store becomes visible to other threads in the end (`StoresSpread`, weak fairness) | `headSpreads` | The hardware. C11 only says that it should happen in a reasonable time. Only a consumer on a timer needs it |
| Threads and goroutines get to run (weak fairness) | `ProducerRuns`, `ConsumerRuns` | Linux and the Go runtime |

The implementation has to provide the rest. Each duty is a field of `Config`. The theorems demand it (`Config.Contract`, and `eventfdNonblock` for liveness),
and `Counterexamples.lean` or `Witnesses.lean` proves that without it a property fails:

| Instance | Without | Violates |
|----------|---------|----------|
| `relaxed_publish` | `.release` on the store of `head` | `NoPhantomRead`, `NoDataRace` |
| `relaxed_look` | `.acquire` on the load of `head` | `NoPhantomRead`, `NoDataRace` |
| `relaxed_release` | `.release` on the store of `tail` | `NoDataRace` |
| `relaxed_reclaim` | `.acquire` on the load of `tail` | `NoDataRace` |
| `unchecked_full` | The check for a full ring | `NoPrematureOverwrite`, `BoundedCapacity`, `Fifo` |
| `blocking_push` | Dropping when the ring is full | `nonBlockingProducer` |
| `uncounted_drops` | Counting drops | `EventConservation` |
| `publish_first` | Writing the slot before publishing it | `NoPhantomRead` |
| `release_first` | Copying slots before releasing them | `NoPrematureOverwrite`, `ExactDelivery` |
| `notify_first` | Writing the eventfd after the events it announces | `NoLostConsumerWakeup`, `Delivered` |
| `blocking_eventfd` | `EFD_NONBLOCK` | `nonBlockingProducer` |
| `narrow_counter` | Counters that go beyond one lap of the ring | `ExactOccupancy`, `NoPrematureOverwrite` |
| `odd_capacity` | A capacity that divides the range of the counters, as a power of two does | `NoPrematureOverwrite`, `NoDuplicateDelivery` |

`relaxed_sequential` lacks all four memory orders, but has sequentially consistent
memory. All safety properties hold there. This is why the instances with
weak memory exist: tests on a strongly ordered machine such as x86-64 can
miss the same faults.

`unordered_eventfd` lacks the order of the eventfd. The consumer then wakes, loads the
old `head`, finds nothing and sleeps again with an event in the ring:
`NoLostConsumerWakeup` and `Delivered` fail, although stores spread in the end.

`Witnesses.lean` also shows that each fairness assumption is needed, and that executions reach the
situations that matter, such as a wrapped counter, a full ring, and a consumer that sleeps with an event in the ring.

## Contract with the model of CQ polling

`specs/cq_polling.qnt` has the same ring as a list: an event is appended, dropped or taken
in one step, and visible at once. The two models divide the work as follows. Nothing
checks these links by machine; they were compared by hand.

| `specs/cq_polling.qnt` assumes of the ring | Guaranteed here by |
|--------------------------------------|--------------------|
| Taking events returns the oldest ones, each once | `ExactDelivery`, `NoDataRace` |
| The ring holds up to its capacity, and events are lost only when it is full | `BoundedCapacity`, `NoPrematureOverwrite`, `EventConservation`, `DropsAreJustified` |
| `push` and `notify` end without the consumer (part of `PollerRuns`) | `nonBlockingProducer` |
| A consumer that wakes sees the events that the eventfd announced | `deliveryByNotification` |

| This model assumes of the poller and the consumer | Guaranteed by |
|---------------------------------------------------|---------------|
| A poll of the CQ makes a bounded number of pushes, then writes the eventfd if one of them succeeded (`pollBatch`, `endPoll`) | The code: `MAX_POLL_BATCH` and `drainCq`. `specs/cq_polling.qnt` shows with `notify_when_empty` that this is needed |
| The eventfd is written in busy mode too | The code: `drainCq`; instance `silent_busy_mode` there |
| The consumer sleeps only after a poll that found nothing | The code: `runRingLoop`; instance `single_batch` there |
| Handling a batch ends (part of `ConsumerRuns`) | For the responder, `NonBlockingResponder` in `specs/responder_ack.qnt` |

The argument is not circular: `nonBlockingProducer` assumes nothing about the consumer.

**One difference.** With weak memory the producer may see an old `tail` and drop an event
although the consumer has just made room. In `specs/cq_polling.qnt` an event that arrives
after the consumer took one is never dropped for this reason. Its properties do not
depend on that: a drop is counted and counts as done. Drops are also covered by
`specs/responder_ack.qnt`, and by the model of the probe life cycle as lost ACKs.

## Mapping to the code

| Step | Code |
|------|------|
| `initial` | `ring.zig` `create`. The code starts both counters at 0; the theorems hold for any start |
| `offer` | `cq.zig` `deliverRecv` calls `push` |
| `loadTail` | `push`: the load of `tail` and the comparison with `capacity` |
| `writeSlot` | `push`: `self.buffer[index] = event.*` |
| `storeHead` | `push`: the store of `head` |
| `countDrop` | `push`: `drop_count.fetchAdd` |
| `endPoll`, `notify` | `cq.zig` `drainCq`: `producedCount` changed, `notify` |
| `loadHead` | `poll`: the load of `head`, `available` and `count` |
| `copySlot` | `poll`: one round of the copy loop |
| `storeTail` | `poll`: the store of `tail` |
| `handle` | `bridge.go` `EventRing.Poll` after the call, which converts its own copy; `lifecycle.go` `runRingLoop` |
| `wake` | `ring_waiter.go` `Wait` |
| `timer` | `ring_wait.go` `newRingTimerWait` |
| `slotOf`, `distance` | `index` with `mask`; `current_head - current_tail` |
| `headSpreads`, `tailSpreads` | the hardware |

Each side loads its own counter with `.monotonic`. Nobody else writes it, so this load has
no step. `offered`, `delivered`, `raced` and `eventfdHead` are not in the code.

## Comparison with the code

`zig/src/ring_trace.zig` runs a producer and a consumer thread on a real ring, as an ordinary Zig unit test: 2000 events
each for rings of 2, 8 and 64 slots, with the eventfd and with a timer. `push`, `poll` and `notify` report each access to
shared memory to a recorder of their thread, which exists only in tests and sometimes yields, so that the
threads interleave between any two steps. `make test-trace` writes the records to files and replays them.

There is one record for each thread and no order between them, because weakly ordered memory has none. The checker looks for an
execution of the model that explains both. It compares:

- every value of a counter that was loaded or stored, and the index of every slot;
- the decision to write or to drop, and the number of drops at the end;
- which event each slot showed to the consumer;
- each value read from the eventfd;
- the four memory orders, which `ring.zig` has as constants that the trace carries. The checker demands `Config.Contract`;
- that no event is left in the ring.

Eleven faults were put into `ring.zig` on purpose, and the replay refused the traces of each: each of the four memory orders
weakened, publishing before writing, releasing before copying, not counting a drop, a full ring seen one event too late or too
early, a missing notification, and a wrong mask. The four memory orders were found by the replay only.

What this does not show:

- The memory orders are compared as names. On x86-64 a weaker one changes nothing that a trace could show.
- `drainCq` and the Go consumer are not in the trace: the test has a small copy of their loops.

## Findings

No fault was found that can occur in practice.

1. **The counters panic at 2^64 instead of wrapping around.** `push` and `poll` use
   `+` and `-`, which are checked in the default build mode `ReleaseSafe`: `head + 1`
   panics when `head` is 2^64 - 1 (tried once in a temporary Zig test). The model shows that wrapping operators (`+%`, `-%`)
   would be correct there. At a billion events per second it takes more than 500
   years to get there, so the code was left as it is.
2. **The eventfd carries a memory order that `eventfd(2)` does not mention.** Without
   it, event mode could lose a wake-up. The kernel provides it on every architecture.
3. **A drop can come slightly late.** An event may be dropped although the consumer has just
   released a slot. This is inherent: `push` decides once and
   does not wait (`drop_with_room`).

## Limits

- **Weak memory is described by hand**; see
  [above](#what-the-model-says-about-weak-memory).
- **The comparison with the code is a sample.**
- **Time has no length.** The model shows that `push` ends and that events are
  delivered in the end, not how long that takes.
- **Not in the model:** a stop, which discards what is left in the ring and the batch
  (see `specs/cq_polling.qnt`); creating and destroying the ring; the high-water mark
  `max_occupancy`; the readers of the metrics; the content of an event, of which only the
  identity matters; and an fd that fails for another reason than `EAGAIN`.
