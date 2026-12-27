# Formal model of the event ring

The Zig poller thread hands completion events to Go through a ring of slots. The
poller is the only producer and one goroutine is the only consumer. They share
the slots, two counters (`head`, `tail`) and an eventfd, but no lock. Whether this
works depends on the order of the memory accesses on both sides, and on which of
them the other side is sure to see.

`event_ring.qnt` states what must hold for every interleaving, in
[Quint](https://quint-lang.org/), and TLC checks it in every reachable state of
small instances. Unlike the other models, it does not assume that memory is
sequentially consistent. It needs no RDMA hardware.

```sh
make test-quint QUINT_ONLY=event_ring   # the checks of this model
make test-quint                         # the checks of all models
```

## Results

- All safety and liveness properties below hold for the implementation, as far as
  the model describes it, with acquire/release memory as well as with sequentially
  consistent memory.
- Each of the four memory orders in `push` and `poll` is needed. A model that
  assumes sequential consistency does not notice if they are missing.
- A consumer that sleeps on the eventfd relies on the kernel to order the write
  of the eventfd before the read. Linux does so, with a lock.
- One difference between the code and the model: the counters of the code do not
  wrap around at 2^64, they panic. Nobody will see this; see [Findings](#findings).

This is a statement about the model. No test compares the code with it; the
[mapping](#mapping-to-the-code) was made by reading the code.

## The model

Writing a slot, publishing it, reading a slot and releasing it are steps of their
own, and so are the load of the other side's counter, the count of a drop and the
two ends of the eventfd. An event is identified by its *position*, the number of
events that the ring accepted before it. The steps use only what the code has: a
counter, which is the position modulo `COUNTER_MOD`. Capacity, counter range and batch
sizes are parameters. With 2 slots and counters modulo 4, a wraparound comes after
4 events instead of 2^64.

### Memory

Every shared variable but the eventfd and `drop_count` has one writer, so its
values form one sequence. The model keeps, for each side, which of them it may
still read:

- **Sequential consistency** (`SEQUENTIAL = true`): a load returns the last value,
  and everything before the store is visible.
- **Acquire/release** (`SEQUENTIAL = false`): a load may return an old value, but
  never one older than the last one it returned. Only if the store is a release
  and the load an acquire does the reader also see what the writer did before the
  store. Otherwise a slot may still show its old content.
- `headSpreads` and `tailSpreads` make a store visible to the other side at
  some point, without ordering anything else.

The slots are not atomic. Two accesses to one slot, one of them a write, that
nothing orders are a data race, which is undefined behaviour. `NoDataRace` rules this out.
It is also what allows the model to copy an event of 80 bytes in one step.

### What Quint can and cannot say about weak memory

Quint and TLC know no memory model: they interleave atomic steps. The weak
behaviour above is written into the model by hand, as sets of values that a load
may return.

- **Covered:** old values, missing or present acquire/release order, order that is
  passed on through the eventfd, and data races on slots. In the implementation
  every load of the *other* side's counter is an acquire and every store of a counter
  is a release. For such programs this description is meant to allow what
  the C11 model, which Zig follows, allows.
- **Not covered:** reads that take effect after a later store of the same thread,
  as relaxed operations permit. The relaxed instances therefore allow fewer
  executions than a real machine. Their counterexamples are real; a passing check
  of a relaxed instance would prove nothing. That is why `relaxed_release`
  shows a race and not the lost event that follows from it. `release_first` shows
  that event: it does in the program what the machine may do.
- **Not covered:** the compiler, the generated machine code, and the correctness of
  Zig's atomics. A tool for that is a C11 model checker such as GenMC, or a
  litmus test with herd7. Neither was run.

## Properties

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `FIFO` | The consumer reads events in the order in which the ring accepted them. |
| `NoDuplicateDelivery` | It reads no event twice. |
| `NoPhantomRead` | It reads only events that were published: no empty slot, and none that is still being written. |
| `ExactDelivery` | The three together, and no gap: it reads exactly the accepted events, one after the other. |
| `NoPrematureOverwrite` | The slot of an event that the consumer has still to read, or has not released, holds that event. |
| `BoundedCapacity` | The ring holds between 0 and `CAPACITY` events, counting one that is written but not published. |
| `ExactOccupancy` | `head - tail`, computed from counters that wrap around, is the true number, also with an old value of the other side's counter. |
| `EventConservation` | Offered = handled + held by the consumer + in the ring + `drop_count` + the one in a `push` that has not decided yet. |
| `DropsAreJustified` | An event is dropped only if the ring was full according to the last `tail` that the producer loaded. |
| `NoDataRace` | The accesses of the two sides to a slot are ordered. |
| `NoLostConsumerWakeup` | If the consumer sleeps on the eventfd while the ring holds an event, the eventfd was written after the last event was published, or the producer will write it at the end of the current poll of the CQ. |

Liveness needs fairness. Each property names only what it needs.

| Property | Meaning | Assumes |
|----------|---------|---------|
| `NonBlockingProducer` | The producer finishes every poll of the CQ, with every `push` and the notification, whether the ring is full or not. | `ProducerRuns`. **Nothing about the consumer** |
| `EventualDelivery` | Every accepted event is handled. | `ProducerRuns`, `ConsumerRuns`, `StoresSpread` |
| `SteadyDelivery` | The same for endless instances: while the ring holds events, the consumer gets a batch again and again. With `FIFO` and `BoundedCapacity`, every event has its turn. | The same |
| `DeliveryByNotification` | `EventualDelivery` for a consumer on the eventfd | `ProducerRuns`, `ConsumerRuns` |

## Who guarantees what

What the environment has to provide:

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| One producer | there is one `producer` | `agent.go` creates a ring for each queue, and a queue has one poller thread |
| One consumer | there is one `consumer` | Each ring is given to one prober or responder, whose only `runRingLoop` polls it |
| A write of the eventfd is ordered before the read that returns it | `EVENTFD_ORDERS` | Linux: [`eventfd_write` and `eventfd_read`](https://github.com/torvalds/linux/blob/master/fs/eventfd.c) take the same lock, also when the write fails with `EAGAIN`. `eventfd(2)` does not promise it |
| An eventfd stays readable until it is read, and a read resets it to 0 | `consumerWakes` | [`eventfd(2)`](https://man7.org/linux/man-pages/man2/eventfd.2.html) |
| A store becomes visible to other threads in the end (`StoresSpread`, weak fairness) | `headSpreads`, `tailSpreads` | The hardware. C11 only says that it should happen in a reasonable time. Only a consumer on a timer needs it |
| Threads and goroutines get to run (weak fairness) | `ProducerRuns`, `ConsumerRuns` | Linux and the Go runtime |

The implementation has to provide the rest. Each duty is a constant of the model,
and `checks.json` has an instance without it that must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `relaxed_publish` | `.release` on the store of `head` | `NoPhantomRead`, `NoDataRace` |
| `relaxed_look` | `.acquire` on the load of `head` | `NoPhantomRead`, `NoDataRace` |
| `relaxed_release` | `.release` on the store of `tail` | `NoDataRace` |
| `relaxed_reclaim` | `.acquire` on the load of `tail` | `NoDataRace` |
| `unchecked_full` | The check for a full ring | `NoPrematureOverwrite`, `BoundedCapacity`, `FIFO` |
| `blocking_push` | Dropping when the ring is full | `NonBlockingProducer` |
| `uncounted_drops` | Counting drops | `EventConservation` |
| `publish_first` | Writing the slot before publishing it | `NoPhantomRead` |
| `release_first` | Copying slots before releasing them | `NoPrematureOverwrite`, `ExactDelivery` |
| `notify_first` | Writing the eventfd after the events it announces | `NoLostConsumerWakeup`, `EventualDelivery` |
| `blocking_eventfd` | `EFD_NONBLOCK` | `NonBlockingProducer` |
| `narrow_counter` | Counters that go beyond one lap of the ring | `ExactOccupancy`, `NoPrematureOverwrite` |
| `odd_capacity` | A capacity that is a power of two | `NoPrematureOverwrite`, `NoDuplicateDelivery` |

`relaxed_sequential` lacks all four memory orders, but has sequentially consistent
memory. All safety properties hold there. This is why the instances with
`SEQUENTIAL = false` exist: tests on a strongly ordered machine such as x86-64 can
miss the same faults.

`unordered_eventfd` lacks the order of the eventfd. The consumer then wakes, loads the
old `head`, finds nothing and sleeps again with an event in the ring:
`NoLostConsumerWakeup` and `EventualDelivery` fail, although stores spread in the end.

Three more checks leave out a fairness assumption and must fail. The `Never…` checks show that
the model reaches the interesting situations, such as a wrapped counter.

## Contract with the model of CQ polling

`cq_polling.qnt` has the same ring as a list: an event is appended, dropped or taken
in one step, and visible at once. The two models divide the work as follows. Nothing
checks these links by machine; they were compared by hand.

| `cq_polling.qnt` assumes of the ring | Guaranteed here by |
|--------------------------------------|--------------------|
| Taking events returns the oldest ones, each once | `ExactDelivery`, `NoDataRace` |
| The ring holds up to its capacity, and events are lost only when it is full | `BoundedCapacity`, `NoPrematureOverwrite`, `EventConservation`, `DropsAreJustified` |
| `push` and `notify` end without the consumer (part of `PollerRuns`) | `NonBlockingProducer` |
| A consumer that wakes sees the events that the eventfd announced | `DeliveryByNotification` |

| This model assumes of the poller and the consumer | Guaranteed by |
|---------------------------------------------------|---------------|
| A poll of the CQ makes a bounded number of pushes, then writes the eventfd if one of them succeeded (`POLL_BATCH`, `producerEndsPoll`) | The code: `MAX_POLL_BATCH` and `drainCq`. `cq_polling.qnt` shows with `notify_when_empty` that this is needed |
| The eventfd is written in busy mode too | The code: `drainCq`; instance `silent_busy_mode` there |
| The consumer sleeps only after a poll that found nothing | The code: `runRingLoop`; instance `single_batch` there |
| Handling a batch ends (part of `ConsumerRuns`) | For the responder, `NonBlockingResponder` in `responder_ack.qnt` |

The argument is not circular: `NonBlockingProducer` assumes nothing about the consumer.

**One difference.** With weak memory the producer may see an old `tail` and drop an event
although the consumer has just made room. In `cq_polling.qnt` an event that arrives
after the consumer took one is never dropped for this reason. Its properties do not
depend on that: a drop is counted and counts as done. Drops are also covered by
`responder_ack.qnt`, and by `probe_lifecycle.qnt` as lost ACKs.

## Mapping to the code

| Step | Code |
|------|------|
| `init` | `ring.zig` `create`. The code starts both counters at 0; the model also at other values, to reach every alignment |
| `offer` | `cq.zig` `deliverRecv` calls `push` |
| `producerLoadsTail` | `push`: `tail.load(.acquire)` and the comparison with `capacity` |
| `producerWritesSlot` | `push`: `self.buffer[index] = event.*` |
| `producerStoresHead` | `push`: `head.store(.release)` |
| `producerCountsDrop` | `push`: `drop_count.fetchAdd` |
| `producerEndsPoll`, `producerNotifies` | `cq.zig` `drainCq`: `producedCount` changed, `notify` |
| `consumerLoadsHead` | `poll`: `head.load(.acquire)`, `available` and `count` |
| `consumerCopiesSlot` | `poll`: one round of the copy loop |
| `consumerStoresTail` | `poll`: `tail.store(.release)` |
| `consumerHandles` | `bridge.go` `EventRing.Poll` after the call, which converts its own copy; `lifecycle.go` `runRingLoop` |
| `consumerWakes` | `ring_waiter.go` `Wait` |
| `consumerTimer` | `ring_wait.go` `newRingTimerWait` |
| `slotOf`, `distance` | `index` with `mask`; `current_head - current_tail` |
| `headSpreads`, `tailSpreads` | the hardware |

Each side loads its own counter with `.monotonic`. Nobody else writes it, so this load has
no step. `offered`, `delivered`, `raced` and `eventfdHead` are not in the code.
`forget` shortens the history of endless instances and moves all positions back by one lap
of the counters, so that the number of states is finite. No step can tell the difference.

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
   released a slot (`NeverDropsWithRoom`). This is inherent: `push` decides once and
   does not wait.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4
and three checks at a time, with other work on the machine. Times differ between machines; the state counts of
the passing checks do not. The depth can differ by a few, because TLC searches in
parallel. About 18 s of each time is the start of Quint and TLC.

`make test-quint QUINT_JOBS=3 QUINT_ONLY=event_ring`: 49 of 50 checks ended as
expected, in 8 min. The other one was a wrong claim about an instance that must
fail, not a property of the implementation: `odd_capacity` does not violate `FIFO`, but
`NoDuplicateDelivery`. It was replaced, and a check that `unchecked_full` violates
`FIFO` was added; both ended as expected in a run of their own. That makes 51 checks.

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `ring` | all 11 safety properties | 48,752 | 48 | 29 s |
| `ring_endless` | all 11 safety properties | 12,674 | 72 | 29 s |
| `ring_of_four` | all 11 safety properties | 185,531 | 123 | 40 s |
| `wide_counter` | all 11 safety properties | 22,254 | 102 | 25 s |
| `ring_on_eventfd` | all 11 safety properties | 30,392 | 50 | 33 s |
| `sequential` | all 11 safety properties | 20,916 | 47 | 32 s |
| `ring` | `EventualDelivery` | 48,752 | 48 | 53 s |
| `ring` | `NonBlockingProducer` | 48,752 | 48 | 36 s |
| `ring_endless` | `SteadyDelivery` | 12,674 | 72 | 33 s |
| `ring_endless` | `NonBlockingProducer` | 12,674 | 72 | 32 s |
| `ring_of_four` | `SteadyDelivery` | 185,531 | 122 | 77 s |
| `ring_of_four` | `NonBlockingProducer` | 185,531 | 122 | 58 s |
| `wide_counter` | `SteadyDelivery` | 22,254 | 102 | 38 s |
| `ring_on_eventfd` | `DeliveryByNotification` | 30,392 | 48 | 42 s |
| `sequential` | `EventualDelivery` | 20,916 | 45 | 33 s |
| `sequential` | `NonBlockingProducer` | 20,916 | 45 | 29 s |
| `relaxed_sequential` | all 11 safety properties | 20,916 | 45 | 23 s |

TLC explored each of these instances completely. The other 34 checks must find a
counterexample, and did: 26 for a missing mechanism, a missing memory order or a missing
assumption, and 8 for situations that must be reachable.

## Limits

- **The model is finite.** It has rings of 2 to 4 slots, batches of up to three events
  and counters modulo 4 or 8. The finite instances have 5 events; the endless ones have
  no such limit. The eventfd counts to 1, so that its overflow
  occurs. More of each is not expected to add behaviour, but that is an argument and
  not a proof.
- **Weak memory is described by hand**; see
  [above](#what-quint-can-and-cannot-say-about-weak-memory).
- **The code is not checked against the model.** The Zig unit tests of the ring run in one
  thread, so they cannot see a missing memory order.
- **Time has no length.** The model shows that `push` ends and that events are
  delivered in the end, not how long that takes.
- **Endless instances keep only the last two deliveries.** An event that is delivered again
  later still violates `ExactDelivery`, which compares positions.
- **Not in the model:** a stop, which discards what is left in the ring and the batch
  (see `cq_polling.qnt`); creating and destroying the ring; the high-water mark
  `max_occupancy`; the readers of the metrics; the content of an event, of which only the
  identity matters; and an fd that fails for another reason than `EAGAIN`.
