# Formal model of CQ polling

A completion gets from the completion queue (CQ) of the RNIC to Go in two hops:
the Zig poller thread reads the CQ and fills the event ring, and the Go consumer
empties the ring. In event mode both sleep whenever they have nothing to do. If
a wake-up got lost, a probe would wait for a timeout, or for ever.

`cq_polling.qnt` states what must hold for every interleaving of the RNIC, the
poller, the consumer and a stop, in [Quint](https://quint-lang.org/), and TLC
checks it in every reachable state of small instances. It is independent of
`probe_lifecycle.qnt`: a completion is only an identity here. No RDMA hardware
is needed.

```sh
make test-quint QUINT_ONLY=cq_polling   # the checks of this model
make test-quint                         # the checks of both models
```

## Results

- All safety and liveness properties below hold for the implementation, as far
  as the model describes it, including a fallback to busy polling at any time.
- Events alone make every completion progress. The 100 ms timeout is not needed
  for that; it only covers a provider that loses an event.
- Two liveness properties need the assumption that completions do not arrive for
  ever as fast as the poller reads them. See [Findings](#findings).

This is a statement about the model. No test compares the code with it; the
[mapping](#mapping-to-the-code) was made by reading the code.

## Properties

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `NoLostWakeup` | If the poller sleeps in `poll()` while the CQ holds a completion, an event was raised that it has not read, or the shutdown eventfd is readable. A timeout does not count as a wake-up. |
| `NoLostConsumerWakeup` | If the consumer sleeps on the eventfd while the ring holds a completion, the eventfd is readable, the poller is about to write it, or the agent is stopping. |
| `ArmBeforeDrain` | The poller sleeps only after it armed the CQ and then, not before, found it empty. |
| `SleepsArmed` | While the poller sleeps, the CQ is armed or an event of it is on its way. |
| `NoDuplicateProcessing` | The poller reads a completion once. The consumer handles it at most once, and never if it was dropped or is not for the consumer. |
| `NoLostCompletion` | A completion that arrived is in exactly one place: the CQ, the ring, the consumer's batch, or done. |
| `FallbackNeverWaits` | A poller in busy mode never sleeps on the completion channel. |
| `NoUseAfterDestroy` | When the CQ is destroyed, the poller has exited and the consumer has stopped. |

A completion is done when the consumer handled it, when it had nothing for the
consumer (a send completion or a malformed packet), or when it was dropped, and
counted, because the ring was full.

Liveness needs fairness. Each property names only what it needs; "threads run"
means that the poller, the consumer and, for a stop, the stopping goroutines get
to run (`PollerRuns`, `ConsumerRuns`, `StopRuns`).

| Property | Meaning | Assumes |
|----------|---------|---------|
| `EventualProcessing` | Every completion is done in the end, unless the agent stops: progress by **notification** | Threads run, `EventsArrive`, `DrainsEnd` |
| `ProcessingByTimeout` | The same: progress by **timeout** | Threads run, `TimeoutsFire`, `DrainsEnd` |
| `FallbackProgress` | The same once the poller is in busy mode, also when the consumer still sleeps on the eventfd | Threads run, `DrainsEnd` |
| `EventualShutdown` | A stop ends with the CQ destroyed | Threads run, `DrainsEnd` |
| `ShutdownByTimeout` | The same for a poller without a shutdown eventfd | Threads run, `TimeoutsFire`, `DrainsEnd` |

`EventualProcessing` does not assume that a timeout fires, and
`ProcessingByTimeout` does not assume that an event arrives. The instance
`no_timeout` has no timeout at all.

## Who guarantees what

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| An armed CQ raises one event for the next completion | `complete` | libibverbs, [`ibv_req_notify_cq(3)`](https://github.com/linux-rdma/rdma-core/blob/master/libibverbs/man/ibv_req_notify_cq.3.md): "one shot", for any new CQE when `solicited_only` is 0 |
| Completions that were in the CQ before the arm raise **no** event, or may raise one | `pollerArm`, both cases | Not guaranteed either way, so the code must not rely on it |
| An event can come although the CQ is empty | follows from the steps | [`ibv_get_cq_event(3)`](https://github.com/linux-rdma/rdma-core/blob/master/libibverbs/man/ibv_get_cq_event.3) says so |
| A completion can be read once its event is readable | `complete` adds it before `deliverEvent` | RNIC and driver |
| Reading a completion removes it from the CQ | `POLL_CONSUMES` | The provider. Some `rdma_rxe` versions break this in the extended API; `cq.zig` therefore uses `ibv_poll_cq` with software timestamps |
| `ibv_destroy_cq` waits for unacknowledged events | `destroyCq` | `ibv_get_cq_event(3)` |
| The CQ does not overrun | the CQ has no limit | The implementation: `CQ_SIZE` covers all send and receive slots |
| An event that was raised becomes readable (`EventsArrive`, weak fairness) | `deliverEvent` | RNIC, driver and kernel |
| An eventfd stays readable until it is read, and a read resets it to 0 | `eventfd`, `wakeFd` | Linux, [`eventfd(2)`](https://man7.org/linux/man-pages/man2/eventfd.2.html) |
| `poll()` ends after its timeout (`TimeoutsFire`, weak fairness) | `pollerTimesOut` | Linux |
| Threads and goroutines get to run, and a sleep of fixed length ends (weak fairness) | `PollerRuns`, `ConsumerRuns`, `StopRuns` | Linux and the Go runtime |
| The poller finds the CQ empty again and again (`DrainsEnd`) | `always(eventually(s.poller != Drain))` | **Nobody**: it depends on the load |

The implementation has to provide the rest. Each duty is a constant of the
model, and `checks.json` has an instance without it that must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `drain_first` | Arming before draining | `ArmBeforeDrain`, `NoLostWakeup`, `EventualProcessing` |
| `single_poll` | Reading the CQ until it is empty | `NoLostWakeup` |
| `silent_busy_mode` | Writing the ring's eventfd in busy mode too | `NoLostConsumerWakeup`, `FallbackProgress` |
| `single_batch` | Polling the ring until it is empty before sleeping | `NoLostConsumerWakeup` |
| `unacked_events` | Acknowledging every event | `EventualShutdown` |
| `waiter_left_open` | Closing the waiter on a stop | `EventualShutdown` |
| `no_join` | Joining the poller before the CQ is destroyed | `NoUseAfterDestroy` |

`drain_first` still has `ProcessingByTimeout`: the timeout would hide this fault,
at up to 100 ms per completion. That is why `NoLostWakeup` does not accept a
timeout.

These instances have a weaker environment, or lack an optional descriptor:

| Instance | Situation | Result |
|----------|-----------|--------|
| `lost_events` | The provider does not raise every event | `NoLostWakeup` and `EventualProcessing` fail, `ProcessingByTimeout` holds |
| `repeated_completions` | Reading does not remove a completion | `NoDuplicateProcessing` fails |
| `no_wake_fd` | The shutdown eventfd could not be created | `EventualShutdown` fails, `ShutdownByTimeout` holds |
| `no_ring_fd` | The ring's eventfd could not be created | Everything that was checked holds; the consumer uses a timer |
| `no_timeout` | `poll()` has no timeout | Everything that was checked holds |

Five more checks drop one fairness assumption each (`ProcessedWithout…`,
`ShutdownWithoutDrainsEnd`) and must fail. The `Never…` checks show that the
model reaches the interesting situations, such as a completion between the last
empty poll and the sleep.

## Mapping to the code

| Step | Code |
|------|------|
| `init` | `queue.zig` `decideCqEventMode`: the first arm decides the mode |
| `complete`, `completeSilently`, `deliverEvent` | RNIC, driver and kernel |
| `pollerCheck` | `cq.zig`: the loop conditions of `eventPollerLoop` and `busyPollerLoop`, and the check between them in `cqPollerLoop` |
| `pollerArm`, `pollerArmFails` | `eventPollerLoop`: `ibv_req_notify_cq` |
| `pollerTake`, `pollerFindsEmpty` | `drainCq`, `pollCqCompletions`; `ring.zig` `push` |
| `pollerNotify` | `drainCq`: `notify` if `producedCount` changed |
| `pollerWakes`, `pollerTimesOut` | `waitForCqEvent` |
| `pollerSleepEnds` | `busyPollerLoop`: `nanosleep` |
| `consumerStarts` | `ring_wait.go` `newRingIdleWait`, with the mode from `rdma_create_queue` |
| `consumerPolls`, `consumerHandles` | `lifecycle.go` `runRingLoop`; `ring.zig` `poll` |
| `consumerWakes`, `consumerWaitFails` | `ring_waiter.go` `Wait` |
| `consumerTimer` | `ring_wait.go` `newRingTimerWait` |
| `requestStop`, `closeWaiter` | `lifecycle.stop`; the goroutine in `newRingIdleWait` |
| `clearRunning`, `writeWakeFd`, `joinPoller` | `stopCqPollerThread`, after `lifecycle.stop` has waited for the consumer |
| `destroyCq` | `destroyQueue`: `ibv_destroy_cq` |
| `recycle` | none; makes executions endless |

The ghost variables `armedThisTurn` and `emptyAfterArm` exist for
`ArmBeforeDrain` only.

## Findings

No fault was found that loses a wake-up. Three observations remain. The code is
unchanged.

1. **A drain without end starves the consumer.** `drainCq` writes the ring's
   eventfd only once the CQ is empty. If completions kept arriving as fast as
   the poller reads them, a sleeping consumer would not wake, and the ring would
   fill up and drop events (`ProcessedWithoutDrainsEnd`).
2. **The same drain delays a stop.** `drainCq` does not look at `running`, so
   `stopCqPollerThread` would wait as long (`ShutdownWithoutDrainsEnd`).
   Both need a load that keeps the CQ filled without a gap. Notifying and
   checking `running` after each poll of up to 32 completions would remove the
   assumption.
3. **`uses_cq_events` is read without synchronization.** `rdma_create_queue`
   reads this plain `bool` for Go after the poller thread has started, and the
   poller clears it when arming fails. This is formally a data race. Either
   value is safe for the protocol: the model lets the consumer start with both.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4
and four checks at a time. Times differ between machines; the state counts of
the passing checks do not.

`make test-quint QUINT_JOBS=4`: all 98 checks of both models ended as expected, in
18 min 50 s. 50 of them are for this model; these took between 15 s and 118 s each.

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `poller` | all 8 safety properties | 186,161 | 35 | 28 s |
| `poller_endless` | all 8 safety properties | 263,394 | 35 | 32 s |
| `small_ring` | all 8 safety properties | 428,349 | 36 | 34 s |
| `no_timeout` | all 8 safety properties | 106,849 | 30 | 27 s |
| `no_ring_fd` | all 8 safety properties | 90,541 | 33 | 25 s |
| `poller` | `EventualProcessing` | 186,161 | 35 | 61 s |
| `poller` | `FallbackProgress` | 186,161 | 35 | 62 s |
| `poller` | `EventualShutdown` | 186,161 | 35 | 47 s |
| `poller_endless` | `EventualProcessing` | 263,394 | 35 | 90 s |
| `poller_endless` | `FallbackProgress` | 263,394 | 35 | 87 s |
| `poller_endless` | `EventualShutdown` | 263,394 | 35 | 58 s |
| `small_ring` | `EventualProcessing` | 428,349 | 36 | 118 s |
| `small_ring` | `FallbackProgress` | 428,349 | 36 | 109 s |
| `small_ring` | `EventualShutdown` | 428,349 | 36 | 74 s |
| `poller` | `ProcessingByTimeout` | 186,161 | 35 | 63 s |
| `poller_endless` | `ProcessingByTimeout` | 263,394 | 35 | 85 s |
| `no_timeout` | `EventualProcessing` | 106,849 | 30 | 48 s |
| `no_timeout` | `EventualShutdown` | 106,849 | 30 | 36 s |
| `no_ring_fd` | `EventualProcessing` | 90,541 | 33 | 45 s |
| `no_ring_fd` | `EventualShutdown` | 90,541 | 33 | 32 s |
| `no_wake_fd` | `ShutdownByTimeout` | 185,883 | 35 | 44 s |
| `lost_events` | `ProcessingByTimeout` | 92,786 | 33 | 41 s |
| `drain_first` | `ProcessingByTimeout` | 98,693 | 33 | 39 s |

TLC explored each of these instances completely. The other 27 checks must find a
counterexample, and did: 19 for a missing mechanism, a weaker environment or a
missing assumption, and 8 for situations that must be reachable.

## Limits

- **The model is finite.** It has three completions at a time, a ring of two
  entries and at most two unread events. The environment holds a completion back
  if it would raise a third event. More of each is not expected to add
  behaviour, but that is an argument and not a proof.
- **Steps are atomic and sequentially consistent.** The model does not cover
  memory ordering: the release and acquire operations of the ring and of
  `running` are trusted to make each step look like one. It also trusts that the
  ring has one producer and one consumer.
- **The code is not checked against the model.** There is no replay of
  executions as for the prober.
- **Time has no length.** The model shows that a completion is processed in the
  end, not within 100 ms.
- **Not in the model:** the contents of completions and events, reposting of
  receive slots, the mailbox of synchronous sends, the second ACK that the
  poller posts, a CQ overrun, failures of `ibv_get_cq_event` or of an eventfd
  write, and restarts of a consumer on the same ring.
- **After a stop, completions that are left in the CQ, the ring or the batch are
  discarded.** This is by design; `EventualProcessing` excludes it.
