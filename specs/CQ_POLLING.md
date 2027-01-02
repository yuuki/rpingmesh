# Formal model of CQ polling

A completion gets from the completion queue (CQ) of the RNIC to Go in two hops:
the Zig poller thread reads the CQ and fills the event ring, and the Go consumer
empties the ring. In event mode both sleep whenever they have nothing to do. If
a wake-up got lost, a probe would wait for a timeout, or for ever.

`cq_polling.qnt` states what must hold for every interleaving of the RNIC, the
poller, the consumer and a stop, in [Quint](https://quint-lang.org/), and TLC
checks it in every reachable state of small instances. It is independent of
the [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md): a completion is only an identity here. No RDMA hardware
is needed.

```sh
make test-quint QUINT_ONLY=cq_polling   # the checks of this model
make test-quint                         # the checks of all models
```

## Results

- All safety and liveness properties below hold for the implementation, as far
  as the model describes it, including a fallback to busy polling at any time.
- Events alone make every completion progress. The 100 ms timeout is not needed
  for that; it only covers a provider that loses an event.
- None of this assumes that the CQ is ever empty: completions may arrive for
  ever as fast as the poller reads them. This needed a change of `drainCq`; see
  [Findings](#findings).

This is a statement about the model. No test compares the code with it; the
[mapping](#mapping-to-the-code) was made by reading the code.

## Properties

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `NoLostWakeup` | If the poller sleeps in `poll()` while the CQ holds a completion, an event was raised that it has not read, or the shutdown eventfd is readable. A timeout does not count as a wake-up. |
| `NoLostConsumerWakeup` | If the consumer sleeps on the eventfd while the ring holds a completion, the eventfd is readable, the poller will write it after the current poll of the CQ, or the agent is stopping. |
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
| `EventualProcessing` | Every completion is done in the end, unless the agent stops: progress by **notification** | Threads run, `EventsArrive` |
| `ProcessingByTimeout` | The same: progress by **timeout** | Threads run, `TimeoutsFire` |
| `FallbackProgress` | The same once the poller is in busy mode, also when the consumer still sleeps on the eventfd | Threads run |
| `EventualShutdown` | A stop ends with the CQ destroyed | Threads run |
| `ShutdownByTimeout` | The same for a poller without a shutdown eventfd | Threads run, `TimeoutsFire` |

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

The implementation has to provide the rest. Each duty is a constant of the
model, and `checks.json` has an instance without it that must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `drain_first` | Arming before draining | `ArmBeforeDrain`, `NoLostWakeup`, `EventualProcessing` |
| `single_poll` | Reading the CQ until it is empty | `NoLostWakeup` |
| `notify_when_empty` | Writing the ring's eventfd after each poll of the CQ | `NoLostConsumerWakeup`, `EventualProcessing` |
| `stop_when_empty` | Reading the running flag before each poll of the CQ | `EventualShutdown` |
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

Three more checks leave out assumptions (`ProcessedWithout…`) and must fail. The `Never…` checks show that the
model reaches the interesting situations, such as a completion between the last
empty poll and the sleep.

## Mapping to the code

| Step | Code |
|------|------|
| `init` | `queue.zig` `decideCqEventMode`: the first arm decides the mode |
| `complete`, `completeSilently`, `deliverEvent` | RNIC, driver and kernel |
| `pollerCheck` | `cq.zig`: the loop conditions of `eventPollerLoop` and `busyPollerLoop`, and the check between them in `cqPollerLoop` |
| `pollerArm`, `pollerArmFails` | `eventPollerLoop`: `ibv_req_notify_cq` |
| `pollerTake`, `pollerEndsPoll` | `pollCqCompletions`, which reads up to `MAX_POLL_BATCH` completions; `ring.zig` `push` |
| `pollerFindsEmpty`, `pollerSeesStop` | `drainCq`: a poll that reads nothing, and the loop condition |
| `pollerNotify` | `drainCq`: `notify` if `producedCount` changed in this poll |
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

No fault was found that loses a wake-up between the CQ and the poller. The first
version of this model needed the assumption that the poller finds the CQ empty
again and again, which nobody guarantees. That led to three changes:

1. **Fixed: a drain without end starved the consumer.** `drainCq` wrote the
   ring's eventfd only once the CQ was empty. While completions arrived as fast
   as the poller read them, a sleeping consumer did not wake, and the ring filled
   up and dropped events. Now `drainCq` notifies after each poll of the CQ, which
   reads at most 32 completions. The instance `notify_when_empty` shows the fault.
2. **Fixed: the same drain held up a stop.** `drainCq` did not look at `running`.
   Now it does before each poll. The instance `stop_when_empty` shows the fault.
3. **Fixed: `uses_cq_events` was a plain `bool`** that `rdma_create_queue` read
   for Go while the poller could clear it, which is a data race. It is atomic
   now. Either value is safe for the protocol: the model lets the consumer start
   with both.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4
and four checks at a time. Times differ between machines; the state counts of
the passing checks do not.

`make test-quint QUINT_JOBS=4`: all 100 checks of the two models of that time ended as expected, in
22 min, with other work on the machine. 52 of them are for this model; these took
between 14 s and 133 s each.

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `poller` | all 8 safety properties | 219,576 | 37 | 27 s |
| `poller_endless` | all 8 safety properties | 392,070 | 37 | 37 s |
| `small_ring` | all 8 safety properties | 488,980 | 39 | 39 s |
| `no_timeout` | all 8 safety properties | 132,080 | 32 | 26 s |
| `no_ring_fd` | all 8 safety properties | 109,982 | 35 | 27 s |
| `poller` | `EventualProcessing` | 219,576 | 37 | 69 s |
| `poller` | `FallbackProgress` | 219,576 | 37 | 62 s |
| `poller` | `EventualShutdown` | 219,576 | 37 | 47 s |
| `poller_endless` | `EventualProcessing` | 392,070 | 37 | 133 s |
| `poller_endless` | `FallbackProgress` | 392,070 | 37 | 119 s |
| `poller_endless` | `EventualShutdown` | 392,070 | 37 | 78 s |
| `small_ring` | `EventualProcessing` | 488,980 | 39 | 127 s |
| `small_ring` | `FallbackProgress` | 488,980 | 39 | 112 s |
| `small_ring` | `EventualShutdown` | 488,980 | 39 | 81 s |
| `poller` | `ProcessingByTimeout` | 219,576 | 37 | 64 s |
| `poller_endless` | `ProcessingByTimeout` | 392,070 | 37 | 119 s |
| `no_timeout` | `EventualProcessing` | 132,080 | 32 | 48 s |
| `no_timeout` | `EventualShutdown` | 132,080 | 32 | 42 s |
| `no_ring_fd` | `EventualProcessing` | 109,982 | 35 | 45 s |
| `no_ring_fd` | `EventualShutdown` | 109,982 | 35 | 38 s |
| `no_wake_fd` | `ShutdownByTimeout` | 219,298 | 37 | 51 s |
| `lost_events` | `ProcessingByTimeout` | 121,327 | 35 | 46 s |
| `drain_first` | `ProcessingByTimeout` | 115,346 | 35 | 42 s |

TLC explored each of these instances completely. The other 29 checks must find a
counterexample, and did: 20 for a missing mechanism, a weaker environment or a
missing assumption, and 9 for situations that must be reachable.

## Limits

- **The model is finite.** It has three completions at a time, a ring of two
  entries, polls of up to two completions and at most two unread events. The
  environment holds a completion back if it would raise a third event. More of
  each is not expected to add behaviour, but that is an argument and not a proof.
- **Steps are atomic and sequentially consistent.** The model does not cover
  memory ordering: the release and acquire operations of `running` are trusted to
  make each step look like one. Those of the ring have a model of their own,
  [lean/EVENT_RING.md](../lean/EVENT_RING.md), which also says where a ring under weak memory
  differs from the list used here. Both trust that the ring has one producer and
  one consumer.
- **The code is not checked against the model.** There is no replay of
  executions as for the prober.
- **Time has no length.** The model shows that a completion is processed in the
  end, not within 100 ms.
- **Not in the model:** the contents of completions and events, reposting of
  receive slots, the mailbox of synchronous sends, the second ACK that the
  poller posts (see [RESPONDER_ACK.md](RESPONDER_ACK.md)), a CQ overrun, failures of `ibv_get_cq_event` or of an eventfd
  write, and restarts of a consumer on the same ring.
- **After a stop, completions that are left in the CQ, the ring or the batch are
  discarded.** This is by design; `EventualProcessing` excludes it.
