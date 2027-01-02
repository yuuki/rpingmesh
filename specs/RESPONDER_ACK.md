# Formal model of the responder's asynchronous ACKs

The responder answers each probe with two ACKs. The second one carries T4, the
send completion time of the first, so it cannot be sent before that completion
has arrived. No thread waits for it: the responder goroutine posts the first
ACK, and the CQ poller posts the second one from the same send slot. Two threads
and the RNIC therefore share the send slots, and any of the calls can fail.

`responder_ack.qnt` states what must hold for every interleaving of the RNIC,
the poller, the responder and a stop, in [Quint](https://quint-lang.org/), and
TLC checks it in every reachable state of small instances. The model is
independent of the [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md) and `cq_polling.qnt`; see
[How the three models fit together](#how-the-three-models-fit-together). No RDMA
hardware is needed.

```sh
make test-quint QUINT_ONLY=responder_ack   # the checks of this model
make test-quint                            # the checks of all models
```

## Results

- All safety and liveness properties below hold for the implementation, as far
  as the model describes it, whatever call or send fails and whenever a stop
  comes. No fault was found in the protocol.
- The responder never waits for a send completion. It can wait for a free send
  slot, up to 1 s per probe, when all 32 are in use. This wait ends without any
  completion, but only because it has a deadline.
- A send queue that an error stopped is noticed and restarted. This needed a
  change of the poller; see [Findings](#findings).

This is a statement about the model. No test compares the code with it; the
[mapping](#mapping-to-the-code) was made by reading the code.

## Properties

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `AckCausality` | The second ACK is posted only after the poller has read the successful completion of the first ACK of the same probe. |
| `TimestampConsistency` | Every ACK on the wire carries the timestamps of the probe it answers: the same T3 in both ACKs, and in the second one the T4 of its own first ACK. T4 is 0 in the first ACK; no other timestamp is missing. |
| `AddressedToProber` | Every ACK goes to the prober that sent the probe. |
| `AtMostOnceAck` | Each of the two ACKs of a received probe is posted, sent and completed with success at most once. |
| `ExclusiveSlotOwnership` | At most one party relies on a send slot: one outstanding send, the responder, a second ACK that waits for the end of a poll, or the poller that frees the slot. |
| `NoPrematureReuse` | A slot that somebody relies on cannot be allocated, and the buffer of an outstanding send still holds the ACK that was posted. |
| `NoLeakedSlot` | The other direction: a slot that is in use has somebody who will free it. |
| `AhOutlivesWr` | The address handle (AH) of an outstanding send exists and is the one the send was posted with. |
| `SendQueueHasRoom` | There are never more outstanding sends than slots, so neither the send queue nor the CQ overflows. |
| `EveryProbeAccounted` | A probe that nobody works on any more was answered, or counted as a failed pair, or dropped: exactly one of these. |
| `StoppedQueueNoticed` | While the send queue is stopped by an error, the poller has yet to handle that error, or its last attempt to restart the queue failed. |
| `NoUseAfterDestroy` | The QP and the AHs are destroyed only after the responder and the poller have ended. |
| `NoAhAfterDestroy` | A stop leaves no AH behind, unless the QP could not be destroyed. |

A send is outstanding from `ibv_post_send` until the poller has *read* its
completion, as `ibv_post_send(3)` demands, and not only until the RNIC is done.

Liveness needs fairness. Each property names only what it needs.

| Property | Meaning | Assumes |
|----------|---------|---------|
| `NonBlockingResponder` | The responder gets done with every probe that it took, and takes the next one. | `ResponderRuns`, `DeadlinePasses`. **Nothing about completions or the poller** |
| `EventualReclamation` | Every slot in use becomes free again, unless the agent stops. | `PollerRuns`, `ResponderRuns`, `SendsComplete` |
| `ReclamationByPoller` | The same for slots that were posted, also when the responder is stuck and the event ring is full. | `PollerRuns`, `SendsComplete` |
| `EventualOutcome` | Every probe that arrives is answered, counted or dropped in the end. | All four |
| `EventualAnswer` | If nothing fails, every probe that is not dropped gets both ACKs sent. | All four, instance `no_failures` |
| `EventualRepair` | A send queue that an error stopped runs again, or the attempt to restart it failed. Then the next failed send leads to the next attempt. | `PollerRuns` |
| `EventualTeardown` | A stop ends with everything destroyed, although no send may ever complete. | `PollerRuns`, `ResponderRuns`, `StopRuns` |

**Sent is not delivered.** A completion with success means that the RNIC has sent
the ACK. UD has no acknowledgement, so it says nothing about the prober. The
model keeps `wire` (sent) and `delivered` apart. No property concludes a
delivery, and the claim `SuccessMeansDelivered` must fail. A completion with an
error does not mean "not sent" either: the model allows both.

## Who guarantees what

What the environment has to provide:

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| Every signaled send completes, with success or an error (`SendsComplete`, weak fairness) | `rnicStep` | RNIC and driver. Needed for reclamation only |
| Reading a completion removes it from the CQ | `POLL_CONSUMES`; `repeated_completions` violates `AtMostOnceAck` without it | [`ibv_poll_cq(3)`](https://github.com/linux-rdma/rdma-core/blob/master/libibverbs/man/ibv_poll_cq.3). Some `rdma_rxe` versions break this in the extended API; `cq.zig` therefore uses `ibv_poll_cq` with software timestamps |
| Sends of a QP execute and complete in the order in which they were posted | `sq` and `cq` are lists | RNIC. The safety properties do not need it: they also held in a trial, before SQE was added to the model, in which the RNIC executed the sends of `responder` in any order (157,476 states) |
| A send that `ibv_post_send` rejects raises no completion, and one that it accepts raises one | `responderIsRejected`, `pollerPostsSecond` | [`ibv_post_send(3)`](https://github.com/linux-rdma/rdma-core/blob/master/libibverbs/man/ibv_post_send.3); every send is `IBV_SEND_SIGNALED` |
| `ibv_post_send` can be called by two threads on one QP | each post is one step | The provider's lock; see the comment on `postUdSend` in `memory.zig` |
| Only `wr_id` and `status` are valid in a completion with an error | `pollerTakes` uses nothing else | [`ibv_poll_cq(3)`](https://github.com/linux-rdma/rdma-core/blob/master/libibverbs/man/ibv_poll_cq.3) |
| A QP leaves SQE by `ibv_modify_qp` to RTS, also while another thread posts. Each send posted in SQE completes with an error | `pollerRepairs`, `rnicSends` | Driver and RNIC. The kernel's MAD layer and IPoIB repair their QPs in this way |
| The RNIC uses no buffer or AH of a QP that was destroyed | `destroyQp` | RNIC and driver |
| The completion time of a send and of a receive is not 0, and two receives have different times | tags instead of times | RNIC clock. Not guaranteed if the clock is coarse or set back |
| Threads and goroutines get to run (weak fairness) | `PollerRuns`, `ResponderRuns`, `StopRuns` | Linux and the Go runtime |
| The deadline of 1 s passes (`DeadlinePasses`, weak fairness) | `responderGivesUp` | The clock |

There is no assumption that the network delivers anything, that a verb succeeds,
or that a send succeeds.

The implementation has to provide the rest. Each duty is a constant of the
model, and `checks.json` has an instance without it that must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `eager_second` | Posting the second ACK only after the first completed | `AckCausality`, `TimestampConsistency`, `SendQueueHasRoom` |
| `unchecked_status` | Checking the status of that completion | `AckCausality` |
| `unstamped_t4` | Writing T4 into the second ACK | `TimestampConsistency` |
| `shared_t4` | Keeping T4 per slot | `TimestampConsistency` |
| `early_release` | Keeping the slot until the second ACK completed | `NoPrematureReuse`, `ExclusiveSlotOwnership` |
| `late_mode` | Setting the slot's mode before the post | `EveryProbeAccounted` |
| `free_before_clean` | Clearing AH and mode before the slot is marked free | `ExclusiveSlotOwnership`, `AhOutlivesWr`, `AddressedToProber` |
| `sync_wait` | Not waiting for the completion | `NonBlockingResponder` |
| `endless_wait` | The deadline of the wait for a slot | `NonBlockingResponder` |
| `deaf_wait` | Looking for a stop during that wait | `EventualTeardown` |
| `blocking_ring` | Dropping events when the event ring is full | `ReclamationByPoller` |
| `no_join` | Ending both threads before the QP is destroyed | `NoUseAfterDestroy` |
| `ahs_before_qp` | Destroying the last AHs after the QP | `AhOutlivesWr` |
| `ahs_despite_qp` | Keeping them if the QP could not be destroyed | `AhOutlivesWr` |
| `no_repair` | Moving the QP from SQE back to RTS | `StoppedQueueNoticed`, `EventualRepair` |
| `ahs_left` | Destroying the AHs of slots that a stop finds in use | `NoAhAfterDestroy` |
| `leak_without_ah`, `leak_rejected_first`, `leak_failed_first`, `leak_rejected_second`, `leak_finished_pair` | Freeing the slot at the named one of the five places where a pair ends | `NoLeakedSlot`; `leak_failed_first` also `EventualReclamation` |

Three more checks leave out an assumption (`HandledWithoutDeadline`,
`ReclaimedWithout…`) and must fail, and so must `EventualAnswer` when sends can
fail. The `Never…` checks show that the model reaches the interesting
situations, such as two pairs in
flight at different ACKs.

## How the three models fit together

Each model assumes what another one guarantees. No state is shared, and nothing
checks these links by machine: they were compared by hand.

| This model assumes | Guaranteed by |
|--------------------|---------------|
| The poller reads every completion once (`pollerTakes`, `PollerRuns`) | `cq_polling.qnt`: `NoLostWakeup`, `SleepsArmed` and `NoDuplicateProcessing` |
| A probe in the ring wakes the responder (`responderTakes`, `ResponderRuns`) | `cq_polling.qnt`: `NoLostConsumerWakeup` |

| This model guarantees | Assumed by |
|-----------------------|------------|
| `NonBlockingResponder`: handling an event ends | `cq_polling.qnt`: `ConsumerRuns` |
| The poller posts second ACKs in a bounded number of steps and waits for nobody (`ReclamationByPoller`) | `cq_polling.qnt`: `PollerRuns` |
| `SendQueueHasRoom`: at most 32 send completions, beside 256 receives, in a CQ of 512 | `cq_polling.qnt`: the CQ does not overrun |
| `AtMostOnceAck`: one ACK pair for each received copy of a probe | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md): at most as many ACK pairs as copies of the probe |
| `TimestampConsistency`: both ACKs of a pair carry the same T3, and no timestamp is 0 | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md): the assumptions about T3 and zero |

The argument is not circular. The responder needs the poller to be *woken*, but
`NonBlockingResponder` assumes nothing about the poller or about completions, and
the poller's side assumes nothing about the responder. The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md) gives
nothing back: this model has no assumption about the prober.

## Mapping to the code

| Step | Code |
|------|------|
| `probeArrives`, `rnicStep` | RNIC, driver and network |
| `pollerTakes`, a probe | `cq.zig` `deliverRecv`; `ring.zig` `push` |
| `pollerTakes`, a send | `cq.zig` `signalSendCompletion`, by `sendSlotMode`; `PendingSecondAcks.add` |
| `pollerEndsPoll` | `cq.zig` `pollCqClassic`, `pollCqExtended`: `MAX_POLL_BATCH` |
| `pollerRepairs` | `cq.zig` `finishPoll`, `repairSendQueue` |
| `pollerPostsSecond` | `cq.zig` `flushPendingSecondAcks` |
| `pollerCleans`, `pollerFrees` | `types.zig` `releaseSendSlot`: AH and mode, then `freeSendSlot` |
| `pollerExits` | `cq.zig` `drainCq` and the poller loops: `running` |
| `responderTakes`, `responderStops` | `lifecycle.go` `runRingLoop`; `responder.go` `handleEvent` |
| `responderAllocates` | `types.zig` `allocSendSlot`, called by `packet.zig` `prepareSendSlot` |
| `responderGivesUp`, `responderStopsTrying` | `responder.go` `sendAckPair`: `ackSlotWaitTimeout`, `stopCh` and `ctx` |
| `responderPrepares` | `packet.zig` `prepareSendSlot`, `stageAckPair`, `setSendSlotMode` |
| `responderHasNoAh` | `packet.zig` `prepareSendSlot`: `errdefer freeSendSlot` |
| `responderPosts` | `packet.zig` `postPrepared`; `memory.zig` `postUdSend` |
| `responderIsRejected`, `responderCleans`, `responderFrees` | `packet.zig` `postPrepared`: `releaseSendSlot` |
| `requestStop`, `clearRunning` | `responder.go` `Destroy`: `lifecycle.stop`, then `destroyQueue` |
| `joinPoller` | `cq.zig` `stopCqPollerThread` |
| `destroyQp`, `destroyRest` | `queue.zig` `destroyQueue`: `ibv_destroy_qp`, `destroyAllSendSlotAhs` |
| `recycle` | none; makes executions endless |

| State | Code |
|-------|------|
| `slots` | `send_slot_states`, `send_slot_modes`, `send_slot_ah`, `send_slot_remote_qpn` and `send_bufs` of `UdQueue` |
| `pending` | `PendingSecondAcks` |
| `sqStopped` | The state SQE of the QP |
| `sendFailed` | `PendingSecondAcks.send_failed` |
| `counted` | `async_ack_failures`, but for each probe |
| `dropped` | The drop count of the event ring, or the error that `handleEvent` logs (nothing on a stop) |

`responderPublishes` and `responderHasWaited` belong to variants and never happen in
the implementation. `wire`, `delivered`, `repairFailed`, `arrived`, `hist` and the `probe` of a
send exist for the properties only (and to recycle probes): every other step
finds a probe through its slot, as the code does.

## Findings

1. **Fixed: a send queue that stopped was not repaired** (found by reading, not
   seen on hardware). After a send completes with an error, a UD QP can go to the
   *send queue error* state (SQE), in which every later send fails, too. It stays
   there until somebody moves it back with `ibv_modify_qp`: the
   [state table of the Linux kernel](https://github.com/torvalds/linux/blob/master/drivers/infiniband/core/verbs.c)
   has this transition for UD. The agent never did that, so the responder would
   have answered no probe until the agent restarted. Now the poller does it at
   the end of a poll in which a send failed. The instance `no_repair` shows the
   fault. A QP in the *error* state (ERR), to which `rdma_rxe` goes, is still not
   repaired.
2. **"Never blocks" has a limit.** With all slots in use the responder waits up to
   1 s for each probe. If completions stopped altogether, it would handle one
   probe per second, and the event ring would drop the rest. It would still end
   at once on a stop. `HandledWithoutDeadline` shows that the deadline is needed.
3. **Pairs that a stop cuts off are not counted.** A first ACK may be sent and its
   second ACK never posted (`NeverStopCutsPair`). `async_ack_failures` does not
   include such a pair; the prober reports a timeout.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4
and two checks at a time, with other work on the machine. Times differ between
machines; the state counts of the passing checks do not. About 30 s of each time
is the start of Quint and TLC.

`make test-quint QUINT_JOBS=2 QUINT_ONLY=responder_ack`: all 68 checks ended as
expected, in 27 min 51 s.

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `responder` | all 13 safety properties | 171,990 | 52 | 53 s |
| `responder_endless` | all 13 safety properties | 337,920 | 70 | 59 s |
| `tiny_ring` | all 13 safety properties | 55,708 | 52 | 39 s |
| `no_failures` | all 13 safety properties | 4,406 | 52 | 36 s |
| `lossy_network` | all 13 safety properties | 50,078 | 37 | 38 s |
| `responder` | `NonBlockingResponder` | 171,990 | 52 | 57 s |
| `responder` | `EventualReclamation` | 171,990 | 52 | 65 s |
| `responder` | `ReclamationByPoller` | 171,990 | 52 | 63 s |
| `responder` | `EventualOutcome` | 171,990 | 52 | 76 s |
| `responder` | `EventualRepair` | 171,990 | 52 | 56 s |
| `responder` | `EventualTeardown` | 171,990 | 52 | 69 s |
| `responder_endless` | `NonBlockingResponder` | 337,920 | 70 | 100 s |
| `responder_endless` | `EventualReclamation` | 337,920 | 70 | 88 s |
| `responder_endless` | `ReclamationByPoller` | 337,920 | 70 | 84 s |
| `responder_endless` | `EventualOutcome` | 337,920 | 70 | 123 s |
| `responder_endless` | `EventualRepair` | 337,920 | 70 | 72 s |
| `responder_endless` | `EventualTeardown` | 337,920 | 70 | 99 s |
| `tiny_ring` | `NonBlockingResponder` | 55,708 | 52 | 45 s |
| `tiny_ring` | `EventualReclamation` | 55,708 | 52 | 62 s |
| `tiny_ring` | `ReclamationByPoller` | 55,708 | 52 | 58 s |
| `tiny_ring` | `EventualOutcome` | 55,708 | 52 | 69 s |
| `tiny_ring` | `EventualRepair` | 55,708 | 52 | 53 s |
| `tiny_ring` | `EventualTeardown` | 55,708 | 52 | 52 s |
| `no_failures` | `EventualAnswer` | 4,406 | 52 | 48 s |

TLC explored each of these instances completely. The other 44 checks must find a
counterexample, and did: 34 for a missing mechanism, a weaker environment or a
missing assumption, and 10 for situations that must be reachable.

Each check runs two Java processes that may take up to 4 GB each. In a container
with 15 GB, three checks beside a compiler ran out of memory, and the checks that
were killed were reported as failed.

## Limits

- **The model is finite.** It has up to three probes at a time, one or two send
  slots instead of 32, an event ring of one or two entries and polls of up to two
  completions. More of each is not expected to add behaviour, but that is an
  argument and not a proof.
- **Steps are atomic and sequentially consistent.** Memory ordering is not
  modelled: the release and acquire operations on `send_slot_states`,
  `send_slot_modes` and `send_slot_ah` are trusted to make each step look like
  one. The scan of `allocSendSlot` is one step.
- **The code is not checked against the model.** The Zig unit tests check single
  steps of it, such as the reclaim after a failed first ACK and the repair of the
  send queue.
- **Time has no length.** The model shows that a wait ends, not that it ends
  within 1 s, and says nothing about whether T4 is later than T3.
- **Timestamps are tags.** They show which event a value came from, not how
  accurate it is. With software timestamps T4 is the time at which the poller
  read the completion.
- **Probes in endless instances reuse their names,** and so their tags. That an
  ACK does not carry a timestamp of an earlier probe is shown by the instances
  whose probes are all different.
- **One responder per queue** is assumed, as in the code. The mailbox of synchronous
  sends is not in the model, because the responder's queue has none.
- **Not in the model:** receive slots and their reposting, malformed probes, the
  contents of an ACK other than its timestamps and address, sleeping and waking
  (see `cq_polling.qnt`), a failure of `ibv_dereg_mr`, the memory of a queue whose
  QP could not be destroyed, the state ERR of a QP, a restart of the responder on the same queue, and
  the removal of the device.
