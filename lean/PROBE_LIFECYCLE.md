# The life cycle of a probe

The prober collects the six timestamps of a probe from three inputs that arrive
in any order on two goroutines: the send completion (T1, T2), the first ACK
(T3, T5) and the second ACK (T3, T4, T6). A periodic sweep and a failed send
can end the probe as well. When the network duplicates the probe, there are two
ACK pairs, and only the ACKs of one pair belong together. `Verification/ProbeLifecycle/`
states what must hold for every interleaving of these steps and proves it. It says nothing
about the code by itself; [the comparison with the code](#comparison-with-the-code) is a test.

## The model

The model follows the contract in
[docs/architecture.md](../docs/architecture.md#6-timestamp-protocol) and
[docs/design-notes.md](../docs/design-notes.md), not the code. Each step is
what the prober does while it holds the lock of its pending table, or one move
of the environment. The prober emits a result after it has released the lock.
With `atomicEmit = false`, as in the replay, `emit` is a step of its own, so other steps
can happen in between. The theorems hold for both.

| Step | Meaning | In `internal/agent/prober.go` |
|------|---------|-------------------------------|
| `startProbe` | Register the probe, then start the blocking send | `sendProbe` up to the send |
| `rejectTarget` | A malformed target creates no probe | `sendProbe`, GID parse error |
| `sendOk` | The send returns T1 and T2 | `sendProbe` after the send |
| `sendFail` | The send returns an error | `sendProbe`, error path |
| `ackArrives` | An ACK of the probe is processed; also a copy, or one that is late. A copy has a later receive time | `handleACKEvent` |
| `strayEvent` | An event that only looks like an ACK of the probe: wrong GID or QPN, failed completion, unknown ACK type, an event that is no ACK, epoch of an earlier process | `handleACKEvent` |
| `tick` | Time passes | `time.Now` |
| `sweep` | Every stale pending probe is reported as a timeout | `cleanupStalePending` |
| `emit` | A result that was decided is emitted; only without `atomicEmit` | `emitResult` |
| `recycle` | A new probe takes the place of a finalized one | none; makes executions endless |

The timestamps are parameters (`Env`): the theorems hold for every choice of them that satisfies
the assumptions below. In the finite instances a timestamp is a tag that names the probe, the
timestamp and the ACK pair, so a result shows exactly which event each value
came from. Both ACKs of a pair carry the same T3. The life cycle compares
timestamps in one place only: two ACKs belong together when their T3 are equal.
Otherwise the actual values do not matter, except for zero, which means
"missing" (see the assumptions).

### ACK pairs

A pending probe keeps the ACKs of up to two pairs apart, in the order in which
the pairs answered. It is complete when T1 and T2 and both ACKs of one pair are
there. A result shows one pair: the complete one, or the pair that answered
first when both or none are complete. ACKs of a third pair are dropped, so the
state of a probe is bounded.

The simpler rule would be to wait only for the pair that answered first. If the
network then loses one ACK of that pair, the probe times out although the other
pair measured the path, and the agent reports a loss that the probe did not
have (instance `one_pair_kept`). Networks that duplicate packets may well lose
some too, so the contract spends one more pair per pending probe to avoid this.

## Properties

Safety: nothing bad ever happens. These hold without any fairness assumption.

| Property | Meaning |
|----------|---------|
| `AtMostOnceResult` | A probe gets at most one result. |
| `CompleteBeforeSuccess` | A success has all six timestamps, and the send completion and both ACKs did arrive. |
| `NoConflictingResults` | A probe never has both a success and a failure. `AtMostOnceResult` implies this. |
| `NoPendingAfterFinalization` | A probe with a result is not in the pending table. |
| `AckOrderIndependence` | The timestamps of a success are the same for every order of arrival, and those of the first copy of each ACK; once all three inputs have arrived, the result is that success, at once. |
| `NoLostProbe` | A registered probe is pending or has a result. |
| `FailuresAreJustified` | A timeout means that the probe is stale and lacks an input; a send error means that the send did not succeed. |
| `ExactTimestamps` | A pending probe holds exactly the timestamps of the inputs that arrived, apart by ACK pair; a success and a timeout hold exactly those of one pair: none is lost, forged or taken from a later copy or another pair. A send error holds none. |
| `SinglePairSuccess` | The timestamps of a success come from one ACK pair. |
| `CompletePairSucceeds` | Once T1, T2 and both ACKs of one pair have arrived, the result is a success, at once, whatever arrived or was lost of another pair. |
| `FailuresLackAPair` | `FailuresAreJustified` for a probe with more than one ACK pair: a timeout means that the probe is stale and lacks T1 and T2 or an ACK of every pair. |
| `SendingIsPending` | A probe whose send has not returned is still pending. Not part of the contract: it holds only with a single loop for sends and sweeps. |

With one ACK pair, `AckOrderIndependence` implies `SinglePairSuccess` and
`CompletePairSucceeds`, and `FailuresLackAPair` says the same as
`FailuresAreJustified`. With two pairs, `AckOrderIndependence` and
`FailuresAreJustified` do not hold, and cannot: they count the first ACK of one
pair and the second ACK of the other as "all inputs arrived", but these two
ACKs are no measurement, so the probe may only time out. Which of two complete
pairs is reported also depends on the order of arrival. Both are measurements
of the same probe, each correct in itself.

A result counts from the moment it is decided, also when it is not emitted yet.

Liveness: something good happens in the end. It needs fairness.

| Property | Meaning |
|----------|---------|
| `EventualFinalization` | Every registered probe gets a result, and it is emitted. |

## Assumptions and guarantees

The network, the responder and the RNIC may delay, reorder, repeat or lose ACKs
in the model, deliver them before the send returns or after the result, and
report a failed send for a packet that was answered. What the properties do
rely on (the theorems of safety share one invariant, so all of them carry the premises about T3, also those that could do without):

| Assumption | Needed by | Who provides it |
|------------|-----------|-----------------|
| The responder answers a probe with one ACK pair | `AckOrderIndependence`, `FailuresAreJustified` | The network, by not duplicating probes. Not guaranteed; see `two_ack_pairs` |
| The responder answers a probe with at most two ACK pairs | `CompletePairSucceeds`, `FailuresLackAPair`, `ExactTimestamps` | The network, by not delivering a probe three times. Not guaranteed; see `three_ack_pairs` |
| Both ACKs of a pair carry the same T3 | `CompletePairSucceeds`; without it no probe would succeed | The responder. Every release since v0.1.0 does so |
| The ACKs of different pairs carry different T3 | `SinglePairSuccess` | The responder: T3 is the receive time of one packet, in nanoseconds. Not guaranteed when its clock is coarse or set back |
| No timestamp in a genuine input is zero | `CompleteBeforeSuccess` (its six timestamps) | The responder and the RNIC. Not checked by the life cycle; see `zero_t4`. `CalculateRTT` rejects such a result as `missing_timestamp` |
| No other sender forges the responder's GID and QPN together | `ExactTimestamps`, `AckOrderIndependence` | The fabric |
| Time passes (`TimePasses`, weak fairness) | `EventualFinalization` | The clock |
| The sweep runs again and again, however many sends the loop makes (`SweepRecurs`, strong fairness) | `EventualFinalization` | `probeLoop`, which checks whether the sweep is due before each send |
| A result that was decided is emitted (`ResultsEmitted`, weak fairness) | `EventualFinalization` | `emitResult`, which never blocks |
| A send call returns (`SendsReturn`, weak fairness) | `EventualFinalization`, when one loop sends and sweeps | The timeout of the send completion |

There is no assumption about ACKs: a probe gets a result even if none arrives.
Safety does not assume that sends and sweeps run on one goroutine.

Each assumption is a premise of the theorems: `Env.SharesT3`, `Env.DistinctT3`, `Env.NonZero`, `pairs ≤ keptPairs`,
`pairs = 1`, and the fairness assumptions of `Properties.lean`.

## What is proved

`Theorems.lean` and `Liveness.lean` prove every property above for any number of probes, any number of ACK pairs
within the premises, any timeout, any timestamps, endless executions, and sends that do or do not
overlap with sweeps. `SendingIsPending` needs the single loop (`serialLoop`).

`Config.Contract` demands each mechanism of the prober. `Counterexamples.lean` proves that a prober without it
breaks a property:

| Instance | Without | Violates |
|----------|---------|----------|
| `late_registration` | Registering the probe before the send | `AckOrderIndependence`, `NoLostProbe`, `FailuresAreJustified` |
| `acks_suffice` | Waiting for T1 and T2 | `CompleteBeforeSuccess` |
| `any_source` | Checking the source of an ACK | `ExactTimestamps`, `AckOrderIndependence` |
| `any_event` | Dropping the other events that are no ACK of the probe | `ExactTimestamps` |
| `any_pair` | Matching ACKs by T3, with two ACK pairs | `SinglePairSuccess` |
| `one_pair_kept` | Keeping a second ACK pair, with two ACK pairs | `CompletePairSucceeds` |
| `last_copy_wins` | Ignoring a copy of an ACK | `AckOrderIndependence` |
| `entry_kept` | Removing the entry with the result | `NoPendingAfterFinalization`, `AtMostOnceResult`, `NoConflictingResults` |
| `unchecked_send_error` | Reporting a failed send only for a pending probe | `AtMostOnceResult` |
| `two_ack_pairs` | The assumption of one ACK pair | `AckOrderIndependence`, `FailuresAreJustified` |
| `three_ack_pairs` | The assumption of at most two ACK pairs | `CompletePairSucceeds` |
| `split_t3` | The assumption that both ACKs of a pair carry the same T3 | `CompletePairSucceeds` |
| `equal_t3` | The assumption that different pairs carry different T3 | `SinglePairSuccess` |
| `zero_t4` | The assumption that no timestamp is zero | `CompleteBeforeSuccess` |

`Witnesses.lean` shows that each of the four fairness assumptions is needed, and that weak fairness is not enough for the sweep:
a loop that always preferred the next send to a due sweep could keep a probe pending for ever. `probeLoop` checks for a due
sweep before each send.

## Comparison with the code

Two tests, one in each direction.

**From the code to the model: trace replay** (`make test-trace`). In tests, the prober reports each step to a recorder
(`Prober.observe`, nil otherwise) while it holds the lock of the pending table, so the order of the trace is the order in which the
steps took effect, also when they come from several goroutines. Each step carries its raw input and the pending
entry after it. The checker decides itself from the source, the epoch, the status and the type whether an ACK is genuine. It
then takes the step with `next` and compares:

- the step is enabled;
- the pending entry is the same in every field, or both have none;
- a sweep expires the same probes and leaves as many;
- each emitted result has the same outcome and timestamps, and every decided result is emitted.

Recorded are the executions of `TestProbeLifecycleTraces` and its variants, and `TestProbeLifecycleConcurrent`, which runs sends, ACKs and
sweeps of 10,000 probes in parallel.

**From the model to the code: model-based test.** `lake exe sample` generates random executions of `contract` and of `two_ack_pairs`. The test
drives `sendProbe`, `handleACKEvent` and `cleanupStalePending` through them. Only two things are replaced: the RDMA send
(`Prober.transmit`), which blocks until the execution says how it ends, and the clock (`testing/synctest`). After
every step it compares the calls of `sendProbe` that have not returned, the pending table, the timestamps and the results. A stray
event is sent in every variant that must have no effect, such as a GID that differs in any one byte. A
tick is 30 s or 1 ms in turn, so probes are swept both exactly at the timeout
and just after it.

The test fails unless the executions reach each situation of a list
(`mbtSituations`, `mbtPairSituations`), such as a success after each of the six orders of arrival.
`go test`, and so `make check`, replays a small choice of executions that is committed in
`internal/agent/testdata/probe_lifecycle/`. They carry a digest of the model, so a change of the model without
new executions fails. `make test-mbt` generates 1000 new ones of each instance, in CI every week;
`RPINGMESH_MBT_SEED=<seed> make test-mbt` repeats a run.

Both tests find faults. [PROBE_LIFECYCLE_FAULTS.md](PROBE_LIFECYCLE_FAULTS.md) has the results for 88 faults that were
put into the prober on purpose. Of six of these, the trace replay alone found all: the last copy of an ACK wins, a
second report after a failed send, ACKs of different pairs combined, ACKs of any source, a sweep at the timeout, and a result that
is not emitted.

## Limits

- **The comparison is a sample.** It covers the executions that the tests happen to run.
- **ACK pairs are matched by T3 alone, and at most two are kept.** If two
  receptions of a probe had the same T3, their ACKs could still be mixed
  (`equal_t3`). This needs a coarse clock or a clock that is set back. If the network delivers a probe three
  times or more and ACKs of the first two pairs are lost, a complete third pair is
  dropped and the probe times out (`three_ack_pairs`).
- **A success does not say that the RTT is valid.** The prober counts inputs, not values: a zero timestamp still
  completes a probe (`zero_t4`). `CalculateRTT` rejects such a result as `missing_timestamp`.

Not in the model:

- The loops `probeLoop` and `ackProcessLoop`: scheduling, rate limits, and that the sweep is really started. The fairness
  assumptions stand for them.
- The Zig library and the RNIC. A full event ring drops ACKs, which the model covers as lost ACKs.
- The delivery of a result. When the result channel is full, the prober drops
  the finalized result, so a consumer sees each result at most once.
- `Stop`. Probes that are pending when the prober stops get no result.
- The sequence number counter, which repeats after 2^32 probes, and the
  counting of timeouts per target.
- An attacker who forges both the GID and the QPN of the responder.
