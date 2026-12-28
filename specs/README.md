# Formal model of the probe life cycle

The prober collects the six timestamps of a probe from three inputs that arrive
in any order on two goroutines: the send completion (T1, T2), the first ACK
(T3, T5) and the second ACK (T3, T4, T6). A periodic sweep and a failed send
can end the probe as well. When the network duplicates the probe, there are two
ACK pairs, and only the ACKs of one pair belong together. This directory states
what must hold for every interleaving of these steps, in
[Quint](https://quint-lang.org/), and checks it in two ways:

1. **Model checking** shows that the design has the properties below, in every
   reachable state of small instances (TLC, and Apalache for one of them).
2. **A model-based test** replays executions of the model against the Go
   prober and compares the state after every step. The executions are those of
   the contract, with one ACK pair and with two, not of a variant that describes
   the code.

The first says nothing about the code, and the second is a test, not a proof.
[VERIFICATION.md](VERIFICATION.md) holds the results and their limits.

A second, independent model covers how completions reach Go: arming, draining
and sleeping on the CQ, the fallback to busy polling and the shutdown.
[CQ_POLLING.md](CQ_POLLING.md) describes it. A third one covers how the responder
sends the two ACKs of a probe: [RESPONDER_ACK.md](RESPONDER_ACK.md) describes it,
and [how the three fit together](RESPONDER_ACK.md#how-the-three-models-fit-together).
A fourth one looks inside the event ring, down to the memory orders of its
counters: [EVENT_RING.md](EVENT_RING.md) describes it.
Two more are about the controller: the registration of agents in the database, and
the pinglists made from it. [CONTROLLER.md](CONTROLLER.md) describes both.
A seventh one covers when the prober sends: its rate limiters, the passes over the
targets, and changes of the lists, the caps and the watchdog's multiplier.
[RATE_LIMITER.md](RATE_LIMITER.md) describes it.
The rest of this file is about the probe life cycle.

| File | Contents |
|------|----------|
| `probe_lifecycle.qnt` | The model, its properties and its instances |
| `cq_polling.qnt`, `CQ_POLLING.md` | The model of CQ polling, and its description and results |
| `responder_ack.qnt`, `RESPONDER_ACK.md` | The model of the responder's ACK pairs, and its description and results |
| `event_ring.qnt`, `EVENT_RING.md` | The model of the event ring, and its description and results |
| `registration.qnt`, `pinglist.qnt`, `CONTROLLER.md` | The models of registration and of the pinglists, and their description and results |
| `rate_limiter.qnt`, `RATE_LIMITER.md` | The model of the rate limiters and the send schedule, and its description and results |
| `checks.json` | Every model-checking run of all models with its expected outcome |
| `package.json`, `package-lock.json` | The pinned Quint version |
| `../scripts/quint/check.py` | Runs `checks.json` |
| `../internal/agent/prober_mbt_test.go` | The model-based test |
| `../internal/mbttest/` | What it shares with the model-based tests of the controller |
| `../internal/agent/testdata/probe_lifecycle/` | Executions that ordinary `go test` replays, and the digest of their model |
| `../internal/agent/rate_limiter_mbt_test.go`, `../internal/agent/testdata/rate_limiter/` | The model-based test of the rate limiters, and its executions |
| `../internal/agent/prober_concurrent_test.go` | The same functions in parallel, for the race detector |

## Running

None of this needs RDMA hardware. The first run downloads Quint and Apalache
into `specs/node_modules/` and `.cache/`.

```sh
make test-quint          # all model checks (Node.js 20, Java 21)
make test-quint QUINT_ONLY=EventualFinalization   # checks whose label has this text
make test-quint QUINT_ONLY=probe_lifecycle        # checks of one model
make test-mbt            # 1000 new random executions of each replayed instance (Node.js 20)
make test-mbt MBT_TRACES=5000 MBT_STEPS=60
QUINT_SEED=<seed> make test-mbt                   # repeat one run of Quint (200 executions); the test logs its seed
make update-mbt-traces   # choose the committed executions anew
```

`make test-race`, and so `make check`, replays the committed executions
without Quint. `make test-quint` and `make test-mbt` are not part of it, and
pull requests do not run them. CI runs both every week on `main`, and when the
Tests workflow is started by hand (`quint` and `mbt` in
`.github/workflows/test.yml`). The log of a failed `quint` job has the whole
counterexample. The log of a failed `mbt` job has the seed: repeat the run on
the same commit with `QUINT_SEED=<seed> make test-mbt`.

## The model

The model follows the contract in
[docs/architecture.md](../docs/architecture.md#6-timestamp-protocol) and
[docs/design-notes.md](../docs/design-notes.md), not the code. Each step is
what the prober does while it holds the lock of its pending table, or one move
of the environment. The prober emits a result after it has released the lock.
Most instances join the two in one step; `separate_emit` has a step of its own
for it, so other steps can happen in between.

| Step | Meaning | In `internal/agent/prober.go` |
|------|---------|-------------------------------|
| `startProbe` | Register the probe, then start the blocking send | `sendProbe` up to the send |
| `rejectTarget` | A malformed target creates no probe | `sendProbe`, GID parse error |
| `sendOk` | The send returns T1 and T2 | `sendProbe` after the send |
| `sendFail` | The send returns an error | `sendProbe`, error path |
| `ackArrives` | An ACK of the probe is processed; also a copy, or one that is late. A copy has a later receive time | `handleACKEvent` |
| `strayEvent` | An event that only looks like an ACK of the probe: wrong GID or QPN, failed completion, unknown ACK type, an event that is no ACK, epoch of an earlier process | `handleACKEvent` |
| `tick` | Time passes (one tick is the stale timeout) | `time.Now` |
| `sweep` | Every stale pending probe is reported as a timeout | `cleanupStalePending` |
| `emit` | A result that was decided is emitted; only in `separate_emit` | `emitResult` |
| `recycle` | A new probe takes the place of a finalized one | none; makes executions endless |

A timestamp is a tag that names the probe, the timestamp and the ACK pair it
came from, instead of a time. T5 and T6 are receive times, so those of a copy
have tags of their own. A result therefore shows exactly which event each value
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
rely on:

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

## Instances

`contract` is the design contract with three probes: sends and sweeps may
overlap. `two_ack_pairs` is the same contract when the network duplicates
probes: two probes with up to two ACK pairs each. `prober` adds that one loop
does both, as the prober runs today. `contract_endless` and `prober_endless`
replace finalized probes for ever, so that probes compete for the loop without
end. `separate_emit` splits the end of a probe from the emission of its result.
`contract_one_probe` is small enough for Apalache; it has room for one ACK pair
only, since none of its probes is duplicated.

A property that passes could hold only because the model is too weak. Therefore
`checks.json` also contains runs that must fail. Each instance is the contract
without one mechanism or assumption:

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

`contract` must violate `SendingIsPending`. The five `FinalizedWith…`
properties drop or weaken one fairness assumption each and must fail too. The
`Never…` properties claim that an interesting situation never occurs; their
counterexamples show that the model reaches it.

## The model-based test

The test drives the prober's own `sendProbe`, `handleACKEvent` and
`cleanupStalePending` through executions of `contract` and of `two_ack_pairs`.
Only two things are replaced: the RDMA send (`Prober.transmit`), which blocks
until the execution says how it ends, and the clock (`testing/synctest`). After
every step it compares four parts of the state with the model: the calls of
`sendProbe` that have not returned, the pending table, the timestamps collected
so far, and the results with their outcome and timestamps. The driver itself
checks the rest of each result: sequence number, flow label, services, source
and target. It uses
[quint-connect-go](https://github.com/senna-lang/quint-connect-go) to run Quint
and to read its traces.

One step of the model can be several events. A stray event is sent in every
variant that must have no effect, such as a GID that differs in any one byte. A
tick is 30 s or 1 ms in turn, so probes are swept both exactly at the timeout
and just after it.

The test fails unless the executions reach each situation of a list
(`mbtSituations`), such as a success after each of the six orders of arrival.
The executions of `two_ack_pairs` have a list of their own
(`mbtPairSituations`), such as a success with the second pair after an ACK of
the first was lost. The committed executions are a small choice that reaches
all of them. They carry a digest of the model, so a change of the model without
new executions fails.

The steps run one after another. `TestProbeLifecycleConcurrent` complements
this: it runs sends, ACKs and sweeps in parallel and checks that each probe
gets exactly one correct result.

## Changing the prober or the model

- **The test finds a mismatch.** The message names the trace, the step and the
  field. Decide first which side is wrong. If it is the code, fix it; do not
  weaken an invariant to make a check pass.
- **The contract changes.** Change the model, run `make test-quint`, then
  `make update-mbt-traces` and `make test-mbt`.
- **A new mechanism.** Add a constant that turns it off, an instance without
  it, and a check in `checks.json` that expects the violation.
- **The Quint version.** Change `package.json`, the lock file and
  `quintVersion` in `internal/mbttest` together. `APALACHE_VERSION` and its digest are
  in the `Makefile`.
