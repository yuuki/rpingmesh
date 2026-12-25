# Formal model of the probe life cycle

The prober collects the six timestamps of a probe from three inputs that
arrive in any order on two goroutines: the send completion (T1, T2), the first
ACK (T3, T5) and the second ACK (T4, T6). A periodic sweep and a failed send
can end the probe as well. This directory states what must hold for every
interleaving of these steps, in [Quint](https://quint-lang.org/), and checks
it in two ways:

1. **Model checking** shows that the design has the properties below, in every
   reachable state of small instances (TLC, and Apalache for one of them).
2. **A model-based test** replays executions of the model against the Go
   prober and compares the state after every step.

The first says nothing about the code, and the second is a test, not a proof.
[VERIFICATION.md](VERIFICATION.md) holds the results and their limits.

| File | Contents |
|------|----------|
| `probe_lifecycle.qnt` | The model, its properties and its instances |
| `checks.json` | Every model-checking run with its expected outcome |
| `package.json`, `package-lock.json` | The pinned Quint version |
| `../scripts/quint/check.py` | Runs `checks.json` |
| `../internal/agent/prober_mbt_test.go` | The model-based test |
| `../internal/agent/testdata/probe_lifecycle/` | Executions that ordinary `go test` replays |

## Running

None of this needs RDMA hardware. The first run downloads Quint and Apalache
into `specs/node_modules/` and `.cache/`.

```sh
make test-quint          # all model checks (Node.js 20, Java 17)
make test-quint QUINT_ONLY=EventualFinalization   # checks whose label has this text
make test-mbt            # 1000 new random executions against the prober (Node.js 20)
make test-mbt MBT_TRACES=5000 MBT_STEPS=60
QUINT_SEED=<seed> make test-mbt                   # repeat a run; the test logs its seed
make update-mbt-traces   # choose the committed executions anew
```

`make test-race`, and so `make check`, replays the committed executions
without Quint. `make test-quint` and `make test-mbt` are not part of it.

## The model

The model follows the contract in
[docs/architecture.md](../docs/architecture.md#6-timestamp-protocol) and
[docs/design-notes.md](../docs/design-notes.md), not the code. Each step is
what the prober does while it holds the lock of its pending table, or one move
of the environment:

| Step | Meaning | In `internal/agent/prober.go` |
|------|---------|-------------------------------|
| `startProbe` | Register the probe, then start the blocking send | `sendProbe` up to the send |
| `rejectTarget` | A malformed target creates no probe | `sendProbe`, GID parse error |
| `sendOk` | The send returns T1 and T2 | `sendProbe` after the send |
| `sendFail` | The send returns an error | `sendProbe`, error path |
| `ackArrives` | An ACK of the probe is processed; also a copy, or one that is late | `handleACKEvent` |
| `strayEvent` | An event that only looks like an ACK of the probe: wrong GID or QPN, failed completion, unknown ACK type, send event, epoch of an earlier process | `handleACKEvent` |
| `tick` | Time passes (one tick is the stale timeout) | `time.Now` |
| `sweep` | Every stale pending probe is reported as a timeout | `cleanupStalePending` |
| `recycle` | A new probe takes the place of a finalized one | none; makes executions endless |

A timestamp is a tag that names the probe, the timestamp and the ACK pair it
came from, instead of a time. The prober only copies timestamps at this stage,
so a property that holds for tags holds for all values. The T3 that the second
ACK repeats always has a tag of its own, which shows which ACK a T3 came from.

## Properties

Safety: nothing bad ever happens. These hold without any fairness assumption.

| Property | Meaning |
|----------|---------|
| `AtMostOnceResult` | A probe gets at most one result. |
| `CompleteBeforeSuccess` | A success has all six timestamps, and the send completion and both ACKs did arrive. |
| `NoConflictingResults` | A probe never has both a success and a failure. |
| `NoPendingAfterFinalization` | A probe with a result is not in the pending table. |
| `AckOrderIndependence` | The timestamps of a success are the same for every order of arrival; once all three inputs have arrived, the result is that success, at once. |
| `NoLostProbe` | A registered probe is pending or has a result. |
| `FailuresAreJustified` | A timeout means that the probe is stale and lacks an input; a send error means that the send did not succeed. |
| `AuthenticTimestamps` | Every recorded timestamp, also of a failed probe, is zero or was taken for this probe at its place. |
| `SendingIsPending` | A probe whose send has not returned is still pending. Only with a single loop for sends and sweeps. |

Liveness: something good happens in the end. It needs fairness.

| Property | Meaning |
|----------|---------|
| `EventualFinalization` | Every registered probe gets a result. |

## Assumptions and guarantees

The network, the responder and the RNIC may delay, reorder, repeat or lose ACKs
in the model, deliver them before the send returns or after the result, and
report a failed send for a packet that was answered. What the properties do
rely on:

| Assumption | Needed by | Who provides it |
|------------|-----------|-----------------|
| The responder answers a probe with one ACK pair | `AckOrderIndependence` | The network, by not duplicating probes. Not guaranteed; see `two_ack_pairs` |
| No other sender forges the responder's GID and QPN together | `AuthenticTimestamps`, `AckOrderIndependence` | The fabric |
| Sends and sweeps never overlap (`SERIAL_LOOP`) | The prober's `AtMostOnceResult` | `probeLoop`, a single goroutine |
| A send call returns (`SendsReturn`, weak fairness) | `EventualFinalization` | The timeout of the send completion |
| Time passes (`TimePasses`, weak fairness) | `EventualFinalization` | The clock |
| The sweep runs again and again, however many sends the loop makes (`SweepRecurs`, strong fairness) | `EventualFinalization` | `probeLoop`, which checks whether the sweep is due before each send |

There is no assumption about ACKs: a probe gets a result even if none arrives.

## Instances

`contract` is the design contract: sends and sweeps may overlap, and a failed
send is reported only if the probe is still pending. `prober` is the design as
built: a single loop, which reports a failed send without that check. Both have
three probes. `prober_endless` replaces finalized probes for ever, and
`contract_one_probe` is small enough for Apalache.

A property that passes could hold only because the model is too weak. Therefore
`checks.json` also contains runs that must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `late_registration` | Registering the probe before the send | `AckOrderIndependence` |
| `acks_suffice` | Waiting for T1 and T2 | `CompleteBeforeSuccess`, `AtMostOnceResult`, `NoConflictingResults` |
| `any_source` | Checking the source of an ACK | `AuthenticTimestamps`, `AckOrderIndependence` |
| `last_t3_wins` | Keeping the T3 of the first ACK | `AckOrderIndependence` |
| `entry_kept` | Removing the entry with the result | `NoPendingAfterFinalization`, `AtMostOnceResult` |
| `overlapping_sweep` | The single loop, with the prober's error path | `AtMostOnceResult` |
| `two_ack_pairs` | The assumption of one ACK pair | `AckOrderIndependence` |

The four `FinalizedWith…` properties drop or weaken one fairness assumption
each and must fail too. The `Never…` properties claim that an interesting
situation never occurs; their counterexamples show that the model reaches it.

## The model-based test

The test drives the prober's own `sendProbe`, `handleACKEvent` and
`cleanupStalePending`. Only two things are replaced: the RDMA send
(`Prober.transmit`), which blocks until the execution says how it ends, and the
clock (`testing/synctest`). After every step it compares four parts of the
state with the model: the sends in progress, the pending table, the timestamps
collected so far, and every result with its timestamps. It uses
[quint-connect-go](https://github.com/senna-lang/quint-connect-go) to run Quint
and to read its traces.

The test fails unless the executions reach each of 27 situations, such as a
success after each of the six orders of arrival (`mbtSituations`). The
committed executions are a small choice that reaches all of them.

## Changing the prober or the model

- **The test finds a mismatch.** The message names the trace, the step and the
  field. Decide first which side is wrong. If it is the code, fix it; do not
  weaken an invariant to make a check pass.
- **The contract changes.** Change the model, run `make test-quint`, then
  `make update-mbt-traces` and `make test-mbt`.
- **A new mechanism.** Add a constant that turns it off, an instance without
  it, and a check in `checks.json` that expects the violation.
- **The Quint version.** Change `package.json`, the lock file and
  `mbtQuintVersion` in the test together. `APALACHE_VERSION` and its digest are
  in the `Makefile`.
