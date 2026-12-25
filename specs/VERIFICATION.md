# Verification results: probe life cycle

Results of the checks that [README.md](README.md) describes, and what they do
and do not show. Measured on Linux x86-64 with 4 CPUs, with Quint 0.35.0,
Apalache 0.62.4 (and the TLC in its release) and three checks at a time. Times
differ between machines; the state counts of the passing checks do not.

## Summary

- The design has all nine safety properties and `EventualFinalization` in
  every reachable state of the instances below.
- The prober agreed with the model in every step of 1000 random executions of
  40 steps and of the 7 committed ones. No fault of the prober was found.
- The replay of the committed executions detected all 22 faults that were put
  into the prober on purpose. The tests that existed before detected 5.
- The work found three conditions on which the prober relies; see
  [Findings](#findings).

## Model checking

`make test-quint`: 30 of 30 checks ended as expected, in 4 min 8 s.

| Instance | Probes | Checked | Distinct states | Depth | Time |
|----------|--------|---------|-----------------|-------|------|
| `contract` | 3 | 8 safety properties | 110,592 | 16 | 35 s |
| `contract` | 3 | `EventualFinalization` | 110,592 | 16 | 96 s |
| `prober` | 3 | 9 safety properties | 44,668 | 19 | 26 s |
| `prober` | 3 | `EventualFinalization` | 44,668 | 19 | 41 s |
| `prober_endless` | 2, replaced for ever | 9 safety properties | 1,384 | 13 | 20 s |
| `prober_endless` | 2, replaced for ever | `EventualFinalization` | 1,384 | 13 | 21 s |
| `two_ack_pairs` | 2 | 8 safety properties, without `AckOrderIndependence` | 4,185 | 13 | 19 s |
| `contract_one_probe` | 1 | 8 safety properties, with Apalache | all executions of up to 7 steps | – | 105 s |

TLC explored each instance completely: no state was left in its queue.
Apalache is a second, independent model checker. TLC finds 48 states with a
depth of 8 for `contract_one_probe`, counting the initial state, so 7 steps
reach all of them.

The other 22 checks must find a counterexample, and did:

- 12 checks of instances that lack a mechanism or an assumption;
- 4 checks of `EventualFinalization` with one fairness assumption dropped or
  weakened;
- 6 checks that an interesting situation is reachable, for example a success,
  a timeout and a send error in one execution.

## Conformance of the prober

| Test | Executions | Result | Time |
|------|------------|--------|------|
| `TestProbeLifecycleTraces` | 7 committed, 30 steps each | no mismatch, all 27 situations | 0.3 s |
| `TestProbeLifecycleTracesStalledConsumer` | the same, nobody reads the results | no mismatch | 0.3 s |
| `TestProbeLifecycleModel` | 1000 random, 40 steps each, seed `13931174269786229092` | no mismatch, all 27 situations | 81 s |

All three ran with the race detector.

### Can the test find a fault?

Each of these faults was put into a copy of the source, one at a time. The
committed executions were then replayed, and the tests that existed before in
`internal/agent` and `internal/probe` were run.

| Fault | Replay | Earlier tests |
|-------|--------|---------------|
| Register the entry after the send | detected | – |
| Complete without the send completion | detected | `TestPendingMeasurement_BothAcksBeforeSend` |
| Complete after any two ACKs | detected | – |
| Accept an ACK from another GID | detected | – |
| Accept an ACK from another QPN | detected | – |
| Second ACK overwrites T3 | detected | `TestPendingMeasurement_FirstAckT3Wins` |
| Success keeps the pending entry | detected | – |
| Sweep keeps the pending entry | detected | – |
| Send error keeps the pending entry | detected | – |
| Send error is not reported | detected | blocked: `TestServiceIdentitySendFailure` |
| Sweep at the timeout, not after it | detected | – |
| Sweep reports a success | detected | – |
| Sweep drops partial timestamps | detected | – |
| Send completion does not complete | detected | – |
| Success is delivered twice | detected | – |
| T6 is the receive completion time | detected | – |
| T3 and T4 swapped in the second ACK | detected | `TestApplyAck_RejectsForeignSource` |
| Failed completion is used | detected | – |
| Unknown ACK type is a second ACK | detected | – |
| Send completion event is used | detected | – |
| ACK matched without the epoch | detected | `TestApplyAck_RejectsForeignSource` |
| Malformed target leaves an entry | detected | – |

## Findings

None of these is a fault in the prober today. The code was not changed for them.

1. **The error path of `sendProbe` relies on the single probe loop.** It
   reports a send error without checking that the probe is still pending. If a
   sweep could run during a send, a probe could get a timeout and then a send
   error (instance `overlapping_sweep`). `probeLoop` rules this out, because it
   sends and sweeps on one goroutine. A change that moves the sweep to another
   goroutine must add the check; the instance `contract` shows that the check
   is enough.
2. **A duplicated probe can mix two ACK pairs.** If the network duplicates the
   probe packet, the responder answers twice, and the prober can combine T3 of
   one pair with T4 of the other (instance `two_ack_pairs`). The responder delay
   and the network RTT are then wrong. The other safety properties still hold.
   Both ACKs of a pair carry the same T3, so the prober could notice this by
   comparing the two values. It does not do so today.
3. **Weak fairness of the sweep is not enough.** A loop that always preferred
   the next send to a due sweep could keep a probe pending for ever.
   `probeLoop` checks for a due sweep before each send, which rules this out.

A comment in `sendProbe` says that no ACK will ever complete a probe whose send
failed. After a timeout of the send completion the packet may still have been
sent, so ACKs can arrive. The prober drops them, as the model requires.

## Limits

**The model is finite.** TLC covered up to three probes. Probes meet only in
the clock, the sweep and the single loop, so more probes are not expected to
add behaviour, but that is an argument and not a proof. The clock counts whole
stale timeouts.

**The conformance test is a sample.** It shows no difference in the executions
it ran. It runs one step at a time, as the lock of the pending table does. It
does not explore data races within a step or a wrong use of the lock; only the
race detector looks at those, on the interleavings that happen.

**Not in the model:**

- The loops `probeLoop` and `ackProcessLoop` themselves: scheduling, rate
  limits, and that the sweep is really started. The fairness assumptions stand
  for them.
- The Zig library, the event ring and the RNIC. A full event ring drops ACKs,
  which the model covers as lost ACKs.
- The values of timestamps. `Success` means that all six are there, not that
  the RTT is valid; `CalculateRTT` decides that.
- The delivery of a result. When the result channel is full, the prober drops
  the finalized result, so a consumer sees each result at most once.
- `Stop`. Probes that are pending when the prober stops get no result;
  `EventualFinalization` is about a prober that keeps running.
- The sequence number counter, which repeats after 2^32 probes, and the counting of
  timeouts per target.
- An attacker who forges both the GID and the QPN of the responder.

**The tools are trusted.** `check.py` verifies the digest of Apalache, and npm
verifies Quint against the lock file. Quint downloads its simulator, which only
the random sampling uses, without a digest check.
