# Verification results: probe life cycle

Results of the checks that [README.md](README.md) describes, and what they do
and do not show. Measured on Linux x86-64 with 4 CPUs, with Quint 0.35.0,
Apalache 0.62.4 (and the TLC in its release) and three checks at a time. Times
differ between machines; the state counts of the passing checks do not.

## Summary

- The contract has the eight safety properties and `EventualFinalization` in
  every reachable state of its finite instances. With a single loop for sends
  and sweeps, `SendingIsPending` holds as well. `AckOrderIndependence` needs the
  assumption that the network does not duplicate a probe.
- The work found two faults in the prober, and both are fixed. A repeated ACK
  could make an RTT too large; a failed send could have reported a probe twice
  if a sweep ever ran during a send. See [Findings](#findings).
- The fixed prober agreed with the contract in every step of 1000 random
  executions of 40 steps and of the 9 committed ones.
- The tests that run in CI detected 77 of 80 faults that were put into the
  prober on purpose. The tests that existed before detected 17.

## Model checking

`make test-quint`: 39 of 39 checks ended as expected, in 6 min 54 s.

| Instance | Probes | Checked | Distinct states | Depth | Time |
|----------|--------|---------|-----------------|-------|------|
| `contract` | 3 | 8 safety properties | 110,592 | 16 | 41 s |
| `contract` | 3 | `EventualFinalization` | 110,592 | 16 | 97 s |
| `contract_endless` | 3, replaced for ever | `EventualFinalization` | 110,592 | 16 | 98 s |
| `prober` | 3 | 9 safety properties | 44,668 | 19 | 29 s |
| `prober` | 3 | `EventualFinalization` | 44,668 | 19 | 44 s |
| `prober_endless` | 3, replaced for ever | 9 safety properties | 44,668 | 19 | 30 s |
| `prober_endless` | 3, replaced for ever | `EventualFinalization` | 44,668 | 19 | 46 s |
| `separate_emit` | 2 | 8 safety properties | 5,476 | 14 | 24 s |
| `separate_emit` | 2 | `EventualFinalization` | 5,476 | 14 | 21 s |
| `two_ack_pairs` | 2 | 7 safety properties, without `AckOrderIndependence` | 8,100 | 12 | 18 s |
| `contract_one_probe` | 1 | 8 safety properties, with Apalache | all executions of up to 7 steps | – | 282 s |

TLC explored each instance completely: no state was left in its queue.
Apalache is a second, independent model checker. TLC finds 48 states with a
depth of 8 for `contract_one_probe`, counting the initial state, so 7 steps
reach all of them.

The probes of `contract` are independent of each other: its 110,592 states are
the 48 states of one probe to the third power. For the safety properties of
one probe, more probes add nothing. They matter for liveness, where probes
compete for the loop: a sweep that waits until every pending probe is stale
passes with two endless probes and fails with three.

The other 28 checks must find a counterexample, and did:

- 17 checks of instances that lack a mechanism or an assumption, or of a
  property that is not part of the contract;
- 5 checks of `EventualFinalization` with one fairness assumption dropped or
  weakened;
- 6 checks that an interesting situation is reachable, for example a success,
  a timeout and a send error in one execution.

## Conformance of the prober

The executions are those of the instance `contract`. They include what the
probe loop of today rules out, such as a sweep during a send.

| Test | Executions | Result | Time |
|------|------------|--------|------|
| `TestProbeLifecycleTraces` | 9 committed, 30 steps each | no mismatch, all 36 situations | 0.4 s |
| `TestProbeLifecycleTracesStalledConsumer` | the same, nobody reads the results | no mismatch | 0.4 s |
| `TestProbeLifecycleModel` | 1000 random, 40 steps each, seed `12394596974147020948` | no mismatch, all 36 situations | 76 s |
| `TestProbeLifecycleConcurrent` | 8000 probes, steps in parallel | one correct result each | 0.9 s |

All of them ran with the race detector.

### Can the tests find a fault?

Each fault was put into a copy of the source, one at a time. Two adversarial
reviews of this work contributed most of them. "Replay" is the replay of the
committed executions and "Parallel" is `TestProbeLifecycleConcurrent`; both run
in CI. "Earlier" are the tests of `internal/agent` and `internal/probe` that
existed before.

| Fault | Replay | Parallel | Earlier |
|-------|--------|----------|---------|
| Register the entry after the send | detected | detected | blocked: `TestServiceIdentitySendFailure` |
| Complete without the send completion | detected | detected | `TestPendingMeasurement_BothAcksBeforeSend` |
| Complete after two first ACKs | detected | detected | – |
| Complete after two second ACKs | detected | – | – |
| A copy of the first ACK replaces T5 | detected | detected | – |
| A copy of the second ACK replaces T6 | detected | – | – |
| A copy of the second ACK replaces T3 | detected | – | – |
| Second ACK overwrites T3 | detected | – | `TestPendingMeasurement_FirstAckT3Wins` |
| Second ACK overwrites T3 during the send | detected | – | – |
| T3 of a second ACK that comes first is dropped | detected | – | `TestPendingMeasurement_FirstAckT3Wins` |
| Accept an ACK from another GID | detected | – | – |
| Compare only the last byte of the GID | detected | – | – |
| Accept an ACK from another QPN | detected | – | – |
| Compare only the lowest bit of the QPN | detected | – | – |
| An ACK from another source removes the entry | detected | – | `TestApplyAck_RejectsForeignSource` |
| Use a failed completion | detected | – | – |
| Reject only completion status 1 | detected | – | – |
| Take an unknown ACK type for a second ACK | detected | – | – |
| Take ACK type 0 for a first ACK | detected | – | – |
| Use a send completion event | detected | – | – |
| Use an event that is no ACK | detected | – | – |
| Match an ACK without the epoch | detected | – | `TestApplyAck_RejectsForeignSource` |
| Send sequence numbers without the epoch | detected | – | – |
| A late ACK creates an entry | detected | detected | – |
| An ACK restarts the age of the probe | detected | – | – |
| The send completion restarts the age of the probe | detected | – | – |
| Success keeps the pending entry | detected | detected | – |
| Sweep keeps the pending entry | detected | detected | – |
| Send error keeps the pending entry | detected | detected | – |
| Success also removes an older probe | detected | – | – |
| Report a failed send after a timeout again | detected | detected | – |
| Do not report a send error | detected | detected | blocked: `TestServiceIdentitySendFailure` |
| Report a send error after both ACKs as a timeout | detected | – | – |
| Send error with the timestamps of the ACKs | detected | – | – |
| Send error with T1 | detected | – | – |
| A failed send gives its sequence number back | detected | – | – |
| Sweep at the timeout, not after it | detected | – | – |
| Timeout of 59 s | detected | – | – |
| Timeout of 1 hour | detected | – | – |
| Sweep stops after one stale probe | detected | – | – |
| Sweep skips a probe without ACKs | detected | – | blocked: `TestServiceIdentitySurvivesTargetRefresh` |
| Sweep reports a success | detected | detected | – |
| Sweep drops partial timestamps | detected | – | – |
| Sweep drops T4 and T6 without T5 | detected | – | – |
| Results of one sweep share a variable | detected | – | – |
| Timeout without a message | detected | – | – |
| A late ACK changes a timeout that was emitted | detected | – | – |
| Send completion does not complete the probe | detected | detected | – |
| `sendProbe` returns before the send | detected | detected | – |
| Send without a timeout | detected | – | – |
| T1 and T2 swapped | detected | detected | – |
| T3 and T4 swapped in the second ACK | detected | detected | `TestApplyAck_RejectsForeignSource` |
| T6 is the receive completion time | detected | – | – |
| T6 is wall-clock time | detected | – | – |
| A first ACK renews T6 | detected | – | – |
| T5 is the host clock | detected | detected | `TestApplyAck_RejectsForeignSource` |
| All probes share one measurement | detected | – | 5 tests |
| A malformed target leaves an entry | detected | – | – |
| A malformed target gets a result | detected | – | – |
| Success is delivered twice | detected | detected | – |
| Success is delivered again 45 s later | detected | detected | – |
| Success is emitted by another goroutine | – | detected | – |
| A full result channel blocks | detected | – | – |
| A result changes after it was emitted | detected | detected | – |
| Drop a success with an invalid RTT | detected | detected | `TestApplyAck_RejectsForeignSource` |
| Success without the service names | detected | – | `TestServiceIdentitySurvivesTargetRefresh` |
| Send error without the service names | detected | – | `TestServiceIdentitySendFailure` |
| Timeout without the service names | detected | – | `TestServiceIdentitySurvivesTargetRefresh` |
| Report a flow label that was not sent | detected | – | – |
| Result without the pinglist type | detected | – | `TestFillTargetMetadata_ServiceTracing` |
| Result without ToR, host name and IP | detected | – | `TestFillTargetMetadata_CopiesTargetRnicIdentity` |
| Success names the target of another probe | detected | – | – |
| Result without the source GID | detected | – | – |
| No lock at the registration | – | detected | – |
| No lock at all | – | detected | – |
| Release the lock between lookup and use of an entry | – | detected (by chance) | – |
| Release the lock between completion and removal | – | detected (by chance) | – |
| A timeout does not count for the target | – | – | – |
| `probeLoop` runs each send on its own goroutine | – | – | – |
| `probeLoop` never sweeps | – | – | – |

The replay cannot see the locks, because it is sequential. Two faults marked
"by chance" split a locked section; the parallel test finds them only when a
sweep hits the gap. It did so in 20 of 20 runs on an idle machine, and in about
half of the runs with 8 test processes on 4 CPUs.

No test detected three faults. `probeLoop` and the counting of timeouts per
target are outside the scope of the tests (see [Limits](#limits)). Some other
changes that the reviews proposed do not break the contract and are not in the
table, for example a sweep on a goroutine of its own.

## Findings

1. **Fixed: a repeated ACK replaced T5 or T6.** The network can deliver an ACK
   twice. While the prober waited for the rest of the probe, a copy of the
   first ACK replaced T5 and a copy of the second ACK replaced T6 with its own,
   later receive time. The network RTT or the prober delay was too large by
   that delay, and the result still counted as valid. Now the first copy
   counts. The instance `last_copy_wins` shows the fault.
2. **Fixed: a failed send reported a probe without checking that it was still
   pending.** If a sweep had run during the send, the probe would have got a
   timeout and then a send error. `probeLoop` sends and sweeps on one goroutine,
   so this could not happen in the agent. Now the prober does not rely on that.
   The instance `unchecked_send_error` shows the fault.
3. **Open: a duplicated probe can mix two ACK pairs.** If the network
   duplicates the probe packet, the responder answers twice, and the prober can
   combine T3 of one pair with T4 of the other (instance `two_ack_pairs`). The
   responder delay and the network RTT are then wrong. The other safety
   properties still hold. Both ACKs of a pair carry the same T3, so the prober
   could notice this by comparing the two values. It does not do so today.
4. **By design: `Success` does not say that all six timestamps are valid.** The
   prober counts inputs, not values. An input with a zero timestamp still
   completes a probe (instance `zero_t4`); `CalculateRTT` then rejects the
   result as `missing_timestamp`.
5. **Weak fairness of the sweep is not enough.** A loop that always preferred
   the next send to a due sweep could keep a probe pending for ever.
   `probeLoop` checks for a due sweep before each send, which rules this out.

An earlier version of this work did not find the first fault: its model gave a
copy of an ACK the receive time of the original. An adversarial review found
it, together with the gaps in the tests that the table above now covers.

## Limits

**The model is finite.** TLC covered up to three probes. More probes are not
expected to add behaviour, but that is an argument and not a proof. The clock
counts whole stale timeouts.

**The replay is a sample, and it is sequential.** It shows no difference in the
executions it ran, one step after the other. `TestProbeLifecycleConcurrent`
runs steps in parallel, but only the interleavings that happen to occur, for
one probe at a time.

**Not in the model:**

- The loops `probeLoop` and `ackProcessLoop` themselves: scheduling, rate
  limits, and that the sweep is really started. The fairness assumptions stand
  for them.
- The Zig library, the event ring and the RNIC. A full event ring drops ACKs,
  which the model covers as lost ACKs.
- Whether the timestamps give a valid RTT; `CalculateRTT` decides that.
- The delivery of a result. When the result channel is full, the prober drops
  the finalized result, so a consumer sees each result at most once.
- `Stop`. Probes that are pending when the prober stops get no result;
  `EventualFinalization` is about a prober that keeps running.
- The sequence number counter, which repeats after 2^32 probes, and the
  counting of timeouts per target.
- An attacker who forges both the GID and the QPN of the responder.

**The tools are trusted.** `check.py` verifies the digest of Apalache, and npm
verifies Quint against the lock file. Quint downloads its simulator, which only
the random sampling uses, without a digest check.
