# Faults put into the prober on purpose

Can the tests of [the probe life cycle](PROBE_LIFECYCLE.md) find a fault? They detected 85 of 88. This was
measured when the model was still in Quint and before the trace replay existed. The committed executions
have been generated anew since, by the Lean model; they still have to reach the same situations, but the table was not
measured again.

Each fault was put into a copy of the source, one at a time. Two adversarial
reviews of the first version of the model contributed most of them. "Replay" is
the replay of the committed executions and "Parallel" is
`TestProbeLifecycleConcurrent`; both run in CI. "Earlier" are the tests of
`internal/agent` and `internal/probe` that existed before the model; this column
was not measured again, and `TestPendingMeasurement_FirstAckT3Wins` no longer
exists. The unchanged prober passed the same run.

| Fault | Replay | Parallel | Earlier |
|-------|--------|----------|---------|
| Register the entry after the send | detected | detected | blocked: `TestServiceIdentitySendFailure` |
| Complete without the send completion | detected | detected | `TestPendingMeasurement_BothAcksBeforeSend` |
| Complete after two first ACKs | detected | detected | – |
| Complete after two second ACKs | detected | – | – |
| A copy of the first ACK replaces T5 | detected | detected | – |
| A copy of the second ACK replaces T6 | detected | – | – |
| T3 of a second ACK that comes first is dropped | detected | detected | `TestPendingMeasurement_FirstAckT3Wins` |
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

These faults are in the matching of ACK pairs. "Unit" are the tests of
`internal/probe`, which run in CI too.

| Fault | Replay | Parallel | Unit |
|-------|--------|----------|------|
| Combine ACKs without a look at T3, as before the fix | detected | detected | detected |
| Keep only the pair that answered first | detected | detected | detected |
| A new pair replaces the one before | detected | detected | detected |
| A third pair replaces the second | – | – | detected |
| Match only the second ACK by T3 | detected | detected | detected |
| Match T3 rounded to 1 µs | detected | detected | detected |
| One ACK of each pair completes the probe | detected | detected | detected |
| The later of two complete pairs is reported | detected | – | detected |
| A timeout shows the pair that answered last | detected | – | detected |
| A timeout mixes the two pairs | detected | – | detected |
| Only the first pair can complete the probe | detected | detected | detected |

An earlier version of the first table had three more faults, in which the second
ACK replaced T3. Both ACKs of a pair carry the same T3, so these no longer
change anything.

The replay cannot see the locks, because it is sequential. Two faults marked
"by chance" split a locked section; the parallel test finds them only when a
sweep hits the gap. It did so in 20 of 20 runs on an idle machine, and in about
half of the runs with 8 test processes on 4 CPUs.

No test detected three faults. `probeLoop` and the counting of timeouts per
target are outside the scope of the tests (see [Limits](PROBE_LIFECYCLE.md#limits)). Some other
changes that the reviews proposed do not break the contract and are not in the
table, for example a sweep on a goroutine of its own.
