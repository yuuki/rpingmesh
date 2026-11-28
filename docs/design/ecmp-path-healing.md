# ECMP Path Healing

Status: implemented as an opt-in advisory (`internal/agent/pathheal`,
`internal/agent/path_healing.go`, the candidate pass of the prober). The
agent publishes advice; it never changes a queue pair. Nothing in this
document was validated on RDMA hardware; see [Limits](#limits). Issue #146.

The event format and the configuration are described for users in
[`docs/path-healing.md`](../path-healing.md). This document records the
design and its reasons.

## Goal

Service tracing probes every traced application flow with the flow's own
flow label, so the probe takes the flow's ECMP path
([`ebpf-service-tracing.md`](ebpf-service-tracing.md)). When that path loses
packets or becomes slow, the agent reports it to the metrics and to the
analyzer, and the application keeps using the path until it times out.

Issue #146 asks to explore an opt-in mechanism that moves such a flow to a
healthy ECMP path: find alternate flow labels to the same destination that
are healthy, and either change the application's queue pair (Option A) or
publish a local event that the owner of the queue pair acts on (Option B).

This implementation is Option B. With `path_healing_enabled: true` the agent

1. judges the path of every traced flow per flow label, in fixed windows;
2. when a flow's path is degraded, probes a few extra flow labels toward the
   same remote RNIC (candidate labels);
3. publishes an advisory on a Unix socket when the flow stayed degraded for
   N consecutive windows: `steer`, with the flow labels that were healthy
   over the same windows, or `none`, with the reason no move is advised.

With `path_healing_enabled: false`, the default, the agent does none of this
and behaves as before; see [Off by default](#off-by-default).

## What the issue assumes and what the code does

The issue rests on four statements. Three of them do not hold in the code.
The design starts from the code.

| Statement of the issue | In the code | Consequence |
|------------------------|-------------|-------------|
| "The cluster prober sweeps multiple flow labels across the same `(src_rnic, dst_rnic)` pair, so the agent knows which alternative flow labels between the same endpoints are currently healthy." | The cluster prober does rotate labels, but per pinglist target: every RNIC of the same ToR, and one sampled RNIC per foreign ToR for at most `inter_tor_sample_size` ToRs, re-sampled at every pinglist refresh (`GenerateInterTorPinglist`). The remote RNIC of a service flow in another ToR is in the pinglist only by chance. When it is, a label is revisited once per `flow_label_count / per-target rate`: at the shipped configuration 64 labels at 2 probes/s (ToR-mesh) or 1 probe/s (inter-ToR), so one probe per label every 32 or 64 s. | The cluster sweep gives almost no evidence per label and per window. The engine counts those probes when they exist, and gets its evidence from candidate probes it asks for. |
| "... or the same `(src_tor, dst_tor)` pair ..." | A fabric hashes the 5-tuple, and the destination address is part of it. A label that is healthy toward another RNIC of the destination ToR says nothing about the same label toward the flow's RNIC. | An alternate counts only toward the same remote RNIC, from the same local RNIC. ToR-level evidence is not used. |
| "The agent knows ... per flow label." | No component keeps state per flow label. Every `ProbeResult` carries its label, but the metrics drop it (attributes are ToR-level) and the `PathAggregator` keys its windows by (source RNIC, target RNIC, pinglist type), so all labels of a destination share one summary. | The engine builds its own windows per (local RNIC, remote RNIC, flow label). |
| "When the prober detects packet loss or high RTT on an application QP's path, it reports the violation to the controller." | The agent evaluates no threshold. It exports metrics and per-path window summaries; the controller's analyzer compares them with the SLO thresholds, per RNIC pair and not per flow label. | The engine has thresholds of its own (`path_healing_loss_ratio_threshold`, `path_healing_degraded_rtt_ns`, `path_healing_healthy_rtt_ns`). They are independent of `analyzer_service_slo_*`. |

One more property of the prober shapes the design. A lost probe is not
reported when it is lost. Its pending entry expires after
`stalePendingTimeout` (30 s), the sweep that expires entries runs every 10 s,
and one send can hold the probe loop for 1 s. So a loss is reported 30 to
41 s after the probe was sent, while a success is reported within the RTT.
A window that is judged by the arrival time of results would compare the
successes of now with the losses of half a minute ago.

## Option A: changing the application's queue pair

Option A was investigated and not built. No supported mechanism lets one
process change the path of a queue pair that another process owns, and the
mechanisms that exist for the owner are driver-specific.

| Mechanism | Finding | Decision |
|-----------|---------|----------|
| `ibv_modify_qp` from the agent | A uverbs command names a queue pair by a handle that the kernel looks up in the table of the calling uverbs file (`rdma_lookup_get_uobject(obj, ufile, id, ...)`, `drivers/infiniband/core/rdma_core.c`). A handle of another process's context does not exist in the agent's context. Getting the application's file descriptor (`pidfd_getfd`, ptrace) would be taking over its RDMA context: it needs `CAP_SYS_PTRACE` and races with the application's own commands. | Not built. |
| `ibv_modify_qp` with `IBV_QP_AV` on a connected queue pair, by its owner | The kernel's transition table (`qp_state_table`, `drivers/infiniband/core/verbs.c`) accepts the address vector only in INIT→RTR and in SQD→SQD. RTS→RTS accepts the current state, the access flags, the alternate path, the path migration state and the minimum RNR timer, not the address vector. The SQD route needs a driver that implements RTS→SQD; mlx5 does not (`optab` in `__mlx5_ib_modify_qp` has no entry from RTS to SQD). Automatic path migration (`IBV_QP_ALT_PATH`) is an InfiniBand feature. | The owner cannot re-label a queue pair in RTS through verbs. It can reconnect it with another `ah_attr.grh.flow_label`. |
| `mlx5dv_modify_qp_udp_sport()` (rdma-core, mlx5) | Changes the UDP source port of an RC or UC queue pair in RTS when the device reports `rts2rts_qp_udp_sport`. It is a DEVX command on the queue pair object of the caller's own context; the kernel stamps the context's user id on it. | The owner can use it on mlx5. The agent cannot. It changes the port only: the flow label field of an IPv6 header stays (see [Limits](#limits)). |
| RDMA netlink | `nldev` has commands to read devices, ports, resources and statistics, to set device attributes and to add or delete links and devices. None changes a queue pair. | Nothing to use. |
| eBPF | RoCE packets are built by the NIC; they pass no TC or XDP hook, so no program can rewrite their UDP source port. A kprobe program cannot change the arguments of a kernel function. `bpf_probe_write_user` could rewrite the flow label in the user buffer of a MODIFY_QP command, only at connection setup, and it is an unsafe helper that logs a kernel warning when a program uses it and is refused under lockdown. | Not built. The eBPF programs are unchanged. |

Sources: Linux v6.12 `drivers/infiniband/core/{rdma_core.c,verbs.c,nldev.c}`,
`drivers/infiniband/hw/mlx5/{qp.c,ah.c,devx.c}`, `include/rdma/ib_verbs.h`;
rdma-core `providers/mlx5/{mlx5.c,verbs.c}` and
`man/mlx5dv_modify_qp_udp_sport.3.md`.

The conclusion is the split of Option B: the agent knows which path is
degraded and which labels are healthy, and the process that owns the queue
pair is the only one that can move it safely. An event carries the knowledge
from one to the other. The event gives both the flow label and the UDP
source port it maps to, so a consumer can reconnect with the label or, on
mlx5, set the port.

## Design

### Engine

`pathheal.Engine` is a state machine without goroutines or I/O. `Observe`
folds one probe result into a window; `Advance` evaluates the windows that
are due and returns advisories and candidate changes. `pathheal.Service`
runs it on one goroutine.

State is kept per local RNIC (by GID), per destination RNIC, per flow label:
a ring of window statistics (probes sent, lost, failed to send, with a
rejected RTT, valid, slow, not fast, RTT sum and maximum).

**Windows are placed by send time.** `ProbeResult.SentAt` (new) is the time
the prober handed the probe to the send path. The engine puts a result in
the window that contains `SentAt`, whenever the result arrives. A window is
evaluated `Settle` after it ended. `Settle` is the prober's worst-case
report delay, 41 s, plus a margin of 4 s (`maxResultDelay`,
`healingSettleMargin`). By then every probe sent in the window has reported.

**Unknown is not healthy.** A path gets a verdict for a window only if

- it has at least `path_healing_min_probes_per_window` probes that left the
  host in that window, and
- no probe result of the local RNIC is missing for that window.

The second condition is what makes the first one trustworthy. Results travel
through two buffered channels that drop when full (the prober's results
channel and the engine's input queue), and the results fan-in can be held up
by the metrics consumer. A dropped or late result may be a lost probe. If
the engine counted only the results it saw, a path with five successes and
two dropped loss reports would look healthy.

The engine therefore checks the probe sequence. A prober numbers its probes
consecutively in send order, whatever their target (`SequenceNum`, low
32 bits). The engine records, per local RNIC and window, the count and the
range of the sequence numbers it saw. A window is complete when its numbers
form one range without a hole and that range joins the ranges of the
nearest earlier and later windows that have results. Otherwise every path of
that RNIC is unknown in that window, and the window is counted in
`rpingmesh.agent.path_healing_windows_total{result="incomplete"}`.
Comparisons are modulo 2^32, because the counter wraps after months.

The check errs on the safe side in three known cases: the first window after
start, a window followed by no probe at all, and a prober that skips a
target with an unparsable GID (it takes a sequence number and emits no
result).

**Verdicts.** With enough probes and complete results, a window of a path is

- *degraded* when at least two probes were lost and the lost share reaches
  `path_healing_loss_ratio_threshold`, or when the window has at least the
  minimum number of valid probes and half of them reach
  `path_healing_degraded_rtt_ns`;
- *healthy* when no probe was lost, none failed to send, none had its RTT
  rejected, and none exceeded `path_healing_healthy_rtt_ns`;
- *mixed* otherwise.

Only a timeout is a lost probe. A probe that failed to send says nothing
about the network path: it does not degrade a flow, and it keeps an
alternate from being healthy. The two RTT thresholds are the hysteresis: a
path whose RTT sits near the degraded threshold is neither degraded for N
windows in a row nor ever healthy. "At least two lost" keeps one lost probe
from being a pattern, whatever the ratio.

**Decision.** A traced flow (a label that had service-tracing probes in the
window) is decided when it was degraded in each of the last
`path_healing_degraded_windows` windows. The engine looks at the other
labels of the same local RNIC and the same destination RNIC that have a
verdict in each of those same windows (the *measured* labels) and advises
`steer` only if all of these hold:

1. At least `path_healing_min_healthy_alternates` measured labels were
   healthy in each of those windows, have a UDP source port different from
   the flow's and from each other's (labels that share a port count once),
   and were not degraded within the cool-down.
2. No measured label to that destination is mixed over those windows.
3. Over all destinations of the local RNIC, the mixed paths do not outnumber
   the healthy ones.

Rules 2 and 3 separate a fault of an ECMP member from a fault of something
all paths share. A member fault follows the hash: labels on the bad member
are degraded in every window, the others are clean. Loss on the host's own
link, on the destination's link, or anywhere else both groups of labels
pass scatters: labels lose a probe here and there without being degraded in
every window. Counting how many labels are degraded cannot tell the two
apart, because a fabric with two equal-cost paths loses half of its labels
to one member fault. The pattern can.

When a `steer` is not justified, the engine waits while evidence can still
arrive (see [Candidate labels](#candidate-labels)) and then publishes
`none` with a reason: `no_alternate_evidence`, `no_healthy_alternate` (other
labels were measured and none is healthy: the fault is at the destination,
at the source or on a shared link), `too_few_healthy_alternates`, or
`not_path_specific` (rules 2 and 3). The same outcomes are counted in
`rpingmesh.agent.path_healing_advisories_total`.

**Rate limits.** A flow gets at most one advisory per
`path_healing_cooldown_sec`. A label that was judged degraded is not offered
as an alternate for the same time, so a consumer that moved from label A to
B is not sent back to A while A flaps. At most 128 advisories leave per
evaluated window; flows beyond that are decided at the next one.

### Candidate labels

The evidence about alternates has three sources, all between the same two
RNICs:

- other traced flows of the application (an application that opens several
  queue pairs to a peer already uses several labels);
- cluster-monitoring probes, when the destination is in the pinglist;
- candidate labels.

A candidate label is a flow label no traced flow uses, chosen by the engine
and probed by the prober toward the remote RNIC of a degraded flow. The
engine requests `path_healing_candidate_labels` of them when a window of the
flow is degraded, and withdraws them two windows after no flow of that
destination awaits a decision. Each candidate has a UDP source port that no
tracked label of the destination has, so it is a path the agent does not
measure yet. The choice is a hash of the two GIDs and the window, so a set
that fell on bad members is not chosen again.

The prober runs them in a fourth pass (`SetHealingProbeRate`,
`UpdateHealingTargets`) with an aggregate rate cap per RNIC
(`path_healing_candidate_probe_rate_per_second`) and a pass interval of
`window / (2 × min probes)`, so each candidate gets twice the minimum per
window. The rate pays for `rate × window / (2 × min probes)` labels at once
(100 at the defaults). Destinations beyond that wait for their turn; turns
go to the destination that had candidates longest ago.

Candidate results are marked `ProbeResult.HealingCandidate`. The results
fan-in gives them to the engine only. They never reach the metrics or the
analysis reports, because they measure neither the cluster network nor the
service network. They do not feed the stale-target streak that triggers an
early pinglist refresh.

Cluster-monitoring probes toward a destination are tracked only while a
flow there awaits a decision. Tracking every pinglist label (64 per target)
would spend the path bound on labels no decision reads.

Evidence that starts when a flow is found degraded needs time. The decision
waits for the N full windows after the window in which that evidence
started, plus one, before it gives up with `none`.

### Latency

The advice is not fast. At the defaults (10 s windows, 3 windows, 45 s
settle):

| Step | Time after the fault |
|------|----------------------|
| First degraded window ends | up to 10 s |
| That window is evaluated; candidates are requested | + 45 s |
| Three full candidate windows end | + 30 to 40 s |
| The last of them is evaluated; `steer` is published | + 45 s |
| Total | 2 to 2.5 min |

Two settle times dominate, and the settle time is the prober's 30 s ACK
wait. A shorter ACK wait for service and candidate probes would cut both;
it changes the meaning of the existing loss metrics and is left as a
follow-up. An application with several flows to the peer skips the second
settle time: its other flows are measured all along.

### Event transport

A Unix stream socket with newline-delimited JSON, one message per line.

- A Unix socket keeps the events on the host and puts access under file
  permissions. A webhook needs a listener, an address and authentication;
  netlink needs a kernel family.
- A stream socket works from every language and from `socat` or `nc -U`.
  `SOCK_SEQPACKET` would frame messages for free, but several runtimes offer
  only stream sockets for the Unix family.
- JSON lines can be read by eye and extended by adding fields.

The stream is one-way. The agent reads nothing from a consumer; the first
byte a consumer sends closes its connection.

**A consumer cannot slow the agent.** The chain from the RDMA event rings to
a consumer is: ring → prober → results channel (drops when full) → fan-in →
engine queue (non-blocking send, drops when full) → engine goroutine →
`Publisher.Publish` (non-blocking send to each consumer's queue of 256
messages) → one writer goroutine per consumer (write deadline 2 s). Nothing
upstream of a writer goroutine waits for a consumer. A consumer whose queue
is full misses advisories; they are counted and it later gets a `dropped`
message with the count. A consumer that does not read for 2 s while its
socket buffer is full is disconnected. With no consumer, `Publish` counts
the advisory as unconsumed and returns.

**Bounds.** At most 8 consumers; 2 goroutines and 256 queued messages of at
most 8192 bytes each per consumer; accepts are spaced 10 ms apart.

### Security of the socket

- The socket is created with `socket`, `bind`, `chmod` and only then
  `listen`. Before `listen` a connection attempt is refused, so no consumer
  is accepted under the permission bits `bind` derived from the umask.
- The directory must belong to the agent's user or root and be writable by
  nobody else; the agent refuses to start path healing otherwise. Whoever
  can write the directory can put a socket of its own at the path and feed
  consumers forged advisories.
- A socket file left by a killed agent is removed after a connection attempt
  was refused. A path in use, a symlink or any other file is an error and is
  not touched.
- Default mode `0660`. Under the hardened unit the socket lives in
  `/run/rpingmesh`, created by the example drop-in `40-path-healing.conf`
  (`RuntimeDirectory=`, mode 0750, `RuntimeDirectoryPreserve=yes`), so root
  and the group `rpingmesh` can connect.
- What a reader learns: the remote RNICs this host's applications talk to
  (GID, address, host name, ToR), their flow labels and the configured
  service names. No PID, cgroup or queue pair number is in an event.
- What a hostile member of the group can do: hold connections (bounded at
  8, which can keep legitimate consumers out), stall (disconnected after
  the write deadline), flood (disconnected at the first byte), reconnect in
  a loop (at most 100 accepts per second). It cannot make the agent parse
  anything, cannot slow probing and cannot inject events. The peer's PID,
  UID and GID (`SO_PEERCRED`) are logged at each connection.
- What a consumer must not assume: an advisory is advice from a measurement
  taken about a minute earlier. It is not authenticated beyond the socket's
  permissions.

### Off by default

`path_healing_enabled` defaults to `false`. Disabled:

- `createPathHealing` returns at its first statement: no engine, no
  goroutine, no socket, no log line;
- `telemetry.WithPathHealing(false)` registers no instrument;
- no prober gets `SetHealingProbeRate`, so the probe loop builds the same
  three passes;
- the results fan-in does one nil check and one flag check more per result.

What changed for every agent, whatever the setting: `ProbeResult` has two
more fields, the prober stamps `SentAt` on every result, and the rate
recomputation sets the (unused) candidate limiter. `path_healing_socket_mode`
must be a quoted string even when the feature is off, because an unquoted
`0660` means 432 or 660 depending on the YAML dialect.

`TestPathHealing_DisabledChangesNothing`,
`TestHealingPass_AbsentUnlessEnabled` and
`TestPathHealing_NoInstrumentsUnlessEnabled` pin this.

### Memory and cardinality

- Paths: at most `path_healing_max_paths` (4096), about 1 KiB each at the
  defaults (a ring of `windows + settle/window + 2` window records). A path
  without results is dropped after that many windows; a path that was
  degraded is kept through the cool-down. Results for paths beyond the bound
  are counted and ignored.
- Local RNIC state: one per RNIC of the host.
- Candidate labels: bounded per RNIC by the rate (see above).
- Metrics: nine `rpingmesh.agent.path_healing_*` instruments with the
  attributes `source_rdma_device`, `source_tor`, `target_tor` and fixed
  enumerations. No GID, flow label or destination RNIC is an attribute.

## What was considered and rejected

- **Judging windows by arrival time**, like the `PathAggregator`. Rejected:
  losses arrive 30 to 41 s after successes (see above).
- **Counting results without checking the sequence.** Rejected: a dropped
  loss report would make a lossy path healthy.
- **A threshold on the share of degraded labels** to detect a shared fault.
  Rejected: one member fault in a two-path fabric degrades half of the
  labels. The scattered-loss rule replaced it.
- **Using labels that are healthy toward another RNIC of the destination
  ToR.** Rejected: another destination address is another hash.
- **Probing candidate labels all the time**, for every destination.
  Rejected: `candidates × destinations × min probes / window` probes per
  second per RNIC, most of them for flows that are fine. On demand, the
  cost exists only while a flow is degraded.
- **Starting candidates as soon as successes stop**, before the losses are
  reported. It would save one settle time for black holes. Rejected for
  now: a flow that ends looks the same, so every job teardown would start
  candidate probing for thousands of destinations.
- **A `recovered` event.** Not built: a consumer acts on `steer`, and the
  cool-down already bounds repeats.
- **A request channel from consumer to agent** (acknowledge, query state).
  Rejected: the agent would have to parse local input. The stream is
  one-way.
- **A socket group key.** Not built: a directory with the setgid bit gives
  the socket a group without the agent calling `chown`
  (`docs/path-healing.md`, "Access").

## Limits

What follows is not validated, or known not to hold.

- **No RDMA hardware was used.** The engine, the socket, the prober's
  scheduling and the agent wiring are tested with simulated probe results.
  No test sent a candidate probe through a NIC.
- **Path equivalence is assumed, as in service tracing.** The design
  assumes that a probe with flow label L from the agent's UD queue takes
  the path an RC queue pair with label L takes: same addresses, same UDP
  source port (`rdma_flow_label_to_udp_sport`), hence the same hash. The
  kernel and rdma-core sources say so for mlx5; the existing documentation
  notes that this needs hardware validation and does not hold on soft-RoCE,
  nor when the application uses another source GID than the agent.
- **A probe measures the round trip, and a queue pair has two ends.** The
  responder answers a probe with the probe's flow label, so a probe with
  label L exercises the path from the local to the remote RNIC and the path
  back, both hashed with L. The engine cannot tell which direction is
  degraded. A consumer moves only the packets its own side sends. When the
  fault is on the way back, the flow heals only when the remote end moves
  too. The remote host's agent traces the same connection and publishes its
  own advisory, with alternates of its own choice; the two agents do not
  coordinate.
- **An advisory can concern a flow that has ended.** A window is evaluated
  45 s after it ended, so the queue pair may be gone when its advisory is
  published.
- **`mlx5dv_modify_qp_udp_sport` changes the port only.** On a fabric that
  also hashes the IPv6 flow label field, a queue pair moved this way does
  not take the probed path. Reconnecting with the label does.
- **The agent may not see the move.** A reconnect is traced as a new flow.
  A port change through DEVX is not a uverbs command, so the tracer keeps
  the old label, keeps probing the old path and repeats the advisory after
  each cool-down. A consumer must compare the advisory's label with what
  its queue pair uses now.
- **Low-rate loss on one member is not detected at the defaults.** A window
  needs two lost probes and 10% loss. With 10 probes per window, 3% loss on
  a member almost never degrades three windows in a row. Lower thresholds
  need more probes per window (`service_tracing_probe_rate_per_second`).
- **False advice is unlikely, not impossible.** With loss p on a link all
  paths share, a flow is degraded for three windows of 10 probes with
  probability `P(at least 2 of 10 lost)^3`, and four candidates are all
  clean over 30 probes each with probability `(1-p)^120`. At p = 5% that is
  6·10⁻⁴ × 2·10⁻³ per flow and evaluation; at p = 1% it is 8·10⁻⁸ × 0.30.
  A destination with exactly two measured alternates is weaker: at p = 5%,
  3·10⁻⁵. Rule 3 covers the host's own link with a larger sample; nothing
  equivalent exists for the destination's link. The cool-down bounds the
  rate of such advice per flow. `TestNoSteer_SharedRandomLoss` and
  `TestRandomScenarios` check the rules against simulated loss, not against
  a real fabric.
- **Advice can concentrate traffic.** When one member fails, every affected
  flow of the host is advised at about the same time, toward alternates
  chosen per flow. The engine does not spread them and does not know the
  load of the alternate paths.
- **Flows with few probes are never judged.** A traced flow gets
  `service_tracing_probe_rate_per_second / flows` probes per second. With
  the defaults (100 probes/s, 5 probes per 10 s window) that is enough for
  200 flows per RNIC.
- **A label that was degraded in a window without a verdict** (incomplete
  results) is not known to have been degraded and can be offered once it
  was healthy for N windows.
- **A malformed pinglist target disables path healing for its RNIC**: the
  prober skips it after taking a sequence number, so every window has a
  hole. The prober logs the target at error level.
- **Evaluation needs the engine goroutine to run about once per window.**
  If it is starved for longer than the rings hold, the affected windows get
  no verdict.
- **The systemd drop-in was not run under systemd** in this work.
- **DC transport, kernel ULP flows without a flow label of their own, and
  flows with effective label 0** are not covered: a label of 0 names no
  path.

## Tests

- `engine_test.go`, `sim_test.go`: the engine against a simulated prober
  that numbers probes in send order and reports losses 30 to 41 s late. A
  "fabric" function decides each probe's fate, so flows and candidates see
  the same network. Scenarios: black-holed member, two-member fabric,
  destination down, shared random loss, thin evidence, same windows and
  same endpoints, dropped and late loss reports, send errors, RTT,
  cool-down, pinglist evidence, bounds, sequence wrap, a stalled engine.
  `TestRandomScenarios` runs 150 random fabrics with random result loss and
  checks every `steer` against what really happened (an oracle with its own
  verdict code).
- `event_test.go`, `fuzz_test.go`: golden bytes of every message type
  (`testdata/*.json`), field names, bounds, and two fuzz targets
  (`FuzzDecode`, `FuzzEncodeAdvisory`).
- `publisher_test.go`, `service_test.go`, `example_consumer_test.go`: a real
  consumer on the real socket: stalled, slow, absent, disconnecting,
  writing and several consumers; permissions and existing paths; an
  end-to-end run; the documented Python example.
- `internal/agent`: the candidate pass (`prober_healing_test.go`) and the
  wiring (`path_healing_test.go`), including "disabled changes nothing".
- `internal/config`, `internal/telemetry`: keys, ranges, instruments and
  their attributes.

## Follow-ups

- Validate on RDMA hardware: path equivalence of candidate probes, a
  consumer that reconnects, a consumer that uses
  `mlx5dv_modify_qp_udp_sport`.
- A shorter ACK wait for service and candidate probes, to cut the latency.
- A reference consumer for one real transport (an NCCL net plugin).
- Let the tracer learn a DEVX port change, so the agent follows a moved
  queue pair.
