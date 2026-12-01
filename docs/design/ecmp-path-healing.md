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
   N consecutive windows: `steer`, with flow labels that were healthy over
   the same windows, or, when it found none after two rounds of candidate
   labels, `none`, with the reason no move is advised.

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

**Whether a result counts is decided by its window, never by its arrival.**
The engine does not track every label it sees: a label of a traced flow is
tracked from its first result, a candidate label from the moment the engine
asks for it, a cluster-monitoring label only while a flow to that
destination awaits a decision. These conditions change over time, and a
result arrives at once when the probe was answered and 30 to 41 s late when
it was lost. A condition that is checked when a result arrives therefore
lets the answers of a period in and keeps its losses out, and the path
looks healthy exactly when it is not. The first version did that: a
candidate label that was withdrawn, or a pinglist label of a destination
whose flow flickered, kept its successes, lost its timeouts and was offered
as a healthy alternate. So the rules are:

- The conditions above decide only whether a result may *start* a path.
  Once a path exists, every result with its label counts, whatever its
  kind and whenever it arrives.
- A path's statistics begin with the first window that starts after the
  path was created (`trackFrom`). Of earlier windows, results may have
  arrived before the path existed.
- A candidate's path is created when the engine asks for the label, before
  the first probe is sent, and stays after the label is withdrawn until it
  has been idle for as many windows as the rings hold. So the late timeouts
  of its last probes find it.
- A path is dropped with all of its state. If its label is tracked again
  later, it starts as a new path with a new `trackFrom`. No window ever
  mixes results from before and after a gap.

`TestWithdrawnCandidateIsNotOfferedAsHealthy`,
`TestPinglistLossIsCountedWhenTheFlowFlickers` and
`TestAdvisoriesMatchGroundTruth` (every alternate of every steer in random
scenarios, compared with what the simulated fabric really did to its
probes) pin this.

**Unknown is not healthy.** A path gets a verdict for a window only if

- it has at least `path_healing_min_probes_per_window` probes that left the
  host in that window,
- no probe result of the local RNIC is missing for that window, and
- every probe toward its destination in that window went to the responder
  queue pair that answered last (see
  [A restart of the peer's agent](#a-restart-of-the-peers-agent)).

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

The check errs on the safe side in four known cases: the first window after
start, a window followed by no probe at all, a prober that skips a target
with an unparsable GID (it takes a sequence number and emits no result),
and a burst of lost probes. The prober reports the probes that timed out in
a batch every 10 s. When more than about 1000 probes of one RNIC time out
within that time (about 100 per second, all pinglists together), the batch
does not fit the prober's result queue of 1024 and the rest is dropped; the
windows of that RNIC are then incomplete while the loss lasts. Loss of that
size is not the fault of one ECMP path, so no advice is the right answer,
but it must be visible: the service logs a warning when three or more
windows of an RNIC were incomplete, at most once per minute.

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

The labels of a destination are summarized once per window and the summary
is shared by the destination's flows, so the work of a window grows with
the number of paths, not with its square.

**Which alternates a steer names.** The healthy labels of the destination
are put in one order (lowest mean RTT first, the lower label first among
equals). A flow is offered up to four of them, starting at a place in that
order that depends on its label and going round. Every one of them is
healthy. The order differs from flow to flow because flows of one
destination are advised together when a member fails: with one order for
all, every consumer that takes the first alternate would move onto the
same path. In `TestFlowsAdvisedTogetherGetDifferentFirstAlternates`, 16
flows behind one failed member get three different first alternates (6, 6
and 4 flows).

**When a steer is not justified**, the engine does not answer at once. The
evidence on alternates starts only when the flow is found degraded, and one
set of candidate labels can fall on bad paths by chance: in a fabric with
two equal-cost paths, all four candidates do so once in sixteen times. The
engine therefore gives a destination its candidates in turns (see
[Candidate labels](#candidate-labels)) and says `none` only when two turns
ended without a steer. A destination that gets no candidates (candidate
probing is off, or the path table is full) waits as long: twice N + 1
windows. The reason is what the evidence then shows:

| Reason | The evidence |
|--------|--------------|
| `not_path_specific` | A measured label is mixed, or rule 3 holds: loss or delay is scattered |
| `path_table_full` | No label is mixed, and the destination got no candidate labels because the path table had no room for them. It takes the place of the three reasons below |
| `no_alternate_evidence` | No other label of the destination has a verdict in every window |
| `no_healthy_alternate` | Other labels were measured and none is healthy: the destination, the source, or a link both share. A destination whose agent is stopped looks the same |
| `too_few_healthy_alternates` | Fewer healthy labels than the configured minimum |

The same outcomes are counted in
`rpingmesh.agent.path_healing_advisories_total`.

A `none` starts no cool-down. The engine keeps taking turns, and a steer
follows as soon as it is justified. A flow that stays degraded gets `none`
again at most once per cool-down. Before, a `none` silenced the flow for
the cool-down: in a two-member fabric with one dead member, 63 of 200
destinations got `none` first and no steer until the cool-down was over.

**Rate limits.**

- *Cool-down of a steer.* A flow that was advised to steer gets no further
  advisory for `path_healing_cooldown_sec`. The cool-down also starts for
  every label the steer offered. A consumer that follows the advice
  reconnects on one of them; the tracer then reports a new flow on that
  label, and the engine has no other way to know that it is the same
  connection. Without this, a connection whose path degrades under its own
  load was advised 35 times in an hour with a cool-down of five minutes;
  with it, 9 times, 6 min 20 s apart
  (`TestConsumerThatFollowsIsNotSteeredAgainWithinTheCooldown`). The cost:
  another flow that happens to use a label that was just offered waits up
  to one cool-down for its own advice.
- *A degraded label is not offered.* A label that was judged degraded is
  not offered as an alternate for the cool-down, so a consumer that moved
  from label A to B is not sent back to A while A flaps.
- *Budget.* At most 128 advisories leave per evaluated window; flows beyond
  that are decided at the next one.

### Candidate labels

The evidence about alternates has three sources, all between the same two
RNICs:

- other traced flows of the application (an application that opens several
  queue pairs to a peer already uses several labels);
- cluster-monitoring probes, when the destination is in the pinglist;
- candidate labels.

A candidate label is a flow label no traced flow uses, chosen by the engine
and probed by the prober toward the remote RNIC of a degraded flow. Each
new candidate has a UDP source port that no tracked label of the
destination has, so it is a path the agent does not measure yet. The choice
is a hash of the two GIDs and the window, so it differs from turn to turn.

**Turns.** A destination with a degraded flow gets
`path_healing_candidate_labels` candidates for one turn:

1. The engine asks for the labels when the first degraded window of the
   flow is evaluated.
   Their statistics begin with the next window.
2. The prober probes them for N + 1 full windows (N is
   `path_healing_degraded_windows`) and then stops. That frees the
   destination's share of the probe rate for another destination, while
   the turn's windows are still waiting for their late results.
3. When those windows are evaluated, `Settle` later, the turn ends. If the
   flow got its steer, the destination needs no further turn. If not, it
   gets another turn: the labels that were healthy are probed again, so
   that healthy alternates add up over the turns, and new labels replace
   the others.

The prober runs the candidates in a fourth pass (`SetHealingProbeRate`,
`UpdateHealingTargets`) with an aggregate rate cap per RNIC
(`path_healing_candidate_probe_rate_per_second`) and a pass interval of
`window / (2 × min probes)`, so each candidate gets about twice the minimum
per window. The rate pays for `rate × window / (2 × min probes)` labels at
once (100 at the defaults, the candidates of 25 destinations). Destinations
beyond that wait; a turn goes to the destination that never had one, then
to the one whose last turn began longest ago.

**The probes of a pass are spread.** The candidate labels of a destination
are compared with each other and with the flow. Sent back to back once per
interval, they would all sample the network at the same instants, and at
instants that repeat with the interval: a burst of loss on a shared link
would hit all of them or none, and a burst that repeats every second would
hit them always or never, while the flow's own probes meet it at its true
rate. The first version did that (the four candidates of a destination
left within 30 ms), and a 120 ms burst every second on the destination's
link gave a wrong steer in 18 of 20 simulated hours. The pass now sends its
probes in a random order with a random gap between half and one and a half
times `interval / labels` (`sendPass.spaceOut`). A label is then probed
0.98 times per interval, and 0.89 times when the candidate rate is used up
(`TestHealingPass_SpreadsTheProbesOfAPass`): nine or ten probes per window,
where the engine wants five.

**No probe without a place for its result.** Candidates are requested only
when the path table (`path_healing_max_paths`, and 256 labels per
destination) has room for all of them. Whether it has is decided anew at
every window. A destination that can get none for lack of room is decided
on the evidence there is. A steer that the flows' own labels and the
cluster-monitoring labels justify is given. When they justify none, the
`none` says `path_table_full`, and the outcome is counted under that name:
what a few labels show without candidates is no diagnosis. Two flows on
one failed ECMP member are "no healthy alternate" on a fabric with seven
healthy members, and that reason sends the reader to the destination host.
The version before said `path_table_full` only when no other label was
measured at all. Scattered loss stays `not_path_specific` without room,
because no candidate would lift it
(`TestReasonWithoutRoomForCandidates`,
`TestCandidatesThatCannotBeRecordedAreNotProbed`,
`TestNoneNamesTheBoundOfTheDestination`,
`TestRoomForCandidatesAtTheBorder`).

Candidate results are marked `ProbeResult.HealingCandidate`. The results
fan-in gives them to the engine only. They never reach the metrics or the
analysis reports, because they measure neither the cluster network nor the
service network. They do not feed the stale-target streak that triggers an
early pinglist refresh.

Cluster-monitoring probes toward a destination start a path only while a
flow there awaits a decision. Tracking every pinglist label (64 per target)
would spend the path bound on labels no decision reads.

### A restart of the peer's agent

The agent on the destination host owns the responder queue pair that
answers the probes. When that agent restarts, the responder gets a new
queue pair number. Probes sent to the old number are not answered until
their target is resolved again, and the three kinds of probes are resolved
at different times: the cluster-monitoring pinglist refreshes itself early
after three timeouts, the targets of traced flows were resolved only every
`pinglist_update_interval_sec` (300 s), and the candidates copy the number
of the flows. In between, a label probed on the old number loses every
probe and one probed on the new number loses none, whatever the network
does. The first version compared them: it advised to steer onto the
pinglist labels, or said `none` for every flow of the restarted peer.

- **Probes are compared only when they went to the same responder.** The
  engine records, per destination and window, the queue pair number the
  probes were sent to, and the number that answered last. A window counts
  only when all its probes went to one number and that number is the one
  that answered last; otherwise every path of the destination is unknown
  in it. A window is judged `Settle` after it ended, so the windows
  shortly before the first answer of a new responder are unknown as well.
- **The destination is resolved again when its responder is silent.** When
  probes along a traced flow time out and nothing shows that the queue pair
  they are sent to is alive, the engine asks the service monitor to resolve
  the destination now: with the first such window, then after N + 1
  windows, then after twice as many, up to the cool-down. The monitor
  collects requests for two seconds, asks the controller for those remotes
  only, and keeps the old target until it has an answer.

  Two things show that the queue pair is alive. It answered a probe that
  was sent in the window or later, on any label. Or it answered a probe
  after the flows' probes stopped being answered, and no other label was
  probed in the window: the timeouts are then the path's as far as anyone
  can tell. The second rule is for a flow that stays on a failed ECMP
  member. Its probes time out for as long as it stays, and between two
  turns of candidate labels, and in the cool-down of a steer, nothing else
  is probed toward the destination. The interval between two requests
  starts anew when a probe of a flow is answered again (or the timeouts
  ended ten windows ago), not when another label is answered.

  An ECMP member that loses every probe therefore costs at most one
  request per destination, on a fabric with eight members and while the
  candidate rate pays for all destinations at once: until a candidate
  answers, nothing tells the fault from a silent responder. Measured with
  flows that nobody moves for two hours
  (`TestMemberFailureCostsOneRequestToResolve`):

  | Destinations behind the failed member | Requests in 2 h | Controller calls in 2 h |
  |---------------------------------------|-----------------|-------------------------|
  | 1 | 1 | 1 |
  | 10 | 10 | 1 |
  | 50 | 76 | 3 |
  | 150 | 352 | 5 |

  Beyond 25 destinations the candidate rate does not pay for all of them at
  once, and a destination that waits longer than N + 1 windows for its turn
  is asked for again. One more request follows when all four candidates of
  a turn fall on the failed member (one turn in 4096 with eight members;
  it happened once in the row for 50). The
  version before this rule started the interval anew whenever a candidate
  answered, and took every silence between two turns for a silent
  responder: 29 requests per destination and hour, 57 to 561 controller
  calls in two hours for the four rows. What the rule gives up: when the
  responder is replaced while a flow stays on a failed member, the engine
  asks with the next candidate turn or cluster-monitoring probe that goes
  unanswered, not at once; the refresh every
  `pinglist_update_interval_sec` resolves the destination in any case.

  The rule does not hold in three cases. The numbers are requests and
  controller calls in two hours with flows that nobody moves; the periodic
  refresh alone makes 24 controller calls in that time.

  - **A member that loses almost every probe, not every one.** One
    answered probe of the flow ends the run of windows without an answer
    and starts the interval anew, so the next silence counts as a new one.

    | Loss on the member | Destinations | Requests | Controller calls | Before this rule |
    |--------------------|--------------|----------|------------------|------------------|
    | 100 % | 1, 10, 50 | 1, 10, 76 | 1, 1, 3 | 57, 577, 2916 requests in 57, 93, 202 calls |
    | 99.9 % | 10 | 529 | 340 | 698 in 357 |
    | 99.9 % | 50 | 1111 | 500 | 3337 in 532 |
    | 99 % | 10 | 16 | 15 | 16 in 15 |
    | 99 % | 50 | 2220 | 619 | 2590 in 622 |
    | 95 % | 50 | 49 | 46 | 49 in 46 |

    Between 99 % and 99.9 % loss the rule saves requests and hardly any
    controller calls: up to 26 times what the periodic refresh makes. At
    95 % the flow's own answers show in most windows that the responder is
    alive.
  - **Candidate probing switched off** (`path_healing_candidate_labels: 0`).
    Nothing but the flow is probed, so a member that loses every probe is a
    silent responder for as long as the flow stays: 26 requests per
    destination, in 26 controller calls for 1, 10 and 50 destinations, the
    same as before this rule.
  - **Few ECMP members.** With two members instead of eight, all four
    candidates of a turn fall on the failed member once in 16 turns, and
    every such turn asks again: 1.0 request per destination for one
    destination, 1.3 to 2.1 for 10 to 40 (eight timings of the fault each).
- **The destination's identity follows the probe that was sent last**, not
  the result that arrived last. The timeout of a probe to the old responder
  arrives half a minute after the answers of the new one and would bring
  the old number back.

Measured in simulation (`TestPeerAgentRestartGivesNoAdvisory`, a network
without a fault, four flows to the restarted peer, cool-down 300 s and
60 s): no advisory in any of the 252 runs. With the destination on the
pinglist (64 labels at 2 probes/s, 5 or 13 labels at 10 probes/s) that
holds whether the request to resolve is served or not, and with the agent
away for 2 s, 45 s and 150 s. Without the pinglist it holds when the
request is served and the agent is back within 150 s. An agent that stays
away gets `none`/`no_healthy_alternate` about four minutes after it stopped
and never a steer (`TestPeerAgentThatStaysDown`): every label loses every
probe, which is also what a destination that no path reaches looks like.

### How long an advisory takes

The advice is not fast. At the defaults (10 s windows, 3 windows, 45 s
settle), for a flow that has no other measured label to its destination:

| Step | Time after the fault |
|------|----------------------|
| First degraded window ends | up to 10 s |
| That window is evaluated; candidates are requested | + 45 s |
| The candidates' three full windows end | + 30 to 40 s |
| The last of them is evaluated; `steer` is published | + 45 s |
| Total | 2 min to 2 min 20 s |

Two settle times dominate, and the settle time is the prober's 30 s ACK
wait. A shorter ACK wait for service and candidate probes would cut both;
it changes the meaning of the existing loss metrics and is left as a
follow-up. An application with several flows to the peer skips the second
settle time: its other flows are measured all along.

Measured in simulation (`TestTimeToFirstAdvisory`: one ECMP member of eight
fails at a random time within a window; every affected destination has one
flow on that member; defaults):

| Destinations behind the failed member | First advisory after the fault |
|---------------------------------------|--------------------------------|
| 1 (20 runs) | 2 min 7 s to 2 min 16 s |
| 25 (4 runs) | 2 min 7 s to 2 min 15 s |
| 100 (2 runs) | 3 min 26 s on average, 5 min 33 s at worst |
| 190 (2 runs) | 5 min 45 s on average, 15 min 53 s at worst |

Every first advisory was a steer. Two things make the larger numbers:

- *Turns.* The candidate rate pays for the candidates of 25 destinations at
  a time, and a turn holds its share for five windows. A hundred
  destinations need four rounds of turns.
- *The probe budget of the flows.* The service-tracing rate (100 probes per
  second and RNIC at the default) is shared by all traced flows of the
  RNIC. With 100 flows a flow gets 10 probes per window. With 190 it gets
  5.3 on average and the engine wants 5: about every third window of a
  flow has too few probes and no verdict, so the flow is seldom degraded in
  three windows in a row. Raise `service_tracing_probe_rate_per_second` (or
  the window) when one RNIC carries more than about a hundred traced flows.

In a small fabric a turn can fail. With two equal-cost paths, one of them
dead, and 60 runs (`TestTwoMemberFabricWithOneDeadMember`): the first
advisory was a steer in 58, and `none`/`too_few_healthy_alternates`
followed by a steer in 2; the slowest steer came 5 min 8 s after the fault.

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
most 8192 bytes each per consumer; accepts are spaced 10 ms apart; at most
10 log lines about connections per 10 s (the next line says how many were
left out).

**Strings.** Names in an event come from the kernel and the controller,
which accept arbitrary bytes. Every string is cut to 128 bytes and the
service list to 8 names; a message in which something was cut says so
(`truncated`). Bytes that are not valid UTF-8, control characters (C0, DEL
and C1), format characters (the bidirectional controls, the byte order
mark, zero-width characters) and the line and paragraph separators become
U+FFFD, so a name can neither break the framing nor act on a terminal or a
log viewer that shows the event.

### Security of the socket

- The socket is created with `socket`, `bind`, `chmod` and only then
  `listen`. Before `listen` a connection attempt is refused, so no consumer
  is accepted under the permission bits `bind` derived from the umask.
- The directory must belong to the agent's user or root and be writable by
  nobody else; the agent refuses to start path healing otherwise. Whoever
  can write the directory can put a socket of its own at the path and feed
  consumers forged advisories.
- The same holds for every directory above it, up to the root: whoever can
  write one of them can rename the directory below it away and put one of
  its own in its place. Each must belong to the agent's user or root and
  must not be writable by group or others, unless it has the sticky bit
  (as `/tmp` has), under which only the owner of an entry can rename it.
  The directories are checked on the path as configured and on the path
  with symbolic links resolved, and a symbolic link on the way must belong
  to the agent's user or root. The check reads owners and mode bits, not
  access control lists, and it is made once, when the agent starts.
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
  a loop. The loop costs the agent at most 100 accepts per second and
  10 log lines per 10 s; because only 16 connections wait to be accepted,
  it can make the connect of another consumer fail with `EAGAIN`, which a
  consumer has to try again. It cannot make the agent parse anything,
  cannot slow probing and cannot inject events. The peer's PID, UID and
  GID (`SO_PEERCRED`) are logged at a connection, within the limit of the
  log lines.
- What a consumer must not assume: an advisory is advice from a measurement
  taken about a minute earlier. It is not authenticated beyond the socket's
  permissions.

### Off by default

`path_healing_enabled` defaults to `false`. Disabled:

- `createPathHealing` returns at its first statement: no engine, no
  goroutine, no socket, no log line;
- `telemetry.WithPathHealing(false)` registers no instrument;
- no prober gets `SetHealingProbeRate`, so the probe loop builds the same
  three passes, and none of them has a gap to spread;
- the results fan-in loads one pointer and checks one flag more per result;
- the service monitor has one more channel in its loop that nothing writes.

What changed for every agent, whatever the setting: `ProbeResult` has two
more fields, the prober stamps `SentAt` on every result, the rate
recomputation sets the (unused) candidate limiter, and the probe scheduler
checks per pass whether the pass spreads its probes. That check costs
time: one scheduling decision took 92.8 ns with the change and 88.5 ns on
`main` (medians of 100 alternating runs each with 64 pinglist targets and
50 service flows, +4.3 ns or +4.8 %; the difference is real, p = 5e-8 in a
Mann-Whitney test). It is small against the tens of microseconds that
sending one probe takes. `path_healing_socket_mode`
must be a quoted string even when the feature is off, because an unquoted
`0660` means 432 or 660 depending on the YAML dialect.

`TestPathHealing_DisabledChangesNothing`,
`TestCreateServiceTracing_PathHealingFollowsTheTracer`,
`TestHealingPass_AbsentUnlessEnabled`,
`TestMetricsCollectorOptions_PathHealing` and
`TestPathHealing_NoInstrumentsUnlessEnabled` pin this.

**Enabled, but without service tracing.** Path healing judges the probes
along traced flows. When the eBPF tracer cannot start, there are none. The
agent then does not start path healing either: no engine, no socket (so no
consumer is greeted with a `hello` by an agent that will never say
anything), a log line with the reason, and
`rpingmesh.agent.path_healing_active = 0`. Path healing is created together
with service tracing for that reason, and its engine runs from creation,
as its socket does.

### Bounds

- **Paths**: at most `path_healing_max_paths` (default 4096, at most
  65536), and at most 256 labels per destination, so that one destination
  cannot use up the table or the time of a window. Results for paths beyond
  a bound are counted
  (`path_healing_results_dropped_total{reason="untracked"}`) and ignored.
- **What keeps a path in the table** (`Engine.expire`). A path stays while
  it is a label of the destination's running turn; while a traced flow or a
  candidate probe used it within the windows the rings hold
  (`windows + settle/window + 2`, 10 at the defaults); and, for a label
  that only cluster-monitoring probes use, while those probes go on and a
  flow of the destination awaited a decision within those windows. Beyond
  that a path is kept only as memory, through the cool-down: a path that
  was degraded (so that it is not offered when it is probed again) and a
  path in the cool-down of a steer. Memory is bounded twice. A label that
  was only ever a candidate is not remembered for having been degraded:
  nothing probes it again. Of the other paths a destination keeps at most
  32 for memory alone, the ones that were probed last
  (`TestMemoryOfADestinationIsBounded`).

  So the turns of a destination that cannot be steered replace their
  labels. The version before this rule kept every path of a destination
  for as long as a flow there awaited a decision: four more labels with
  every turn, 256 for one destination after 1 h 40 min, and a full table
  after 1 h 30 min with twenty destinations down, after which a new fault
  elsewhere got no candidates. Now a destination that is down for three
  hours holds its flow and at most 12 candidate labels (22 paths with nine
  other flows on the host,
  `TestPathTableStaysBoundedForADestinationThatIsDown`), twenty such
  destinations hold at most 269 of the 4096 paths, and a flow to another
  destination that loses one ECMP member of eight after 1 h 45 min of that
  gets its steer after 2 min 55 s, as on a quiet host
  (`TestNewFaultIsAdvisedAfterHoursOfAnOldOne`).

  These figures are for destinations that are not on the cluster-monitoring
  pinglist. A destination with a flow that awaits a decision also holds the
  labels that the pinglist probes toward it, 64 at the defaults. A
  destination that is down and on the pinglist holds about 77 paths, not
  about 13:

  | Destinations down and on the pinglist | Paths at most (of 4096) | A new fault elsewhere after 1 h 30 min |
  |---------------------------------------|-------------------------|----------------------------------------|
  | 1 | 91 | steer after 2 min 55 s |
  | 20 | 1554 | steer after 2 min 55 s |
  | 45 | 3339 | steer after 2 min 55 s |
  | 60 | 4094 | `none`/`path_table_full` after 3 min 45 s, steer after 5 min 15 s |

  So `path_healing_max_paths` needs about 80 paths for every pinglist
  destination whose flows can await a decision at the same time; a host
  that is down does so for as long as it is down. Those 64 paths buy
  nothing at the default
  rates: the pinglist sends 2 probes per second to a destination over 64
  labels, so one label gets about 0.3 probes per window, where a verdict
  needs 5. They are evidence only with fewer labels or a higher rate (see
  the 5 and 13 labels at 10 probes per second under
  [A restart of the peer's agent](#a-restart-of-the-peers-agent)).
- **Memory and time**, measured with one flow per destination and every
  probe lost, which is the worst case for both, on a shared four-core
  machine (the slowest step of three runs):

  | Paths | Heap | Slowest engine step |
  |-------|------|---------------------|
  | 4096 | 6.1 MiB | 12 ms |
  | 16384 | 24.6 MiB | 70 ms |
  | 65536 | 98.3 MiB | 293 ms |

  That is 1.5 KiB per path, and the time grows with the number of paths
  and with the load of the machine: an earlier measurement, while other
  work ran on it, gave 446 ms for 65536 paths.
  With every flow on one destination, the bound of 256 labels keeps a step
  under 1 ms (`TestAdvanceCostAtThePathBound`). The first version compared
  every flow of a destination with every label of it: 2.3 s for 4096 flows
  on one destination.
- **Local RNIC state**: one per RNIC of the host.
- **Candidate labels**: bounded per RNIC by the rate (see above).
- **Requests to resolve a destination**: the engine asks per destination at
  growing intervals, at most once per cool-down for a destination that
  stays silent (12 per hour at the defaults); the service monitor holds at
  most 4096 open requests and serves them in one controller call per two
  seconds (`TestServiceMonitor_RequestResolveCollectsForTwoSeconds`).
- **Metrics**: nine `rpingmesh.agent.path_healing_*` instruments with the
  attributes `source_rdma_device`, `source_tor`, `target_tor` and fixed
  enumerations. No GID, flow label or destination RNIC is an attribute.

## What was considered and rejected

- **Judging windows by arrival time**, like the `PathAggregator`. Rejected:
  losses arrive 30 to 41 s after successes (see above).
- **Deciding when a result arrives whether it counts.** The first version
  did, for withdrawn candidates and for pinglist labels. Rejected after it
  was shown to keep the successes and drop the losses (see the engine's
  rules about paths).
- **A cool-down per flow label only.** Rejected: a consumer that follows a
  steer is a new flow on another label.
- **A cool-down for the whole destination.** It would also stop a
  following consumer from being steered again, but it silences every other
  flow to that destination, among them flows behind another failed path.
  The cool-down goes to the offered labels instead.
- **Letting a steer pass when only a few labels are mixed** (a weaker rule
  2), so that a member with partial loss is advised at the first try.
  Rejected: under 5 % loss on a link all paths share, a label is clean
  over three windows (28 probes) with probability 24 %, so "three of four
  candidates clean" happens in about 4 % of the evaluations, against 0.3 %
  for "all four".
  Partial loss on a member is advised later instead (see Limits).
- **Sending the candidates of a pass back to back.** Rejected: see "The
  probes of a pass are spread".
- **Comparing labels that were probed on different responder queue
  pairs.** Rejected: see "A restart of the peer's agent".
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
- **An alternate can be mildly lossy.** A label is healthy when none of its
  probes in the three windows was lost: about 28 probes for a candidate. A
  path that loses 10 % of its packets passes that with probability 5 %, a
  path that loses 3 % with 43 %. Other labels on the same member usually
  show the loss and block the steer (rule 2), but not always. In a
  simulated fabric in which the flow's member loses 12 %, another member
  8 % and six are clean, 5 of 136 steers named a label on one of the two
  lossy members among their alternates (`TestAlternateOnAMildlyLossyMember`,
  20 flow-hours). The review's simulation of one member with 8 % loss
  found the same share in a larger sample: 111 of 2,083 steers (5.3 %)
  named a label on that member. The counts in the advisory are true
  (`alternates[].probes`, none lost); they are a small sample.
- **Partial loss on a member is advised late, sometimes with `none`
  first.** A label on a member that loses 30 % of its packets is degraded
  in most windows, not in all, so it is often mixed, and rule 2 then holds
  the steer back until a set of windows has no mixed label. Measured with
  one flow and 24 runs per row (`TestPartialLossOnAMember`):

  | ECMP members | Loss on the flow's member | First advisory | Time from the fault to the steer |
  |--------------|---------------------------|----------------|----------------------------------|
  | 2 | 100 % | a steer in 24 | 2 min 15 s |
  | 2 | 30 % | a steer in 21, `none`/`not_path_specific` in 3 | 3 min 7 s on average, 5 min 5 s at worst |
  | 8 | 100 % | a steer in 24 | 2 min 15 s |
  | 8 | 30 % | a steer in 24 | 2 min 15 s |

  Every run got its steer, and no steer named a label on the lossy member.
- **False advice is unlikely, not impossible.** Loss on a link that every
  path to the destination shares cannot be steered around, so every steer
  under it is wrong. `TestLossSharedByAllPathsGivesNoSteer` simulates it,
  with 10 and with 100 flows on the RNIC; run with
  `-pathheal.shared-loss-runs=100` it gave no steer in 100 flow-hours for
  each of these patterns: independent loss of 5 % and of 12 %, 60 ms bursts
  12 % of the time, 200 ms bursts 5 % of the time, and a 120 ms burst every
  second. That bounds the rate below 0.03 wrong steers per flow-hour for
  each pattern (95 % confidence); it does not show it to be zero. Rule 3
  covers the host's own link with a larger sample; nothing equivalent
  exists for the destination's link. The cool-down bounds the rate of such
  advice per connection. All of this is simulated loss, not a real fabric.
- **Advice can concentrate traffic.** When one member fails, every affected
  flow of the host is advised at about the same time. Each flow is offered
  the healthy labels in an order of its own, so consumers that take the
  first one spread over them, but the engine does not know the load of the
  alternate paths, and consumers on different hosts are not coordinated.
- **The cool-down follows labels, not connections.** The engine cannot see
  that a new flow is the connection it just advised; it puts the offered
  labels into the cool-down instead. A consumer that moves to a label that
  was not offered gets no such protection.
- **The handed-on cool-down delays advice that is needed.** When the path a
  flow moved to fails for another reason, its advisory waits for the end of
  the cool-down: it came 5 min 50 s after a fault that began 30 s after the
  move and 3 min 50 s after one that began 2 min 30 s after it, where a
  flow without a cool-down gets it after about 2 min. Another flow of the
  host whose label was only named as an alternate waits too: 4 min 30 s and
  2 min 30 s in the same two cases, where it would get its advisory after
  1 min 10 s (its alternates are measured already). The length of the
  cool-down (`path_healing_cooldown_sec`) bounds the delay.
- **The memory of degraded labels is capped at 32 per destination.** The
  engine leaves a label out of the alternates when it was degraded within
  the cool-down, for as long as it remembers the label. Of the paths that
  nothing probes any more, a destination keeps the 32 that were probed
  last; the others are forgotten when the rings have turned over, about
  160 s after their last probe. A forgotten label that is probed again is
  offered as soon as it was healthy for N windows. Measured: 40 or 64 flows
  to one destination on a member that failed were steered and closed, and
  the steer of a second fault named four of their labels 5 min 0 s after
  the labels' own loss; with 32 or 33 flows, and before the cap existed, it
  was 6 min 0 s. In 100 random two-hour scenarios with reused labels and
  members that fail again and again, no alternate of 13,925 steers had lost
  a probe in the evidence windows (13,990 before the cap: none either). The
  alternates that had a degraded window within the cool-down before the
  evidence were 255 of 48,698 with the cap and 185 of 48,852 before it.
- **A `none` starts no cool-down.** A flow that cannot be steered (its
  destination is down) gets a `none` about every six minutes at the
  default cool-down, for as long
  as it stays degraded: 10.0 per flow and hour with 1 and with 16 such
  flows, 8.2 with 180, and at most 23 messages in one engine step.
  Candidate probing toward such a destination goes on for the whole time,
  one turn after the other, within the candidate rate.
- **Flows with few probes are never judged.** A traced flow gets
  `service_tracing_probe_rate_per_second / flows` probes per second. With
  the defaults (100 probes/s, 5 probes per 10 s window) the limit is 200
  flows per RNIC, and well before it windows start to miss the minimum:
  see the row for 190 destinations under
  [How long an advisory takes](#how-long-an-advisory-takes).
- **A destination whose agent restarted gets no verdict for a while.**
  Until all probes toward it use the new responder, its windows are
  unknown: usually one to two minutes, at most
  `pinglist_update_interval_sec`. A fault on a path to that destination in
  that time is not advised.
- **Requests to resolve a destination repeat when a member loses almost
  every probe.** One request per destination holds for a member that loses
  every probe. A member that loses 99 % to 99.9 % of them cost 529 to 2220
  requests and 340 to 619 controller calls in two hours for 10 and 50
  destinations, where the periodic refresh makes 24 calls. The numbers,
  and the cases without candidate probing and with two ECMP members, are
  under [A restart of the peer's agent](#a-restart-of-the-peers-agent).
- **A peer agent that restarts again and again suppresses the advice for
  its host.** Every restart makes the windows around it unknown. With the
  flow's ECMP member failed for an hour and the peer's agent restarting
  every three minutes, the first steer came 3 min 55 s after the fault
  (2 min 15 s without restarts) and 4 steers came in the hour instead of
  10. With a restart every minute no advisory came in the hour, although
  the fault was real.
- **A destination that the pinglist and service tracing resolve
  differently is not judged at all.** When the two keep different queue
  pair numbers for a destination (a stale record at the controller, two
  agents registered for one GID), every window of the destination is
  unknown for as long as that lasts, also during a real fault: in a
  simulated hour with the flow's ECMP member failed, no advisory came. No
  message and no metric says so. After five minutes the engine counts the
  destination (`DeviceStats.DestinationsUnjudged`) and the agent writes a
  warning, at most once per ten minutes and RNIC
  (`TestDestinationWithoutAVerdictIsCounted`,
  `TestService_DestinationWithoutAVerdictEndToEnd`).
- **Heavy loss blinds the engine for the RNIC.** More than about 100 lost
  probes per second on one RNIC overflow the prober's result queue, and
  the windows of that RNIC are incomplete while it lasts (see the
  completeness check).
- **A label that was degraded in a window without a verdict** (incomplete
  results) is not known to have been degraded and can be offered once it
  was healthy for N windows.
- **A malformed pinglist target disables path healing for its RNIC**: the
  prober skips it after taking a sequence number, so every window has a
  hole. The prober logs the target at error level.
- **Evaluation needs the engine goroutine to run about once per window.**
  If it is starved for longer than the rings hold, the affected windows get
  no verdict. After a shorter stall (30 to 50 s) the probe counts of an
  advisory can be one window short: the slot of its oldest window was
  given to a new window after the verdict was taken and before the counts
  were added up. The review found it in 1 of 2,799 steers; the decision of
  that steer was right.
- **The systemd drop-in was not run under systemd** in this work.
  `systemd-analyze verify` (systemd 255) accepts the unit with it; that the
  directory stays across a restart with `RuntimeDirectoryPreserve=yes` is
  taken from systemd.exec(5).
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
- `probermodel_test.go`, `groundtruth_test.go`, `scenarios_test.go`,
  `bounds_test.go`: a second simulator, written for the review of the
  first version against the exported API only, with the prober's passes,
  rates and stale sweep modelled in milliseconds. It found what the first
  simulation could not. On it: every alternate of every steer compared with
  what the fabric really did to its probes
  (`TestAdvisoriesMatchGroundTruth`: 60 random scenarios, 135 steers, no
  alternate with a lost probe, no wrong count); a consumer that follows
  every steer; flows advised together; a two-member fabric; partial loss; a
  mildly lossy member; loss that every path shares, in five patterns; a
  restart of the peer's agent in 252 timings; the delay for 1, 25, 100 and
  190 destinations; the cost and the behaviour at the path bounds; a
  destination that is down for three hours, and a new fault after twenty
  destinations were down for 1 h 45 min; the requests to resolve for 1 to
  150 destinations behind a failed member.
- `rules_test.go`, `responder_test.go`: single rules with results fed by
  hand: the verdict of a window case by case, the runs of windows, rule 3,
  a result missing between two windows, the sequence wrap within a window,
  the budget of 128 advisories and their numbering, the order of the
  alternates, the comparable responder, the requests to resolve case by
  case, what keeps a path in the table and what drops it, and the count of
  destinations without a verdict.
- `event_test.go`, `fuzz_test.go`: golden bytes of every message type
  (`testdata/*.json`), field names, the limits, every string field cleaned
  and cut, the truncation mark, a message of an agent without the mark, the
  examples and limits of `docs/path-healing.md` against the package, and
  two fuzz targets (`FuzzDecode`, `FuzzEncodeAdvisory`).
- `publisher_test.go`, `service_test.go`, `example_consumer_test.go`: a real
  consumer on the real socket: stalled, slow, absent, disconnecting,
  writing and several consumers; permissions, the directories above the
  socket, symbolic links and existing paths; the spacing of accepts and the
  limit of the connection log; the warnings about incomplete windows and
  about destinations without a verdict; an end-to-end run; the documented
  Python example and `socat` command.
- `internal/agent`: the candidate pass and its spread
  (`prober_healing_test.go`), the wiring (`path_healing_test.go`: disabled
  changes nothing, path healing follows the tracer, runs from creation and
  ends with `Agent.Stop`, every key reaches the engine and the prober), and
  the requests to resolve in the service monitor
  (`service_monitor_test.go`).
- `internal/config`, `internal/telemetry`: keys from file, environment and
  flags, ranges, instruments and their attributes.

The numbers this document quotes from simulations are the output of the
named tests in a plain `go test -v ./internal/agent/pathheal/`. With
`-short`, and under the race detector (`make test-race`, which CI runs),
the same tests run fewer scenarios: the simulations are single-goroutine
code and take several times as long under the detector.

## Follow-ups

- Validate on RDMA hardware: path equivalence of candidate probes, a
  consumer that reconnects, a consumer that uses
  `mlx5dv_modify_qp_udp_sport`.
- A shorter ACK wait for service and candidate probes, to cut the latency.
- Track the cluster-monitoring labels of a destination only when their
  rate can give a verdict: at the defaults they cost 64 paths per
  destination that awaits a decision and give no evidence.
- Do not start the interval of the requests to resolve anew for a single
  answered probe of a flow, so that a member that loses almost every probe
  costs as little as one that loses every probe.
- A reference consumer for one real transport (an NCCL net plugin).
- Let the tracer learn a DEVX port change, so the agent follows a moved
  queue pair.
