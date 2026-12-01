# Analyzer Phase 2: Topology-Aware Fault Localization

Status: implemented and opt-in (`analyzer_localization_enabled`, issue #145).
It is validated against a simulated fabric only; no run on real hardware has
been made. [Limitations](#limitations) lists what it cannot tell apart and
[Not implemented](#not-implemented) what is left out.

This document replaces an earlier draft that proposed a ToR-level
heuristic. [Differences from the earlier draft](#differences-from-the-earlier-draft)
records what changed and why.

Note: the Phase 1 window ring (`windowBucket`) was removed from the analyzer
because nothing read it. `analyzer_window_retention` is still accepted but has
no effect. Where this document mentions the ring, it describes the analyzer
before that change.

## Goals

- Turn correlated path degradation into **fault localization**: name the
  component the degraded paths share. The classes are those of issue #145:
  a single RNIC or host, one ToR's uplinks (a lossy ECMP member), and a spine
  or rail-wide degradation.
- Find **gray failures**. One of *m* uplinks that drops 1–5% of its packets
  adds a fraction of a percent to each path through it. That is far below
  the 2% per-path loss SLO of Phase 1, so no single path ever reports it.
- **Never accuse the wrong component.** Silence and "cannot tell" are
  acceptable answers; a confident wrong answer is not. In particular, a
  `localized` finding must not be possible when an ordinary event of
  operations explains the evidence: an agent restart or upgrade, a ToR that
  runs on fewer uplinks, a deployment of one ToR, clocks that differ by a
  few seconds, one burst, one report from a client that is not the agent it
  claims to be.
- Change nothing for deployments that do not enable it: no new metric, no
  new work in `Ingest`, the same Phase 1 results.

## Non-Goals

- No new probing mechanism and no change to the wire format, the gRPC API,
  the registry schema or the agents.
- No identification of *which* ECMP member is faulty. The controller does
  not know a switch's ECMP hash; see [What a flow label can tell](#what-a-flow-label-can-tell).
- No alerting pipeline, no history. Findings are logs and gauges over the
  current evidence.

## What the controller knows

Checked against the code, because the inference can only be as good as its
inputs.

- **A `PathSummary` is one (source RNIC, target RNIC, pinglist type) per
  window.** It carries both GIDs, both ToR IDs, `probe_total`,
  `probe_failed`, and the RTT `min`/`max`/`p50`/`p99` of the window
  (`proto/controller_agent/controller_agent.proto`, fields 1–16). The agent
  ID is on the report envelope.
- **It carries no flow label.** `probe.PathAggregator` keys on the GID pair
  and the pinglist type; the flow labels a target is probed with (Eq. (1),
  64 with the default `ecmp_max_flow_labels`) are collapsed into one
  summary.
- **It carries no traffic class.** `traffic_class` is one setting per agent
  and is not reported.
- **It carries no rail.** The registry stores a plane per RNIC, but a summary
  does not, and the analyzer does not read the registry.
- **Probe counts are small.** At the shipped rates a ToR-mesh path gets 2
  probes/s and an inter-ToR path 1 probe/s: 60 and 30 probes per 30 s window.
  An inter-ToR path therefore sends less than one probe per flow label and
  window.
- **Each RNIC probes few other ToRs.** An inter-ToR pinglist samples
  `inter_tor_sample_size` (5) ToRs of the RNIC's plane, one RNIC each, and is
  refreshed every `pinglist_update_interval_sec` (300 s).
- **Nothing above the ToR is known.** A ToR ID comes from the agent
  (`tor_id`, `device_tor_ids`, or LLDP on the host, which sees the leaf
  only). There is no switch table, no link table, and no way for an agent to
  discover a spine. `scripts/topology/` derives ToR IDs and, for
  rail-optimized fabrics, rails; it does not know spines either.
- **Windows are shared.** Agents align windows to multiples of the window
  length on their wall clocks, so the summaries of one real window carry the
  same `window_start_unix_ns`. An agent reports a window up to one window
  length after it ends.
- **A lost probe is reported late.** A probe that gets no ACK counts as
  lost when the agent's sweep (every 10 s) finds it older than the ACK
  timeout (30 s), and it is counted in the window of that moment, not of
  the moment it was sent. Loss therefore shows 30 to 40 s late, and a burst
  of a few seconds can land on either side of a window boundary.
- **An agent restart looks like loss to every prober.** A restarted agent's
  responder has a new queue pair number. The agents that probe it keep
  sending to the old one until they refresh their pinglist: after three
  timeouts in a row to that target, at most once per 30 s. Until then every
  probe to that host is lost, on all paths to it. The summary carries the
  queue pair number the prober used (`target_qpn`), but one summary mixes
  the probes of a window whatever number they were sent to. The controller
  does see the restart: the agent registers its RNICs with new queue pair
  numbers.
- **Registration and reports are unauthenticated** unless the deployment
  uses mTLS. `agent_id`, the RNICs and their ToR IDs are what the caller
  states. The registry refuses to hand an RNIC that one agent holds to
  another.

## What can be told apart

A fault is visible only through the set of paths it degrades. With the
inputs above:

| Fault | Paths it degrades | Reported as | Needs |
|-------|-------------------|-------------|-------|
| One RNIC, its cable or switch port | every path that starts or ends at the RNIC | `rnic` | ToR IDs |
| A host (all of its RNICs), or a host or agent that does not answer | every path of any of its RNICs | `host` | at least two of its RNICs observed, and reports from its agent in the last 15 minutes |
| A ToR switch | every path that starts or ends under it, also those that stay under it | `tor` | ToR IDs |
| One or all uplinks of a ToR | every path between it and another ToR, not those that stay under it | `tor_uplink` | ToR IDs |
| One or all spines of a spine group | every path between two ToRs that touches the group | `spine_group` | topology file with `spine_group` |
| The tier above a rail's spine groups (or above its ToRs, when it has no spine groups) | every path that crosses that tier | `rail` | topology file with `rail` |

What cannot be told apart, by construction:

- **A member of an ECMP stage from the stage.** One lossy uplink of four and
  four uplinks each a quarter as lossy degrade the same paths by the same
  amount. The finding names the stage (`tor_uplink`, `spine_group`, `rail`)
  and its excess loss per probe; it never names a link or a spine.
- **Components with the same observed paths.** A ToR with one observed RNIC
  (RNIC, ToR and uplinks are the same paths), a ToR whose agents do not
  report (ToR and uplinks), a spine group with two ToRs (both uplink sets and
  the group). They are reported together as `ambiguous`, each with its share
  of the confidence.
- **A component from "everything".** One ToR that is the whole deployment,
  one spine group that is the whole fabric above the ToRs: loss on all of
  its paths is as well a baseline set too low. It is reported as
  `not_localizable`.
- **A host that is down from an agent that is stopped.** Neither answers,
  neither reports. It is reported as `host` (or `rnic`), marked `silent`.
- **A ToR's uplinks from a spine seen through fewer uplinks.** A ToR with
  fewer uplinks than its siblings loses more than they do when a spine
  drops packets. The uplink count is not known, so a ToR's uplinks are not
  named on their own while the spine group is degraded too.
- **A network fault from a responder that does not answer, when the host
  sends nothing.** With the host's own probes the direction tells them
  apart ([Loss in one direction](#loss-in-one-direction)); without them
  nothing does.
- **A fault above the ToRs from its ToRs, without topology facts.** The
  degraded ToRs are reported as members of the `fabric`, as
  `not_localizable`.
- **A tier the topology file leaves out.** With rails but no spine groups in
  the file, a fault in one pod's spines is reported on the rail.

## Design

### Overview

```
RegisterAgent ─► which RNICs have a new responder queue pair, and since when
                                │
ReportProbeAnalysis ─► Analyzer.Ingest ─► Phase 1 (unchanged)
                                │
                                └► is the source RNIC registered to the reporter?
                                   evidence store: per window and path
                                   (probes, lost, RTT probes, p99 over threshold)
                                                │  every 5 s, if the span changed
                                                ▼
              closed windows (the last analyzer_localization_windows)
                                                │  copy under the lock
                                                ▼
        pool per path, without the probes to responders that just changed
                                                │
                                                ▼
        join topology facts ─► leave out the paths to RNICs that do not answer
                                                │
                                                ▼
                                   tomography (loss, then RTT)
                                                │
                                                ▼
                 findings ─► logs on change, gauges while they last
```

Files, all in `internal/controller/analyzer/`: `topology.go` (the topology
file), `evidence.go` (the store), `direction.go` (RNICs that do not
answer), `tomography.go` (the inference, a pure function), `findings.go`
(what is reported, and the folding of siblings), `localizer.go` (windows,
lifecycle, logs), `metrics.go` (the instruments). The record of
registrations is in `internal/controller/service.go`.

### Topology facts

The file named by `analyzer_localization_topology_file` states, per ToR, the
two facts the summaries lack:

```yaml
version: 1
tors:
  leaf-a1-r0: {rail: rail0, spine_group: pod-a-r0}
  leaf-a1-r1: {rail: rail1}
```

- `spine_group`: the set of spines the ToR's uplinks connect to. Two ToRs of
  one group are joined by exactly one of its spines.
- `rail`: the set of ToRs that reach each other through one upper tier.
- Both are optional per ToR. A ToR that is not listed, or listed without
  either, has no stated tier above it.

Decisions:

- **Operator-supplied, because nothing else knows it.** LLDP on the host
  names the leaf only (and was not usable on the fabrics of
  [`multi-rail-tor-mapping.md`](multi-rail-tor-mapping.md)); agents see no
  spine. The registry's `plane_id` is close to a rail but is an agent setting
  meant for pinglists, is empty on fully connected fabrics, and says nothing
  about spine groups. Reading it would also tie the analyzer to the database.
  `scripts/topology/build_device_tor_map.py --format topology` writes the
  ToRs and rails of a rail-optimized fabric from collected RNIC facts, with
  the same ToR IDs as `device_tor_ids`; spine groups are added by hand.
- **Membership, not adjacency.** The file does not list spines, links or
  ECMP widths. The model only needs to know which paths cross which tier,
  and a list of switches would suggest that a spine can be named.
- **Strict.** Unknown keys, an unknown `version`, a ToR listed twice and a
  spine group whose ToRs state different rails are errors, and the controller
  does not start. A typo that silently dropped a fact would make the
  localizer name the wrong tier. Names are text: `rail: 0` is the rail "0".
- **Bounded and linear.** At most 8 MiB and 100 000 ToRs, names of at most
  255 bytes without control characters. The document is walked as a YAML node
  tree: decoding into a Go map makes the YAML library compare every pair of
  keys for duplicates, which took 56 s for 100 000 ToRs.
- **Read once at startup**, like the TLS files and the bearer token.
  Re-cabling needs a controller restart.
- **An invalid file stops the controller at startup.** The alternative is
  to start without localization, or with no facts, and log an error. It was
  rejected for these reasons:
  - The file is read at startup only, so the failure happens when the
    operator deploys the change and can see it, not later.
  - Every other invalid setting stops the controller as well
    (`ControllerConfig.Validate`), including
    `analyzer_localization_enabled` without `analyzer_enabled`. A
    controller that starts despite a setting it could not honour teaches
    operators to read the log after every restart.
  - Running without the facts is not harmless: the operator asked for
    spine groups and rails, and would get findings that stop at the ToRs
    and read `not_localizable` above them, with nothing in the findings to
    say why.

  The cost is real: until the file is fixed, the controller does not
  register agents or hand out pinglists either. Agents keep probing their
  last pinglist, and new agents wait. A deployment that cannot accept that
  should check the file before the restart. The parser has no I/O, so a
  check is a call to `analyzer.LoadTopologyFile`; a command-line switch for
  it is not built (see [Not implemented](#not-implemented)).

### Evidence

`Ingest` hands each summary of the cluster network to the evidence store
after Phase 1 has processed it. The store keeps, per window and path, four
values: probes, lost probes, the probes that returned an RTT, and whether
the window's p99 exceeded `analyzer_slo_network_rtt_p99_ns`.

- **Its own store.** Localization needs every path of a window and 16 bytes
  of each. Phase 1 keeps no windows: it evaluates each summary as it arrives.
  The ring of whole `PathSummary` messages that Phase 1 had (a cap of 8192
  per window, sized for SLO detection, read by nothing) was removed.
- **Left out:** summaries of traced service flows (they are sampled along
  application flows and the paper evaluates them per path), summaries with an
  `unspecified` ToR or without a GID (they cannot be attributed), and windows
  without probes.
- **Refused:** summaries that no agent sends, or that the reporter may not
  state (see [Who states evidence](#who-states-evidence)). They are counted
  by reason on `rpingmesh.analyzer.localization_refused_summaries_total`.
- **Interned per window.** GIDs and ToR IDs are replaced by indexes into
  per-window tables, so a window is released as a whole and no table grows
  with RNIC churn.
- **The agent of each source RNIC** is remembered for 15 minutes, longer than
  the span: a host that went down stops reporting, and its RNICs must still
  form one `host` component while others probe them (until the registry drops
  them from pinglists after `active_threshold_sec`).

**Closed windows.** A window `[start, start+D)` is closed when the
controller's clock passes `start + 2D + 10 s`: agents collect a window on a
ticker of period `D` that is not aligned to the boundary, so a window arrives
up to `D` after it ends, plus the RPC. Only closed windows are evaluated. A
summary that arrives later still counts in the next evaluation while its
window is in the span.

**Aligned windows.** Agents align their windows to multiples of the window
length, so all agents share the same windows. A summary whose window starts
elsewhere comes from no agent and is refused. Otherwise a few summaries
could open windows between the agents' own, take their places in the store
and put more windows into one span than it is configured to hold.

**Evidence span.** An evaluation pools the closed windows that ended within
the last `analyzer_localization_windows` window lengths (default 4, two
minutes), and never more than that many windows. The span slides by one
window. It is empty when the newest closed window ended more than three
window lengths (and 10 s) ago, so findings do not outlive their evidence
when agents stop reporting.

**One window length.** Agents are meant to share one `analysis_window_sec`.
When they do not (one misconfigured agent, or a new value being rolled out),
windows of different lengths are kept apart, the span is built from the
length that holds the most paths, and windows of other lengths are the first
to be evicted. A minority can therefore neither blur nor push out the
majority's evidence; its own paths are left out, which is logged.

**Evaluation.** A goroutine (`Analyzer.RunLocalization`) checks every 5 s
whether the span changed (other windows, or new summaries in them) and
evaluates only then. It holds the store's lock only while it copies the
span's windows (25 ms for 1.3 million path records); pooling and solving run
on the copy. Findings are a function of the current span and nothing else:
there is no finding state to go stale.

A panic in an evaluation is recovered and logged as an error. The findings
are withdrawn, and the next change of the span is evaluated as usual. Fault
localization is an optional reading of the evidence; a defect in it must not
stop the controller, which also registers agents and hands out pinglists.

### Who states evidence

A path summary says "RNIC *a* sent *n* probes to RNIC *b* and lost *k*". The
controller takes it as evidence only from the agent that holds *a*:

- **The reporter must hold the source RNIC's registration.** The controller
  records which agent registered each RNIC with it
  (`ControllerService.HoldsRNIC`, kept for five minutes after the last
  registration; agents register again every 60 s). A summary whose source
  RNIC is not registered to the report's `agent_id` is refused
  (`reason="foreign"`). It still reaches the per-path SLO detection, which
  is unchanged. The record exists only with fault localization enabled:
  without it `RegisterAgent` keeps nothing in the controller process, as
  before. The record is bounded; see [Bounds](#bounds) for what happens
  when it is full.
- **One agent per source RNIC.** The evidence store keeps an RNIC with the
  agent that reports it, and refuses another reporter for that RNIC until
  the agent has been silent for 15 minutes. This holds when the analyzer is
  used without the controller's record (as a library, in tests).
- **Plausible counts.** A summary with more probes than its window has
  milliseconds is refused (`reason="implausible"`): no agent sends more
  than one probe per millisecond to a target, and the count is the weight of
  the path in the inference.
- **A share per agent.** One agent holds at most a quarter of a window's
  path cap, and at most 8192 paths, so one reporter cannot fill a window
  before the others report.
- **`agent_id`** is bounded like a registration's (255 bytes, no NUL byte);
  `ReportProbeAnalysis` rejects a report with a longer one.

**This is not authentication.** `agent_id` is what the caller states, and
`RegisterAgent` is as open as `ReportProbeAnalysis`: a client that can reach
the controller's port can register an agent with RNICs under any ToR ID and
then report for it. Such a client can make the localizer name a healthy
component, or hide a fault by reporting clean paths through it. The checks
above stop the cheaper mistakes and abuses: a report that names another
agent's RNICs, counts that outweigh the fleet, a reporter that fills the
windows. Whoever can register is trusted like an agent. Restrict the port
to the agents (`tls_mode: mtls`, network policy).

What such a client can do was tried in the review of this design, through
`RegisterAgent` and `ReportProbeAnalysis` only:

- **Name a healthy ToR with full confidence.** Fake agents that each
  register one fake RNIC under the victim's ToR ID and then report
  ordinary-looking loss on their paths get that ToR reported as `localized`
  with a confidence of 1.00. It worked with 12, 24 and 64 fake agents; with
  4, the result was four `rnic` findings on the fake RNICs. Nothing in the
  evidence tells these reports from real ones: they pass every check above.
- **Lock out the true owner of an RNIC**, as far as the code reads; this
  was not tried against a real registry. A client that registers an RNIC's
  GID under its own `agent_id` before the real agent does holds the RNIC:
  the registry skips the real agent's registration of it while the other
  row is active, the real agent's reports for that RNIC are then refused as
  `foreign`, and the client's reports are taken instead.

**The record is per controller process.** It is this process's memory of
the registrations it served, not a registry query, so a report costs no
database round trip. Two consequences:

- After a controller restart, an agent's summaries are not evidence until
  its next registration (at most 60 s later).
- With several controllers, an agent's registrations and reports must reach
  the same one. Agents keep one connection, so they do, unless a proxy
  balances per call. Behind such a proxy every summary is refused, and the
  localizer reports nothing.

In both cases nothing wrong is reported: no evidence means no findings. The
state is visible. The refused summaries are counted on
`rpingmesh.analyzer.localization_refused_summaries_total{reason="foreign"}`,
and the controller logs a warning, at most once a minute, that says how many
summaries were refused and whether any were accepted.

### Responders that do not answer

A probe that fails says "the network lost it" only if the target was there
to answer. Two rules keep the probes to a responder that is not there out
of the evidence. The first uses what the controller is told, the second
what the probes themselves show.

**An agent restart looks like loss to every prober.** The restarted
responder has a new queue pair number, and every agent that probes the RNIC
keeps sending to the old one until it refreshes its pinglist (after three
timeouts in a row to that target, at most once per 30 s, and only once the
restarted agent has registered again). The lost probes are reported 30 to
40 s after they were sent (the agents' ACK timeout and sweep), for 30 s to
more than a minute, **on every path to that host**. A rack whose agents are
restarted one after the other loses the probes on all paths into the rack
and under its ToR, which is what a failing ToR looks like.

#### Responders that changed

The controller is told about a restart: the agent registers its RNICs with
new queue pair numbers. `RegisterAgent` compares each RNIC's queue pair
with the one this controller process last saw registered for it, and tells
the analyzer which RNICs changed, when, and when the agent last registered
the old queue pair (`Analyzer.ResponderChanged`). The probes **to** those
RNICs are then left out of every window between that last registration and
150 s after the new one. They are neither trials nor events, for loss and
for RTT.

- **From the last registration with the old queue pair:** the agent stopped
  at some time after it (heartbeats are 60 s apart), and the probes sent to
  it since then may have met nobody.
- **150 s after the new one:** the probers refresh within about 70 s (three
  timeouts at 30 to 40 s, at most one refresh per 30 s), the last probe
  sent to the old queue pair is reported 40 s later, and the rest is room
  for clocks that differ.
- **Per window, not per span.** The windows before and after count as
  usual, so a real fault at the RNIC or its ToR stays visible, and is
  reported again once three clean windows show it.
- **An RNIC without a record counts as changed** since five minutes ago.
  After a controller restart nothing tells whether an agent restarted while
  the controller was down. The cost: evidence for the paths to an RNIC
  starts 150 s after its agent's first registration with this process.
- **This is exact, also during a real fault.** When a rack's agents restart
  while one uplink of its ToR drops packets, the rack's own probes carry the
  real loss, so the direction of the loss (below) tells nothing. Without
  this rule the loss the restart adds under the ToR turned the uplink fault
  into a fault of the ToR as a whole. While the windows are left out, what
  remains are the rack's own probes to other ToRs, on which the ToR and its
  uplinks look the same: the finding is `ambiguous` between the two for a
  few evaluations, then names the fault again.

What it does not cover: a responder that stops answering without a restart,
and agents that register with another controller process (their restarts
are not seen here). For these there is the second rule.

#### Loss in one direction

A probe from *x* to *y* is a round trip: the probe crosses the network from
*x* to *y*, its ACKs cross it back. A probe from *y* to *x* crosses the same
components. A fault in the network (a link, a switch, an RNIC's port or
cable) therefore loses probes in both directions: those sent to an RNIC and
those the RNIC sends.

Loss in one direction has another cause: **the RNIC's responder does not
answer.** After a restart, the probes to the host are lost while the
restarted agent's own probes are delivered. A rack whose agents are
restarted loses the probes on all paths into the rack and under its ToR,
like a failing ToR, except for the direction.

Before the loss solver runs, `markUnanswering` (`direction.go`) therefore
finds the RNICs that lose the probes sent to them while their own probes
are delivered, and the solver leaves the paths **to** them out: they are
neither trials nor events. The paths from them stay. An RNIC is marked when,
in one class of paths (below):

1. the probes to it are lost, with at least 7 nats of evidence above the
   baseline;
2. the loss shows on at least three quarters of the paths to it (of those
   probed often enough to expect three lost probes);
3. its own probes, to RNICs that others reach normally, are clear of that
   loss; and
4. the RNICs whose probes to it are lost are clear of that loss on their
   other probes, to RNICs that others reach normally.

Why each condition:

- **2: a responder that does not answer answers nobody.** A fault that
  some paths cross and others do not loses the probes of some probers and
  spares the rest. With one flow label per path, a faulty spine does that,
  and by chance an RNIC's own few paths can all be spared.
- **3 rules out a fault at or near the RNIC**, which its own probes would
  cross.
- **4 rules out a fault at or near the probers.** Their loss to this RNIC
  is then not about this RNIC.
- **"RNICs that others reach normally."** A probe to an RNIC that does not
  answer says nothing about the prober. So a prober's probes to a target
  count only when the probes of the *other* RNICs to that target are not
  lost. When a rack restarts at once, its RNICs then neither vouch for nor
  against each other, and their probes to the other racks decide. The
  prober's own path is left out of that test on purpose: with it, the test
  would keep exactly the paths that are not lost.
- **"Clear"** means: at most a quarter of the loss, on enough probes that
  the full loss would have left 7 nats more than is there. With too few
  probes there is no verdict, and the RNIC is not marked.

**Classes of paths.** The comparison is made between probes that cross the
same tiers: paths under one ToR; paths between two ToRs that share the tier
above them, or whose tiers the facts do not state; paths between two spine
groups, which also cross the rail above the groups. A fault can touch one
class and spare another: a ToR's uplinks carry no path under the ToR, a
core switch none within a spine group. Probes of one class cannot vouch for
paths of another.

An RNIC is marked when the conditions hold in at least one class. Its
responder then does not answer, whatever the probes are sent through, so
all paths to it are left out, also those of a class in which the network
loses probes as well (an agent restart during an uplink fault): that loss
still shows on the RNIC's own probes and on its neighbours.

**An RNIC that sends no probes is not marked.** When a host is down, or its
agent is stopped, nothing tells its silence from a fault: the probes to it
fail and it reports nothing. The solver then names the host (or the RNIC),
see [Limitations](#limitations). Nor is any RNIC marked when every agent
restarts at once: no target is left that others reach normally.

**What the rule costs.** It can leave out real evidence, never add any.
With one flow label per path, a faulty spine made 0 to 4 of 96 RNICs look
as if they did not answer (20 simulated fabrics); the spine group was still
found in all of them. Without topology facts, all paths between ToRs are
one class, so loss between distant parts of the fabric that spares nearby
paths can be taken for responders that do not answer, and then goes
unreported.

The number of marked RNICs is logged when it changes.

### Components

For each path, the components it crosses follow from the ToRs of its two
RNICs and the topology facts:

- both RNICs, and their hosts;
- the ToR of each RNIC;
- when the ToRs differ: each ToR's uplinks, and the tier directly above each
  ToR (its spine group, or its rail when it states no spine group);
- the rail above a spine group, when the path leaves the group. That is
  known only when the peer ToR's facts are stated; otherwise the path counts
  neither for nor against the rail;
- `fabric`: every path between two ToRs; `background`: every path.

`fabric` and `background` are catch-alls and are only ever reported as
`not_localizable`. `fabric` takes an excess that all paths between ToRs
share and the facts do not divide. `background` takes an excess on every
path: the baseline is too low for this fabric, or all of it is degraded. The
other components are then judged against the observed background, so a
baseline set too low yields one finding, not one per ToR.

**A component with the paths of a catch-all is the catch-all.** In a
deployment of one ToR every path is that ToR's; in a fabric of one spine
group every path between ToRs is that group's. Loss on all of them is as
well a baseline set too low as a fault of the ToR or the group, and naming
either would be a guess. Such a component does not enter the explanation:
the catch-all takes its place, and the finding is `not_localizable`. A
fault below that level (one RNIC of the single ToR, one ToR of the single
group) is localized as usual.

**What `host` and `rnic` mean.** A `host` or `rnic` finding says that the
paths of that host or RNIC lose probes (or are slow) and nothing broader
does. When the host's agent reports, the loss is in both directions and
the cause is at the host: its RNIC, cable or switch port. When the agent
does not report (`silent` in the finding's log line), all that the data
supports is **"the host or its agent does not answer"**: the host is down
or rebooting, or the agent is stopped or was stopped on purpose. The
localizer cannot tell these apart, and the finding does not claim a
hardware fault.

### Model

A path yields *n* trials and *k* events: probes and lost probes, or windows
with a valid RTT and windows whose p99 exceeded the threshold. Events are
modelled as

```
k ~ Poisson( n × (baseline + Σ excess of the faulty components on the path) )
```

- **Counts, not per-path verdicts.** A path with 1 lost probe of 120 says
  almost nothing alone. Four hundred such paths through one ToR's uplinks
  say a lot. Summing probes and losses over a component's paths is what makes
  a 0.3% loss visible, and a per-path SLO flag would discard it.
- **Poisson** is the small-rate form of independent drops along a path, and
  it makes the excess rates additive. Its one useful property here: a path
  without events enters a component's likelihood only through its trials, so
  the solver works on the paths with events (few in a healthy fabric) and a
  sum of trials per component.
- **An ECMP stage is one component with a diluted rate.** A member that
  drops *f* of its packets among *m* equal-cost members adds about *2f/m* to
  each path through the stage (the probe and its ACK each cross it once),
  because a path's flow labels spread over the members.
- **Assumption: every ToR of a scope spreads its paths over the same
  number of uplinks.** The dilution above is the same for all ToRs of a
  spine group only then. A ToR with fewer uplinks (by design, or because a
  link is down) sends a larger share of its paths through each spine it has
  left: with *m* uplinks per sibling and *n* at the ToR, a spine that drops
  *f* adds *2f/m* to the paths between siblings and *f/n + f/m* to the
  ToR's. The facts do not state uplink counts, and could not state a link
  that went down. [Siblings](#siblings) describes what follows from it.
- **Exoneration is built in.** A component's gain is
  `Σ k·ln(1 + θ/rate) − N·θ` over its paths with events and its *N* trials
  in total. Every probe that crossed the component and was not lost counts
  against it.

**Baseline.** `analyzer_localization_baseline_loss_ratio` (default 0.001) is
the loss of a healthy path. The RTT baseline is fixed: one window over the
threshold per 3000 probes that returned an RTT, which is 1% of the windows
of a path probed 30 times per window (see [RTT signal](#rtt-signal)). A
window over the threshold is already an SLO violation, so a fabric above
that needs a different threshold.

### What a flow label can tell

Issue #145 proposes to group by flow label. This implementation does not,
for two reasons.

1. *The data is not there.* A summary pools the labels of a path. Carrying
   them would need a `PathSummary` field and agent changes.
2. *They would add no power against gray failures.* A label identifies one
   path among several, not which one. The mapping from label to ECMP member
   differs per RNIC pair, so labels cannot be pooled across paths. Within a
   path, an inter-ToR label gets less than one probe per window. To see that
   one label loses 2% takes on the order of 150 probes on that label, i.e.
   about 9600 probes on the path or 2.7 hours at 1 probe/s. The pooled count
   per path already holds what the labels can say at these rates.

Labels would help for a black-holed member (the same labels fail every
time). There the path loss is 1/*m* and the stage is found within two
windows anyway; the labels would add "deterministic per flow" to the finding,
not a different suspect.

### Inference

`tomography.go`, per signal:

1. **Greedy.** Fit every component's maximum-likelihood excess on top of the
   current rates (Newton's method on a concave function) and add the one
   with the largest gain, until none gains the detection threshold (below).
   For one fault with the rest of the fabric at or below the baseline, the
   component that covers exactly the degraded paths has the largest gain: a
   broader one is diluted by clean trials, a narrower one explains fewer
   events.
2. **Refit.** Re-estimate the selected components' rates jointly by
   coordinate ascent until they settle, and drop those that no longer gain
   the threshold. The likelihood is concave in the rates, so this converges
   to the joint maximum.
3. **Split.** For each selected composite component, remove it and let the
   greedy explain its events with up to 8 other components. Keep the
   replacement when its likelihood exceeds the component's by more than the
   prior each extra component costs (the difference is first divided by the
   component's [dispersion](#dispersion): with over-dispersed counts, several
   components always fit better than one). Four lossy RNICs under a ToR whose
   other two RNICs are clean gain more as "the ToR" than any one of them, so
   the greedy alone would accuse the ToR.
4. **Refit** again, then compute confidences.

A component is part of the explanation whenever it gains the threshold, also
when the [evidence rules](#evidence-rules) forbid naming it. One stuck path
explains itself and is not reported. If it were left unexplained, its events
would be put down to a bystander that shares the path.

### Confidence

**Definition.** For a component of the explanation, every component that
shares one of its paths with events is fitted in its place. With the prior
odds `e^-14` for a fault in any one component during one span, and the
likelihood gains *g*, the posterior probability of alternative *c* is

```
confidence(c) = e^(g_c − 14) / (1 + Σ over alternatives e^(g − 14))
```

where the `1` stands for "no fault in this place". The confidence of a
suspect is the probability that it, and not another component or none, is
the cause of these events, given the model and equal priors.

**Several components in its place are an alternative too.** Two weak
faults that share a tier (an uplink of one ToR of a spine group and a core
switch above the group) are explained fairly well by that tier alone. The
split step compares a composite component with the best set of several more
specific ones; when the set is not worth the prior of its extra components,
the component stays, but the set's odds against it are part of its
confidence. A spine group that explains two such faults 10 nats worse than
the two do together is reported with a confidence of 0.98, not of 1. The
set is not listed as a candidate; when it takes so much of the probability
that the candidates do not reach the minimum confidence, there is no
finding.

The catch-alls are alternatives like any other component. Fitted in the
place of a faulty ToR they gain little, because their other paths are clean
and speak against them. They gain as much as the ToR when every path is
degraded alike and the ToR merely holds most of the paths, as a rack does
that is much larger than the others: the finding then lists both.

**Finding.** The alternatives are taken in order of confidence until their
confidences sum to `analyzer_localization_min_confidence` (default 0.95):
the smallest set that holds the cause with that probability.

- one component: `localized`;
- several: `ambiguous`, each listed with its confidence (at most 8);
- all of them together below the minimum: no finding. "No fault" keeps too
  much of the probability.

**Detection threshold.** A component alone reaches the minimum confidence
when its gain is `14 + ln(c/(1−c))`: 16.9 nats at 0.95. A component with *N*
trials and a true excess *θ* over the baseline *ε* gains on average
`N·((ε+θ)·ln(1+θ/ε) − θ)`. With the default baseline and 20 000 probes per
span on a component (a ToR's uplinks with 16 RNICs), an excess of about 0.16%
is found half of the time and 0.25% almost always.

**Prior.** 14 nats is about one in 1.2 million. Under the model a healthy
component at exactly the baseline exceeds the threshold with a probability
of about 3·10⁻⁹ per evaluation, which keeps a fabric of 10⁴ components
evaluated every 30 s below one false finding in ten days at that worst case,
and far below when the fabric loses less than the baseline. All components
have the same prior: nothing in the inputs says that RNICs fail more often
than spines.

**Calibration.** The confidence is a statement under the model. The random
sweep of the tests checks it against the simulated fabric: the findings that
hold no fault must not be more than the findings' own confidences allow (see
[Validation](#validation)).

### Evidence rules

A component is named only when, in addition to the confidence:

| Rule | Reason |
|------|--------|
| its events are on at least 3 distinct RNIC pairs | one pair can fail for reasons of its own (a path pinned to one flow label through a bad link that nothing else of the component uses); both directions of a pair count once |
| a composite component's events touch at least 2 of its members (a ToR's RNICs, a spine group's ToRs), when it has 2 or more observed | a ToR is not accused on one RNIC's evidence |
| what it explains is in at least 2 windows, and no two adjacent windows hold more than 75% of it | one burst is not a fault |
| the configured span is what counts, not the windows present | a controller that has just started does not report on its first windows |

**Persistence.** A burst that straddles a window boundary puts its events
into two adjacent windows. So does a burst inside one window when agents'
clocks differ, or when their timeout sweeps fall on both sides of the
boundary: a lost probe is reported 30 to 40 s after it was sent, in the
window of that moment. Requiring events in two windows is therefore not
enough. A fault is reported once a quarter of its events lie outside the two
busiest adjacent windows. A fault that lasts reaches that in its third
window with events, or in its fourth when the first holds less than two
thirds of a window's events. With 30 s windows that is 120 to 150 s after
the fault began (the first lost probes are reported after 30 to 40 s), plus
the time to close the window (one window length and 10 s): about three
minutes in all. The price of not reporting bursts is one window more than
"two windows confirm it" would cost. With a span of two windows the share
is taken per window; such a span cannot tell a burst across the boundary
from a fault. The rules are off when `analyzer_localization_windows` is 1.

The rule is applied to **what the component itself explains**, which is not
all events on its paths once another component explains part of them. A ToR
that drops packets for a few seconds while a fault above it lasts has
events in every window (the fault's) and an excess of its own in one or two
(the burst's).

- The rule is applied to the events on the component's own paths, those
  that no other component of the explanation covers, when they hold at
  least a quarter of the probes of its paths with events. For the ToR
  above, these are the paths under it.
- A component with too few paths of its own (an RNIC under a degraded ToR)
  is judged on what remains of its events after the share of the components
  that cover its paths, window by window. That share is taken as the same
  in every window, which holds only when those components are steady: each
  must persist on paths of its own. When one does not, the remainder says
  nothing about any single window, and the component is not reported in
  this evaluation.

What remains: a burst longer than about 20 s, or a shorter one with clocks
further apart than the burst is short of 20 s, can reach a third window
with a quarter of its events and be reported until it leaves the span.

There is no minimum of probes per path. The likelihood weighs each path by
its probes, so a path with 30 probes simply counts for less than one with
300.

### Dispersion

The model holds that a component adds the same excess to all of its paths.
Two situations break that:

- a bystander: three paths of a host fail because their other end is a
  faulty RNIC that few others probe, while the host's twenty other paths are
  clean;
- few flow labels per path: with one label, a path crosses the faulty spine
  or it does not, so a group's paths are hit fully or not at all, and a ToR
  whose paths are hit more often than average shows an excess of its own.

Both show as over-dispersion: the Pearson statistic per path of a
component, 1 for Poisson counts. The gain of every alternative for a place is
divided by the larger of the selected component's own dispersion and the
dispersion of the other selected components covering its events (a
quasi-likelihood). More evidence is asked for exactly where the model fits
worse. One divisor per place keeps the alternatives comparable.

### Siblings

The solver explains each degraded member on its own when the model has no
component that covers them together. That happens when the facts are missing
or coarser than the fabric. Findings that point at ToRs (their switches or
uplinks) under one scope, at spine groups under one rail, or at rails are
therefore counted per scope and folded into one `not_localizable` finding on
the scope, which lists the members:

- more than 2 members: three ToRs under one spine group degraded at once
  are far more likely to share an undescribed cause than to have failed
  independently;
- members that no finding names but that show at least 7 nats of evidence
  and an excess of at least a quarter of the named members' count too. A
  fault that siblings share is strongest in one of them by chance;
- any member, when the scope is itself in the explanation with a dispersion
  above 2. The scope's excess is then too uneven for the model, and what is
  left on a member is that unevenness.

**A ToR's uplinks, and a spine group, need more.** A fault in the tier
above can look like them, because of the assumption of even spreading (see
[Model](#model)): under a spine that drops packets, a ToR with fewer
uplinks than its siblings shows more loss than they do, and after the
group's average is explained, the rest looks like a fault of that ToR's own
uplinks. A spine group with fewer links to the cores looks the same one
tier up. So:

- A finding that names a ToR's uplinks, or a spine group, is **not reported
  on its own under a scope that is itself part of the explanation**. It is
  folded into the scope's finding, which lists it as a member. A finding
  that names the ToR as a whole is not folded for this reason: a fault above
  a ToR does not touch the paths under it.
- A ToR's uplinks under a scope that is not part of the explanation are
  reported on their own only when a fault above would have shown on the
  scope's other paths. The fault above is taken to leave half of the ToR's
  excess on those paths, which holds as long as the ToR has a fifth of its
  siblings' uplinks or more. That must amount to at least 21 nats of
  expected evidence (three times a hint). With too few probes on the other
  paths, a weak fault, or no other ToR under the scope, their silence
  proves nothing and the finding is folded. When those paths were probed
  enough and are not clean, one of three things happens: the scope is part
  of the explanation (the rule above), or it explains the evidence about as
  well as the ToR's uplinks and shares the confidence with them (the
  finding is `ambiguous`), or its other ToRs count as hinted siblings.
- Under the `fabric`, for ToRs without stated facts, the tier above is
  unknown: only the other ToRs without facts can share it. Each of them
  must have been probed enough to show the fault, and two such ToRs'
  uplinks at once are folded: two uplink faults cannot be told from one
  fault in an unknown tier above both.

The cost: a real fault in a ToR's uplinks is reported as `not_localizable`
on its scope, with the ToR as the only member, when the scope is degraded
too or its other paths are probed too little. The finding still names the
ToR; it does not claim that the uplinks, and not a spine seen through fewer
uplinks, are the cause.

The confidence of a folded finding is the largest confidence that one of
the folded findings put on its candidates together: the scope holds a fault
at least as surely as its surest member. When the scope is already a finding
of its own, it takes the members and no second finding is made.

Findings on RNICs and hosts are never folded: several hosts of a rack can
fail independently (a maintenance), and each is worth its own finding.

### RTT signal

The same solver runs on a second signal: per path, the probes that returned
an RTT as trials, and the windows whose p99 exceeded
`analyzer_slo_network_rtt_p99_ns` as events. It finds a component that
delays without dropping. It is off when that threshold is 0, like the
Phase 1 RTT check.

**Trials are probes, not windows.** With fewer than 100 probes per window
the agent's p99 is the window's maximum, so a window is over the threshold
as soon as one probe is: the more probes a window holds, the more often
that happens. Counted per window, a ToR-mesh path (60 probes per window at
the default rates) would violate twice as often as an inter-ToR path (30),
and a rack with a larger mesh than the others would look degraded. Per
probe, the rate of a healthy path does not depend on how often it is
probed. With 100 probes or more per window the p99 is no longer the
maximum, and a path is over the threshold less often per probe: the signal
then errs towards silence.

The direction rule does not apply to this signal: a responder that does not
answer produces no RTT.

### Output

**Logs.** One line at `warn` when a finding appears and one at `info` when it
clears; a finding is identified by its signal, state and candidates.
`component=localizer`, snake_case fields like the analyzer's: `kind`,
`state`, `component`, `tor`, `spine_group`, `rail`, `gid`, `agent_id`,
`confidence`, `excess_ratio`, `evidence_nats`, `paths`, `failed_paths`,
`trials`, `events`, `windows`, and `candidates` or `members` where they
apply. The GID of a suspected RNIC and the agent of a suspected RNIC or host
appear here and nowhere else. `silent=true` marks a suspected RNIC or host
that sent no probes in the span: the finding then says that it does not
answer, which a host that is down and an agent that is stopped both do.

Conditions that make findings coarser, or keep evidence out, are logged at
`warn` when they change:

- ToRs that report paths but have no facts in the topology file (the first
  8 IDs and their number);
- paths left out because a window reached
  `analyzer_localization_max_paths_per_window` or its memory budget, or an
  agent its share of a window;
- agents that report windows of another length than most;
- summaries refused as evidence, at most once a minute, with their number
  by reason and whether any summary was accepted. When none was, the line
  says that fault localization has no evidence and reports nothing;
- at `info`: the number of RNICs whose inbound paths are left out because
  they do not answer while their own probes are delivered.

Every evaluation is logged at `debug` with its size and duration.

**Metrics**, on the analyzer's meter, registered only when localization is
enabled:

| Metric | Type | Attributes |
|--------|------|-----------|
| `rpingmesh.analyzer.localization_suspects` | Gauge | `kind`, `state`, `component`, `tor`, `spine_group`, `rail` |
| `rpingmesh.analyzer.localization_suspect_confidence` | Gauge | the same |
| `rpingmesh.analyzer.localization_runs_total` | Counter | none |
| `rpingmesh.analyzer.localization_dropped_paths_total` | Counter | none |
| `rpingmesh.analyzer.localization_refused_summaries_total` | Counter | `reason` |

Cardinality of each attribute:

| Attribute | Values | Bound |
|-----------|--------|-------|
| `kind` | `loss`, `rtt` | 2 |
| `state` | `localized`, `ambiguous`, `not_localizable` | 3 |
| `component` | `rnic`, `host`, `tor`, `tor_uplink`, `spine_group`, `rail`, `fabric`, `background` | 8 |
| `tor` | the ToR of an `rnic`, `tor` or `tor_uplink` suspect | the ToRs that report |
| `spine_group` | the group of a `spine_group` suspect, or of the suspect's ToR | the groups in the topology file |
| `rail` | the rail of a `rail` or `spine_group` suspect, or of the suspect's ToR | the rails in the topology file |
| `reason` | `foreign`, `unrecorded`, `implausible`, `out_of_range`, `unattributable` | 5 |

`spine_group` and `rail` are functions of `tor` on the suspects that carry
one, so they add no series. A suspected RNIC is counted under its ToR, a
suspected host under `component="host"` alone; no GID, host name or agent ID
is ever an attribute. The gauges are observed from the current findings, so
a series ends when its finding clears. At any time a gauge has at most 256
series (2 signals × 16 findings × 8 candidates); over time at most
2 × 3 × (3T + G + R + 3) for T ToRs, G spine groups and R rails.

Two suspects can share an attribute set (two RNICs under one ToR):
`localization_suspects` is their number and
`localization_suspect_confidence` the highest of their confidences.

### Configuration

| Key | Default | |
|-----|---------|-|
| `analyzer_localization_enabled` | `false` | |
| `analyzer_localization_topology_file` | `""` | |
| `analyzer_localization_windows` | `4` | 1 to 64 |
| `analyzer_localization_baseline_loss_ratio` | `0.001` | in (0, 1) |
| `analyzer_localization_min_confidence` | `0.95` | in [0.5, 1) |
| `analyzer_localization_max_paths_per_window` | `200000` | at least 1 |

`analyzer_localization_enabled` needs `analyzer_enabled`: localization reads
the summaries the analyzer ingests. With localization on and the analyzer
off the controller does not start, and the localization settings are
checked whenever localization is on.

**Opt-in**, for three reasons: an upgraded controller must export and log
what it did before; the engine has only been validated in simulation; and it
costs memory and CPU in proportion to the fleet. The other constants (the
prior, the evidence rules, the sibling limits) are not settings. Each would
be a contract, and none has a value an operator could choose without the
measurements that are still missing.

### Bounds

For *P* paths in the span, *F* of them with events, and *C* components
(RNICs + hosts + 2 × ToRs + spine groups + rails + 2):

- **Memory, store:** about 57 bytes per path and retained window for a real
  fabric (measured: 70.9 MiB for four windows of 327 643 paths between
  16 384 RNICs). A window is bounded twice: by
  `analyzer_localization_max_paths_per_window` paths, and by bytes, at 100
  bytes per path of that cap plus 1 MiB (20.1 MiB at the default). The
  store accounts each path, RNIC, ToR and agent of a window with a fixed
  size plus the length of its strings, and adds nothing that would exceed
  the budget; a fabric with four or more paths per RNIC stays within it up
  to the path cap. The bound by bytes is what holds against reports with a
  distinct RNIC, ToR and agent per path and the longest strings the
  controller accepts: such a window stops at 16 161 paths and 21.7 MiB of
  heap (measured), where the path cap alone allowed 186 MiB. One agent
  holds at most a quarter of a window's paths, and at most 8192. Paths
  beyond a bound are dropped and counted. At most `windows + 6` windows are
  retained (10 at the default: at most 220 MiB), and windows that start
  more than one window ahead of the controller's clock, are too old for a
  span or are not aligned are refused. The agent table holds at most
  262 144 RNICs, each with an agent ID of at most 255 bytes.
- **Memory and time, the record of registrations:** with fault localization
  enabled, the controller service keeps one record per registered RNIC:
  the agent ID (at most 255 bytes), the responder queue pair, and the time
  of the registration. It holds at most 262 144 records, about 16 times the
  RNICs of the fabric measured above. A registration reads and writes the
  records of its own RNICs and nothing else, whatever the table holds: a
  whole heartbeat registration at a full table took about 8 µs in a test
  without a database, as it does at an empty table.
  Expired records are not searched for. The records are kept in two
  generations of five minutes; a record that is written again moves to the
  current one, and the older generation is dropped as a whole once all of
  its records have expired. An expired record so leaves the table within
  ten minutes.

  **When the table is full**, an RNIC that is not in it is not recorded.
  The records of the agents in it stay: evicting one for a newcomer would
  let a flood of registrations push out the real agents. For an agent that
  registers while the table is full, this means:
  - its registration and its pinglists are served as always;
  - its summaries are refused as evidence, counted on
    `rpingmesh.analyzer.localization_refused_summaries_total{reason="unrecorded"}`
    and in the localizer's warning. `unrecorded` is given to every summary
    that fails the check of its reporter within five minutes of an RNIC
    that could not be recorded, so it can include summaries that are
    `foreign`;
  - the probes that other agents send to its RNICs are left out of the
    evidence, as for a [responder that changed](#responders-that-changed):
    nothing would tell when its responder changes;
  - the controller logs a warning, at most once a minute, with the number
    of RNICs it could not record.

  The table makes room when records expire: at most ten minutes after the
  registrations that filled it stop. A deployment with more than 262 144
  RNICs under one controller would stay in this state; none of this size
  was considered.
- **Memory, evaluation:** O(P) for the copy and the span, O(C + 14·F) for the
  solver (a path crosses at most 14 components).
- **Time:** O(14·P) to sum each component's trials, then O(F) per fit of a
  component with *F* paths with events. The greedy fits again only the
  components that share a path with the one it selected. One evaluation adds
  at most 48 components to an explanation, searches at most 8 replacements
  per split, refits for at most 30 rounds, and reports at most 16 findings of
  at most 8 candidates per signal.

Benchmarks (`BenchmarkLocalize`, `BenchmarkSnapshot`, `BenchmarkBuildSpan`,
`BenchmarkEvidenceObserve`) on a fabric of 1024 ToRs and 16 384 RNICs with
327 643 paths per window and a span of four windows. They ran on a 4-core
x86-64 machine shared with other builds (load average 16 to 30), where
repeated runs differ by a factor of two to three; the table gives the
fastest of three:

| Step | Time |
|------|------|
| Ingest of one summary (the localizer's share) | 0.5 µs |
| Copy of the span under the lock | 25 ms |
| Pooling the span | 220 ms |
| Solving, healthy fabric | 16 ms |
| Solving, one lossy spine | 29 ms |
| Solving, 32 RNICs, 8 ToR uplinks and 2 spine groups at once | 115 ms |
| Solving, every path lossy (the worst case for the solver) | 0.7 s, 74 MB |

## Validation

`fabricsim_test.go` simulates a rail-optimized Clos fabric: rails of spine
groups of ToRs, hosts with one RNIC per rail, ToR-mesh and inter-ToR
pinglists as the controller builds them, 64 flow labels per path, and an
ECMP hash per (path, direction, label) that the localizer is not told.
Faults are injected into physical elements: one RNIC, one host, one ToR, one
ToR-to-spine link, one spine, one core switch, each with a drop probability
or a delay. Every probe and its ACK are drawn separately, so counts carry
binomial noise. The summaries go through `Analyzer.Ingest`, windows close on
an injected clock, and the findings are compared with the injected faults.
All runs are seeded.

The first version of the simulator reported every probe in the window in
which it was sent, gave every ToR the same uplinks, and never restarted an
agent. A review found a healthy component named with full confidence in
each of the situations that this left out. The simulator now also models:

- **the agents over time** (`fabrictime_test.go`): a lost probe is reported
  when the agent's sweep finds it older than the ACK timeout; an agent that
  restarts answers on a new queue pair, its probers lose their probes until
  they refresh their pinglists, and it registers with the controller when
  it is back (or does not, as when it registers elsewhere); each agent
  stamps its windows with its own clock; bursts are given in seconds;
- **ToRs with fewer uplinks** than their siblings;
- **fabrics of one ToR and of one spine group.**

`localization_sim_test.go` covers:

- each fault class, loss and RTT, down to a 1% loss on one of four uplinks;
- a healthy fabric: 20 seeds × 9 spans at a background loss of 10%, 50% and
  100% of the baseline, with no finding;
- a whole fabric at 1.5, 2 and 5 times the baseline: only the
  `background`, as `not_localizable`;
- no topology file and a file with rails only;
- two faults at once; four lossy RNICs under one ToR;
- a host that goes down and stops reporting, with and without an earlier
  report from its agent;
- components that cannot be told apart, with their confidences (1/3 each,
  1/2 each);
- one burst, one stuck path, the lifecycle of a fault over time (reported
  in its third window);
- one flow label per path.

`localization_ops_test.go` puts the localizer through ordinary operations,
none of which may be reported as a fault of a healthy component:

- one agent restart at several phases of a window, stopped for 1, 20 and 60 s,
  on hosts with one and two RNICs, seen and not seen by the controller:
  no finding;
- the agents of a rack restarting at once, 2 s and 10 s apart, seen and not
  seen: no finding;
- the same while an uplink of the rack's ToR, or the ToR, drops packets:
  the fault and nothing else, `ambiguous` between the ToR and its uplinks
  while the probes to the rack are left out;
- every agent of the fabric restarting within a minute: nothing, or the
  `background` as not localizable;
- a host down for five minutes: that host (or RNIC) and nothing else, gone
  once it is back; a rack of such hosts: its ToR is not `localized`;
- a ToR down for three minutes with its agents reporting: that ToR;
- a controller restart with and without a fault; a host that joins;
- one burst of 2 to 20 s on a ToR at several phases of a window, with clocks
  that agree and with half of the agents 15 s behind: no finding;
- a ToR with one, two or three of four uplinks under a spine that loses 1%
  to 100%: the spine group, never the ToR's uplinks;
- one ToR, and one spine group, with loss on all paths: not localizable.

`rules_test.go` pins the decision rules one by one, on evidence built by
hand so that one rule decides the result. They were checked by changing
each constant and each condition of the rules in turn (73 changes: the
evidence rules, the prior and thresholds, the dispersion discounts, the
sibling limits, each condition of the two rules for responders that do not
answer, the bounds and checks of the evidence store). Every change fails at
least one test, except two that change nothing by construction: naming a
component that fails the breadth rules is prevented in two places, and
removing one of them alone has no effect (removing both fails); and the cut
of the span to its configured number of windows cannot apply once unaligned
windows are refused (accepting them and removing the cut fails). One rule
is pinned by a simulated scenario and not by counts built by hand: the
dispersion discount of the split, for which three hand-built cases did not
make it decide (`TestLocalization_UnevenSpineLossIsNotSplit`).

**Random sweep** (`TestLocalization_RandomFaultsAreNeverMisattributed`): 19
variants, each with random faults of a loss between 0.5% and 50%. Twelve
vary the fabric and the facts (full facts, rails only, no file, 30% and 70%
of the agents silent, two and three faults at once, a small fabric with 4
flow labels, one flow label, one spine group, three small spine groups,
background loss at the baseline). Seven put an operational condition on top
of the fault: one ToR in all, one ToR with half its uplinks, the agents'
timing, clocks up to 10 s apart, three agents restarting, a rack restarting
host by host, one burst on a ToR. It requires that:

- no finding with a confidence of 0.999 or more points at components
  without a fault;
- the findings that do are no more than the findings themselves allow for.
  A finding with a confidence of 0.97 claims to be wrong 3 times in 100; the
  claims are summed, and the misses may exceed the sum by three standard
  deviations at most;
- every `not_localizable` finding names a scope that holds a fault;
- each variant localizes at least a stated share of its faults, so that
  silence cannot pass for accuracy.

The default run is a smoke test, sized so that the package's tests stay
short: 40 scenarios per variant, and 10 for the five variants on the
agents' timing, which cost several times as much per scenario (5 and 1 with
the race detector, which is how `make check` and the CI run them). The
floor on the localized share is checked for variants with 40 scenarios or
more. The tests of operational events are sized the same way: a restart or
a burst is placed every 6 s of a window by default, at one phase per case
with the race detector, and every 3 s when `RPINGMESH_SIM_SCENARIOS` is
set. What protects the rules on every run are the hand-built tests of
`rules_test.go`, which are not reduced.

Larger runs, 400 scenarios per variant
(`RPINGMESH_SIM_SCENARIOS=400 RPINGMESH_SIM_SEED=<n>`), with the seeds 99,
2026, 31337, 424242 and 600613: 38 000 scenarios. "Before" is the solver of
the first version on the same simulator and seeds; "after" is this one.

| | Scenarios | Faults | Named by a `localized` finding | `ambiguous` | `not_localizable` | Findings that hold no fault | Misses the confidences claimed |
|-|-|-|-|-|-|-|-|
| The 12 fabric variants, before | 24 000 | 30 000 | 27 075 (90.2%) | 228 | 636 | 3 | 8.9 |
| The 12 fabric variants, after | 24 000 | 30 000 | 26 323 (87.7%) | 217 | 1 148 | 2 | 7.5 |
| The 7 operational variants, before | 14 000 | 14 000 | 11 703 (83.6%) | 44 | 48 | 7 295 | 5.0 |
| The 7 operational variants, after | 14 000 | 14 000 | 12 036 (86.0%) | 72 | 442 | 2 | 2.0 |

No finding of the solver after the rework that holds no fault had a
confidence of 0.999 or more. The four that remain claim 0.971 to 0.984: a
rail named for a fault below it next to a ToR with half its uplinks
(twice), a spine group named for a core switch above it (the miss the first
version already had), and a spine group named for two weak faults under and
above it. The findings claimed 9.5 misses.

By variant, on the five seeds:

| Variant | Localized before | after | Findings that hold no fault, before | after |
|-|-|-|-|-|
| full facts | 97.7% | 96.8% | 0 | 0 |
| rails only | 93.2% | 92.5% | 0 | 0 |
| no topology file | 66.5% | 64.5% | 0 | 0 |
| 30% of the agents silent | 96.0% | 95.2% | 0 | 0 |
| 70% of the agents silent | 78.8% | 77.8% | 0 | 0 |
| two faults at once | 95.8% | 94.3% | 1 | 0 |
| three faults at once | 94.2% | 91.3% | 1 | 1 |
| 2 hosts per ToR, 2 inter-ToR targets, 4 flow labels | 80.2% | 79.1% | 0 | 0 |
| one flow label | 95.0% | 94.8% | 0 | 0 |
| one rail, one spine group, 8 ToRs | 79.0% | 64.2% | 0 | 0 |
| 3 spine groups of 2 ToRs, 3 hosts | 93.8% | 90.2% | 0 | 0 |
| background loss at the baseline | 99.3% | 98.3% | 1 | 1 |
| one ToR, 16 hosts | 47.5% | 30.7% | 0 | 0 |
| one ToR with half its uplinks | 96.4% | 95.3% | 32 | 2 |
| agents' timing | 98.3% | 97.5% | 0 | 0 |
| agents' timing, clocks up to 10 s apart | 97.8% | 97.2% | 0 | 0 |
| agents' timing, three agents restart | 77.6% | 95.5% | 3 638 | 0 |
| agents' timing, a rack restarts host by host | 73.5% | 92.0% | 3 058 | 0 |
| agents' timing, one burst on a ToR | 93.9% | 93.5% | 567 | 0 |

**What the rework cost.** On the twelve fabric variants the share of faults
named by a `localized` finding fell from 90.2% to 87.7%. Most of that is
deliberate: faults that the first version localized and that this one
reports as `not_localizable` (1 148 against 636), with the faulty component
as the scope or as its only member.

- With one spine group (79.0% to 64.2%) and with one ToR (47.5% to 30.7%),
  a fault of the group's spines, or of the single ToR, is now "all paths":
  it cannot be told from a baseline set too low.
- A weak fault in a ToR's uplinks is folded into its spine group when the
  group's other paths were probed too little to rule out a fault above, or
  when the group is degraded as well (three small spine groups: 93.8% to
  90.2%, with 71 `not_localizable` findings where there were none; three
  faults at once: 94.2% to 91.3%, with 38 where there were 3).
- The other variants lost about one point each. The causes were not
  separated.

**How far the seeds are independent.** The solver was developed against
this simulator. The seeds 99, 2026 and 31337 were run while the first
version's last rules were written, and 424242 once after it. In this
rework, 600613 was run for the first time on a nearly final solver and
found two things: a rack restart during a fault reported as another fault,
and a spine group named with full confidence for two weak faults. Both
were fixed (the registration rule, the share of several components in the
confidence), so that seed is no longer independent either. The final
solver was then run once on a seed that had never been used, 777001: 7600
scenarios and 8800 faults over the 19 variants, 87.2% of the faults
localized, no finding that holds no fault, 2.0 misses claimed. A simulator
also shares its author's assumptions: independent drops per packet, uniform
ECMP hashing, and only the operational events listed above.

`tomography_test.go` checks the fit against its closed form, the components
of a path for every combination of facts, each evidence rule, and that the
result does not depend on the order of arrival. `FuzzLocalize` and
`FuzzLocalizerIngest` run the solver and the ingest path on arbitrary
evidence and reports, for every span from 1 to 64 windows, with unaligned
windows and responders that change at arbitrary times; `FuzzParseTopology`
the parser.

## Limitations

- **Simulation only.** Nothing here has run against a real fabric. The
  defaults (baseline, prior, sibling limits) are reasoned, not measured.
- **ToR IDs are required.** RNICs without a ToR (`unspecified`) are left
  out; a fleet without ToR IDs yields no findings.
- **One controller must see an agent's registrations and reports.**
  Evidence is in memory and not shared, and it is taken only from agents
  whose registration this controller process served (see
  [Who states evidence](#who-states-evidence)). With several controllers
  each sees a part and finds less, and each takes the agents of the others
  for hosts that never report: it is not told when they restart, and the
  direction of the loss tells nothing about a host that sends no probes
  here. A restart of such an agent that keeps probers on the old queue pair
  for three windows can then be reported as a host that does not answer.
  Behind a proxy that balances per call, every summary is refused and
  nothing is reported; the refusals are counted and logged. A controller
  restart loses the evidence: summaries count again after each agent's next
  registration (at most 60 s), the probes to an RNIC 150 s after that, and
  findings need three windows again.
- **No authentication.** A client that can reach the controller's port can
  register an agent and report for it, and with that make the localizer
  name a healthy component or hide a fault. The checks on who states
  evidence stop mistakes and cheap abuses, not a client that registers.
- **Clocks and windows.** Agents must agree on the window: the same
  `analysis_window_sec`, and clocks within a few seconds of each other and
  of the controller. A burst is not reported as long as its length plus the
  clock difference stays under about 20 s; clocks further apart shorten the
  bursts that are filtered. Windows more than one window ahead of the
  controller's clock are refused, and the paths of agents with another
  window length than most are left out.
- **Facts are trusted.** A ToR placed in the wrong spine group yields wrong
  findings. A tier that the file leaves out is reported on the tier above
  it, or, for a weak fault, can show as a single member of that tier.
- **Even uplinks are assumed.** The model takes the ToRs of a scope to
  spread their paths over the same number of uplinks. Because that cannot
  be checked, a ToR's uplinks are not reported on their own while the scope
  above is degraded, or when the scope's other paths carry too little
  evidence: the finding is `not_localizable` on the scope with the ToR as a
  member, also when the fault really is in that ToR's uplinks. A ToR with
  less than a fifth of its siblings' uplinks, under a weak fault of a spine
  that leaves the rest of the group below the detection threshold, can
  still be named for its uplinks. The same holds one tier up for a spine
  group with fewer links to the cores.
- **A host or an agent that does not answer.** A host that is down, or
  whose agent is stopped (also on purpose), neither answers probes nor
  reports. When that lasts longer than the evidence span, it is reported as
  `host` (or `rnic` on a host with one RNIC) with `silent=true`, until it
  answers again or the registry stops handing it out as a target
  (`active_threshold_sec`, then the agents' next pinglist). The finding
  means "does not answer", not "hardware fault". It clears as soon as the
  agent registers again: the probes sent to it since its last registration
  are then left out. An agent restart is not reported: the registration
  comes before three windows of loss have closed.
- **Planned work looks like a fault.** A ToR that is rebooted is reported
  as `tor` while it is down. A rack whose hosts are all down (a
  maintenance, or a rack that loses power) leaves nothing under the ToR
  that reports, so the ToR and its uplinks explain the same evidence: one
  `ambiguous` finding per rail that lists both, not one finding per host.
  That finding has no `silent` mark, although no host of the rack reports:
  the mark is set on a suspected RNIC or host, and this finding names
  neither. Nothing in it says that the cause may be the hosts and not the
  switch.
  When every agent of the fleet restarts within a minute and this
  controller is not told (the agents register with another controller
  process), no RNIC is left whose probes show that the network is intact:
  loss on all paths is reported as `background`, not localizable, for up to
  two minutes.
- **The smallest deployments.** With one ToR, or one spine group, loss on
  all paths (or on all paths between ToRs) is `not_localizable`: a fault of
  that ToR or group cannot be told from a baseline that is too low.
- **Findings near the detection threshold come and go.** A finding is a
  function of the current span, without hysteresis. As the span slides, a
  fault whose evidence is close to the threshold is reported in some
  evaluations and not in others, or changes between `localized` on a ToR's
  uplinks and `not_localizable` on its spine group. In the simulated
  fabric, with one of four uplinks of a ToR dropping packets, over 80
  evaluations: at a loss of 0.4% there was no finding; at 0.6% a finding in
  10 evaluations, with 8 changes; at 0.8% in 50, with 21 changes; at 1.2%
  in 79, with 11 changes; at 2% and above in all 80, without a change. A
  component other than the faulty one was not named in any of them. Alert
  on a finding that lasts (`for:` in an alert rule), not on its first
  appearance.
- **Weak faults above ToRs without facts** are reported as
  `not_localizable` with the ToR as a member, also when the fault is in that
  ToR's uplinks: the other ToRs carry too little evidence to clear the tier
  above.
- **Correlated loss is not modelled.** Loss in bursts carries less
  information per lost probe than the model assumes. The persistence rule and
  the dispersion discount limit the effect; they do not remove it. A burst
  of more than about 20 s can be reported until it leaves the span.
- **An RTT tail above the baseline.** When healthy paths are over the RTT
  threshold more often than the fixed baseline allows, the whole fabric
  shows an excess. It is reported as `background`, or, when one rack holds
  most of the paths and chance favours it, as `ambiguous` between that
  rack's ToR and the background. In the simulation, with one rack of 16, 32
  or 48 hosts among 4-host racks, 210 evaluations each: at a tail of 1.5
  times the baseline, at most 7 evaluations had such an ambiguous finding;
  at 1.2 times, at most 1; at the baseline and below, there was no finding
  at all. No evaluation had a localized finding.
- **Several faults that share paths.** Three or more (a spine and a core
  switch of one rail, with two spine groups) can leave a finding that is
  `ambiguous` where a single fault would be `localized`. Two weak faults
  under one tier (an uplink of a ToR and a core switch above its spine
  group, each below 1%) can be reported as that tier, with a confidence
  that says how much less probable the two are, or not at all, until one
  of them is strong enough to be told apart.
- **Hosts are known from their own reports.** A host whose agent never
  reported is seen RNIC by RNIC.
- **At most 16 findings per signal.** More components degraded at once than
  that are reported up to the sixteenth; the rest are not counted.

## Not implemented

- **Flow-label and traffic-class identity** in `PathSummary` (see
  [What a flow label can tell](#what-a-flow-label-can-tell)). A later change
  could add per-label counts of the labels with losses, which would mark a
  black-holed member as such.
- **Dashboards and alert rules** for the new metrics. `make obs-verify`
  checks every dashboard query and rule against a seeded metrics stack in
  Docker, which was not available when this was written; a panel or rule
  that was never run through it would be worse than none.
  `sum by (kind, component, tor, spine_group, rail) (rpingmesh_analyzer_localization_suspects{state="localized"})`
  is the query to start from.
- **The controller e2e suite** (`e2e/controller`) is not extended; it also
  needs Docker.
- **Exact cross-agent RTT tails.** The RTT signal uses each path's own p99.
  Summing histogram buckets per ToR pair needs a `PathSummary` field.
- **Persistence and history** of findings or evidence.
- **Hysteresis** for findings near the detection threshold (see
  [Limitations](#limitations)).
- **Authentication of reporters**, and a registry query to verify a
  report's source RNIC on a controller that did not serve the registration.
- **A command-line check of the topology file** before a restart.
- **Reloading** the topology file without a restart.
- **The registry's planes** as a source of rails.
- **Packaging** of the example topology file.

## Differences from the earlier draft

The earlier draft of this document proposed a ToR-level heuristic (the share
of a ToR's degraded edges), a score with weights, hysteresis over windows,
and left the fabric model for later. What changed:

| Earlier draft | Now | Why |
|---------------|-----|-----|
| Edges are degraded by the Phase 1 SLO (2% loss) | Probes and losses are summed per component | a lossy ECMP member stays below the SLO on every path |
| `breadthFrac`, `w_breadth`, `w_intra`, `w_sev` | a likelihood with one prior | the weights had no meaning an operator could reason about |
| `confidence = 1 − 1/(1 + agents)` | a posterior probability among alternatives | it said how many agents reported, not how likely the suspect is |
| ToR granularity; fabric model later | RNIC to rail, with an optional topology file | issue #145 asks for spine and rail |
| Sweeper with a watermark; each window localized exactly once | Clock-based closing; a sliding span, re-evaluated when it changes | late summaries are simply counted next time; no order dependence to guard |
| Hysteresis state machine (K windows to open, M to clear) | Persistence inside the span, no state | the result is a function of the evidence and can be reproduced from it |
| `retainedSummary` in the Phase 1 ring; the cap as a setting | A separate store with its own cap | Phase 1 is untouched (its ring was removed later, as unread) |
| `rtt_bucket_counts`, a `path_summaries` table | not built | they need a wire or schema change and are not needed to localize |

## Alternatives considered

- **Greedy set cover over degraded paths** (the common choice for Boolean
  tomography). Rejected: it needs a per-path verdict, which gray failures do
  not produce, and it has no notion of how sure it is.
- **Exact maximum-likelihood search** over sets of components. Rejected:
  exponential in the number of faults. The greedy with refit and split
  reaches the same answer on every simulated case and is bounded.
- **A robust estimate of the baseline** (a trimmed mean over RNICs).
  Rejected: a rail-wide fault would raise it and hide itself. The
  `background` component does the same job and reports that it did.
- **Reporting components individually without folding.** Rejected: with
  facts missing, a spine fault became as many confident ToR findings as it
  has ToRs.
- **A structural prior** (RNICs fail more often than spines). Rejected: a
  guess that would decide ties.
- **Localizing on the agent or in the collector.** Rejected in the earlier
  draft, for reasons that still hold: neither sees all agents.
- **Comparing the queue pair number of a summary with the registered one**
  to drop probes sent to a restarted responder (`PathSummary.target_qpn`).
  Rejected: the agent aggregates a path's probes per window whatever queue
  pair they were sent to, so one summary mixes probes to the old and the
  new one. Leaving out the windows around the registration of a new queue
  pair needs no per-probe identity.
- **The direction of the loss alone** against agent restarts. It was the
  first fix and is still there for what the controller is not told. Alone
  it is not enough: when the restarted rack's own probes carry a real loss
  (an uplink fault of its ToR), the direction tells nothing, and a
  400-scenario sweep found the restart reported as a fault of the ToR.
- **Verifying a report's source RNIC with a registry query.** Rejected for
  now: one query per report, on a table the registration heartbeats already
  write 270 times per second at 16 000 agents. The controller's own record
  of the registrations it served costs nothing and fails closed.
- **Hysteresis (a finding stays until its evidence falls below a lower
  threshold).** Rejected: the findings would depend on the order of
  evaluations and could no longer be reproduced from a span. The cost is
  the flapping described under Limitations.
- **Starting without localization on an invalid topology file.** Rejected,
  see [Topology facts](#topology-facts).
