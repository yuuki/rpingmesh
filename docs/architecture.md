# Architecture

[Probe lifecycle](#probe-lifecycle) · [Components](#components) · [Measurement](#measurement) · [Wire format](#wire-format) · [Limitations](#limitations) · [References](#references)

## Probe lifecycle

Follow one probe from host A to host B. Both agents can initiate and
answer probes. The diagram shows one direction and the resulting reports.

![The cluster and service monitors feed a prober on host A. Host B returns two ACKs. Host A exports metrics and sends path summaries to the controller.](architecture-detail.svg)

1. **Select a target.** The cluster monitor fetches pinglists over gRPC.
   With [service tracing](design-notes.md#service-tracing) enabled, the
   service monitor also looks up the remote responder for each traced flow.
2. **Measure a round trip.** The prober sends a datagram to the peer.
   The [two ACKs](design-notes.md#responder-ack-path) return directly to
   the prober. Go reads completion events from the
   [ring buffer](design-notes.md#event-delivery-through-an-spsc-ring)
   and uses [six timestamps](#6-timestamp-protocol) to separate network
   latency from host delays.
3. **Report the result.** The agent combines results across its RNICs.
   When analysis reporting is enabled, a separate queue feeds the reporter.
   If that queue fills, the agent drops the analysis copy so the
   [metrics exporter](observability.md#metrics) can keep up.

## Components

**Controller** (`cmd/controller`, pure Go, `CGO_ENABLED=0`). Stores the RNIC
registry in rqlite or PostgreSQL, generates pinglists, and runs the
analyzer. It needs no RDMA hardware.

**Agent** (`cmd/agent`, Go with Cgo, `CGO_ENABLED=1`). Runs on every RDMA host.
It calls `RegisterAgent` to register its interfaces and `GetPinglist` to
fetch probe targets. Each RNIC has three components.

- The **Responder** answers probes from other agents.
- The **Prober** sends probes to the RNIC's targets and matches the ACKs.
- The **ClusterMonitor** refreshes the RNIC's pinglist from the controller.

Every RNIC on a multi-rail host therefore probes on its own behalf. The agent
also runs one OTel metrics exporter, one analysis reporter, an optional
resource watchdog, and an optional service monitor, all shared across RNICs.
It re-registers with the controller every 60 s as a heartbeat.

**Service monitor** (`internal/agent/service_monitor.go`,
`internal/agent/servicetrace/`, Linux only, off by default). An eBPF program
traces the application queue pairs created on the host, and the monitor turns
each connected one into a probe target on the RNIC it uses, probed with the
flow's own flow label. The remote RNIC's responder queue is looked up with
`GetTargetRnicInfo`. See [Service tracing](design-notes.md#service-tracing).

**librdmabridge** (`zig/`). A static library that performs every libibverbs
operation: device discovery, QP and CQ setup, CQ polling, and probe
serialization. Go calls it through the C ABI in `zig/include/rdma_bridge.h`.

**Analyzer.** Agents aggregate probe results per path over fixed windows and
send `PathSummary` batches to the controller with `ReportProbeAnalysis`. The
in-process analyzer flags windows whose loss ratio or p99 network RTT exceeds
the configured SLO thresholds, and reports them in logs and OTLP metrics. The
cluster network (the controller's pinglists) and the service network (the
paths of traced application flows) are summarized and evaluated apart, each
against its own thresholds. With `analyzer_localization_enabled`, the
analyzer also pools the cluster summaries of all agents and names the
component that the lossy paths share (see
[Fault localization](#fault-localization)).

### Fault localization

The Phase 1 analyzer judges each path against the SLO. That says which ToR
pairs are bad, not what is broken, and it misses a gray failure altogether:
one of 16 uplinks that drops 2% of its packets costs each path through it
about 0.25%, far below a 2% loss SLO. With `analyzer_localization_enabled`
the controller pools the probes and losses of all cluster paths over the
last `analyzer_localization_windows` closed windows and asks which component
explains the excess:

| Component | Paths it is judged on |
|-----------|-----------------------|
| `rnic` | every path that starts or ends at the RNIC |
| `host` | every path of any of the host's RNICs |
| `tor` | every path that starts or ends under the ToR |
| `tor_uplink` | every path between the ToR and another ToR |
| `spine_group` | every path between two ToRs that touches the spine group |
| `rail` | every path that crosses the tier above the rail's spine groups (or ToRs) |

Every probe that crossed a component and was not lost counts against it, so
a ToR whose paths to its own RNICs are clean is not blamed for its uplinks,
and an RNIC is not blamed for a fault of the ToR it shares with clean RNICs.
RTT violations remain per-path SLO findings. Only packet loss contributes
to localization.

Spine groups and rails come from a topology file
(`analyzer_localization_topology_file`, see
[`configs/topology.yaml`](../configs/topology.yaml)), because no agent can see
past its ToR. `scripts/topology/build_device_tor_map.py --format topology`
writes the ToRs and rails of a rail-optimized fabric. Without the file,
everything up to a ToR's uplinks is still localized.

A finding has one of three states:

- `localized`: one component, with a confidence of at least
  `analyzer_localization_min_confidence`. Confidence ranks the fitted alternatives.
  A score of 0.95 does not establish a 95% chance of hardware failure.
- `ambiguous`: several components explain the evidence, for example a ToR
  and its uplinks when no agent under the ToR reports. The finding lists the
  candidates with their confidences.
- `not_localizable`: the degradation spans more of a tier than faults in
  its members would plausibly explain, or the facts to divide it are
  missing. The finding names the scope (a spine group, a rail, the `fabric`,
  or the `background` when every path exceeds the baseline) and lists the
  members.

A finding is logged by the controller when it appears (`warn`, "Fault
localization finding") and when it clears. Changes to `silent` produce
a separate warning with the new value. The finding is exported on
`rpingmesh.analyzer.localization_suspects` while it lasts.

What is deliberately not reported, or not as `localized`:

- **One burst, or one path that fails on its own.** A fault is reported
  once it shows in a third window: two adjacent windows can hold one burst,
  because a lost probe is reported 30 to 40 s after it was sent and agents'
  clocks differ. With the default 30 s windows a fault is reported about
  three minutes after it begins.
- **An agent restart.** A restarted agent answers on a new queue pair, and
  every agent that probes it loses its probes until it refreshes its
  pinglist. The controller sees the new queue pair at the agent's
  registration and leaves the probes to that host out of the evidence until
  150 s after it. The controller also checks the target queue against
  the registration for that window, since pinglist refreshes can take
  longer. Independently, probes to a host that fail while the
  host's own probes are delivered are left out: a fault in the network
  loses both.
- **ToR changes.** The controller discards earlier evidence for a moved
  RNIC and excludes windows with conflicting ToR assignments for it.
- **A ToR that only looks worse than its siblings.** A ToR with fewer
  uplinks than its siblings (one is down) loses more under a spine that
  drops packets. Its uplinks are therefore not named on their own while the
  spine group above them is degraded too: the finding names the group and
  lists the ToR.
- **The whole of a small deployment.** With one ToR, or one spine group,
  loss on all paths is `not_localizable`: it is as well a baseline set too
  low as a fault of that ToR or group.

A `host` or `rnic` finding whose log line has `silent=true` means that the
host (or RNIC) neither answers probes nor reports any: the host is down or
rebooting, or its agent is stopped. The data cannot tell these apart. Such
a finding appears when the silence lasts longer than the evidence span.

Evidence is taken only from the agent that registered the source RNIC of a
path with this controller. This keeps one report from stating losses for
other agents' RNICs. It is not authentication: anyone who can reach the
controller's port can register an agent and report for it, so restrict the
port to the agents (`tls_mode: mtls`, network policy).

The localizer never says which member of an ECMP stage is faulty: a flow
label selects one path among several, and the controller does not know
which. A lossy uplink is a finding on the ToR's uplinks with the loss it
adds per probe. [The design](design/analyzer-phase2-localization.md)
gives the model, the definition of the confidence, the rules above with
their reasons, the bounds and what the simulation covers.

## Measurement

### 6-timestamp protocol

Each probe produces six timestamps. The responder sends two ACKs: the first as
soon as the probe arrives, and the second to carry the send time of the first.
The responder's Go goroutine only posts the first ACK; the Zig CQ poller posts
the second as soon as the first ACK's send completion arrives (see
[Responder ACK path](design-notes.md#responder-ack-path)).

```
   Prober                                   Responder
     |  T1  post probe send                     |
     |---------------- probe ------------------>|
     |  T2  probe send completion               |  T3  probe recv completion
     |<--------- first ACK (T1, T3) ------------|
     |  T5  first ACK recv completion           |  T4  first ACK send completion
     |<-------- second ACK (T1, T3, T4) --------|
     |  T6  second ACK processed                |
```

| Timestamp | Taken by | Clock |
|-----------|----------|-------|
| T1 | Prober, in Zig, just before `ibv_post_send` | `CLOCK_MONOTONIC` |
| T2 | Prober NIC, send completion | NIC hardware clock (software fallback) |
| T3 | Responder NIC, receive completion | NIC hardware clock (software fallback) |
| T4 | Responder NIC, first-ACK send completion | NIC hardware clock (software fallback) |
| T5 | Prober NIC, first-ACK receive completion | NIC hardware clock (software fallback) |
| T6 | Prober, in Go, when the second ACK is processed | `CLOCK_MONOTONIC` |

The agent derives three values:

```
NetworkRTT     = (T5 - T2) - (T4 - T3)   // fabric round trip
ResponderDelay =  T4 - T3                // responder processing
ProberDelay    = (T6 - T1) - (T5 - T2)   // prober processing
```

If the network delivers an ACK more than once, the first copy counts.

If the network duplicates the probe itself, the responder answers each copy
with an ACK pair of its own. Both ACKs of a pair carry the same T3, so the
prober matches them by T3 and never combines T3 and T5 of one pair with T4 and
T6 of the other. The first pair to be complete gives the result; when both are
complete before the send completion, the pair that answered first does. The
prober keeps up to two pairs per probe and drops the ACKs of any further pair.
A probe times out when no pair it keeps is complete.

Each difference uses a single clock: T2/T5 and T3/T4 come from one NIC each,
and T1/T6 from the prober host. The two hosts' clocks therefore never need to
be synchronized. A measurement is rejected as invalid when NetworkRTT,
ResponderDelay, or ProberDelay is negative or exceeds a sanity bound
(`internal/probe/probe.go`: 10 s for NetworkRTT, 1 s for the two delays). The
rejection kind is exported as the `kind` attribute of
`rpingmesh.probe_invalid_total`:

| `kind` | Condition | Usual cause |
|--------|-----------|-------------|
| `missing_timestamp` | One of T1–T6 is zero | A bug or a corrupted packet |
| `negative_network_rtt` | `(T5 - T2) < (T4 - T3)` | Software-timestamp jitter, or skew between the two NICs' clock rates |
| `network_rtt_too_large` | NetworkRTT above 10 s | Corrupted timestamps |
| `negative_responder_delay` | `T4 < T3` | Responder timestamps from different clocks |
| `responder_delay_too_large` | ResponderDelay above 1 s | A responder that fell behind its inbound probes: the probe waited more than 1 s before the first ACK was posted |
| `negative_prober_delay` | `(T6 - T1) < (T5 - T2)` | Prober timestamps from different clocks |
| `prober_delay_too_large` | ProberDelay above 1 s | A prober that fell behind its ACKs |

`responder_delay_too_large` points at the responder host, not the network:
NetworkRTT subtracts the responder delay, so with hardware timestamps the
network part of such a probe is still accurate, but the probe is counted as
invalid.

**Hardware timestamps.** When a queue is created, the Zig library requests a
CQ with `IBV_WC_EX_WITH_COMPLETION_TIMESTAMP_WALLCLOCK`. If the provider
returns `EOPNOTSUPP`, it creates the CQ without that flag and takes T2–T5 from
`CLOCK_MONOTONIC` when the poller reads each completion. Software timestamps
include poller latency; soft-RoCE (`rxe`) always uses them. The `Prober
started` and `Responder started` log lines report the mode as
`hw_timestamps`, the agent logs a warning at startup for every queue that uses
software timestamps, and `rpingmesh.agent.hw_timestamps` exports it per queue.

### Wire format

Probes and ACKs share a 40-byte payload serialized explicitly in big-endian
order. Packed structs are avoided so that Zig, C, and Go agree on the layout
without relying on compiler padding rules.

| Offset | Size | Field | Encoding |
|--------|------|-------|----------|
| 0 | 1 | `version` | uint8, currently `1` |
| 1 | 1 | `msg_type` | uint8: `0` probe, `1` ACK |
| 2 | 1 | `ack_type` | uint8: `0` none, `1` first, `2` second |
| 3 | 1 | `flags` | uint8, reserved |
| 4 | 8 | `sequence_num` | uint64 |
| 12 | 8 | `t1` | uint64, nanoseconds |
| 20 | 8 | `t3` | uint64, nanoseconds |
| 28 | 8 | `t4` | uint64, nanoseconds |
| 36 | 4 | reserved | zero |

The format is defined in [`zig/src/wire.zig`](../zig/src/wire.zig). A sequence number is a random
32-bit per-process epoch followed by a 32-bit counter, so ACKs for probes sent
before an agent restart cannot match probes sent after it.

## Limitations

- **Fault localization is opt-in and validated in simulation only.** It
  has not run on a real fabric, and its defaults are reasoned, not measured.
  It names a tier, never the faulty member of an ECMP stage. It needs ToR
  IDs on the agents, agent clocks within a few seconds of each other, and a
  topology file for anything above a ToR's uplinks; a tier the file leaves
  out is reported on the tier above it. It assumes that the ToRs of a spine
  group have the same number of uplinks.
  - **One controller.** Its evidence is kept in the memory of one
    controller. A restart loses it: evidence builds up again from the
    agents' next registrations (up to 60 s, and 150 s more for the probes
    to each RNIC), and findings need three windows after that.
    An agent's registrations and reports must reach the same controller:
    behind a proxy that balances per call, every summary is refused
    (`rpingmesh.analyzer.localization_refused_summaries_total{reason="foreign"}`,
    and a warning in the log) and nothing is reported. With several
    controllers each sees only its own agents' reports, and a restart of
    another controller's agent can be reported as a host that does not
    answer.
  - **No authentication.** Registration and reports are as trustworthy as
    whoever can reach the controller's port. A client that registers a fake
    agent can make the localizer name a healthy component.
  - **Planned work looks like a fault.** A host that is down, or whose
    agent is stopped, for longer than the evidence span is reported as
    `host` or `rnic` (`silent=true`); a ToR that is rebooted as `tor`; a
    rack whose hosts are all down as `ambiguous` between its ToR and the
    ToR's uplinks, without the `silent` mark. The findings clear when the
    agents register again.
  - **Findings near the detection threshold come and go** as the evidence
    span slides. There is no hysteresis; alert on a finding that lasts
    (`for:` in an alert rule).
  - It does not use flow labels, traffic classes or service-tracing paths.
    There is no dashboard or alert rule for its metrics yet.

  See [the design](design/analyzer-phase2-localization.md#limitations).
- **Service tracing covers connected QPs on Linux.** The default tracer
  sees RC, UC and XRC queue pairs created through libibverbs and can recover
  existing user connections from supported mlx5 snapshots. The optional
  kernel ULP extension requires `ib_core` BTF and observes new kernel
  connections without service-owner attribution. Driver-specific transports
  such as DC and pre-existing kernel connections remain unsupported. It
  needs a kernel with BTF (`/sys/kernel/btf/vmlinux`), BPF ring buffers
  (Linux 5.8) and `CAP_BPF`/`CAP_PERFMON`; otherwise the agent runs without
  it. See [the design](design/ebpf-service-tracing.md).
- **RNIC recovery requires a restart.** The agent exits when it detects
  that an open device was removed, re-registered or renamed. The packaged
  systemd unit restarts it. See [the design](design/rnic-runtime-reinit.md).
- **Inter-ToR targets are a fixed-size sample.** Flow labels are sized for a
  coverage probability, but each inter-ToR pinglist samples a fixed
  `inter_tor_sample_size` remote ToRs.
- **One SL and traffic class per agent.** `service_level` and `traffic_class`
  apply to every address handle on every device; a target cannot use a
  different priority. Soft-RoCE carries these values on the wire but does not
  implement PFC or DSCP queuing, so their effect can be verified only on real
  hardware. See
  [Choosing `traffic_class` and `service_level`](configuration.md#choosing-traffic_class-and-service_level).
- **Self-protection is coarse.** It reacts only to the agent's own CPU and
  memory use, with static thresholds and a four-step multiplier, and never
  stops probing.
- **Plaintext gRPC by default.** TLS is opt-in, for the controller–agent
  connection and the OTLP export alike, and certificates, CA bundles and the
  OTLP bearer token are not reloaded without a restart.
- **No agent container image.** The agent needs Cgo, libibverbs, and access to
  the host's RDMA devices, so it ships as packages and archives only. The
  repository provides `Dockerfile.controller` for the controller and Dockerfiles
  for the test environments.

## References

- Liu et al., "R-Pingmesh: A Service-Aware RoCE Network Monitoring and
  Diagnostic System," SIGCOMM 2024.
- [rdma-core](https://github.com/linux-rdma/rdma-core) (libibverbs)
- [Zig](https://ziglang.org)
- [OpenTelemetry Go](https://opentelemetry.io/docs/languages/go/)
