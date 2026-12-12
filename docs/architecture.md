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
registry in rqlite or PostgreSQL, generates pinglists, and runs the Phase 1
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
against its own thresholds.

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

- **No fault localization.** The analyzer detects per-path SLO violations but
  does not locate the faulty switch or link (the paper's Phase 2). See
  [the Phase 2 design](design/analyzer-phase2-localization.md).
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
