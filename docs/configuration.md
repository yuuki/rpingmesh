# Configuration

[Agent](#agent) · [Traffic class and service level](#choosing-traffic_class-and-service_level) · [Controller](#controller) · [TLS](#tls) · [OTLP security](#otlp-export-security) · [Self-protection](#self-protection)

Both binaries read YAML through Viper. The precedence, from highest to lowest,
is: CLI flag, environment variable, configuration file, built-in default.

- **File.** `--config <path>` loads that file and fails if it is missing.
  Without `--config`, the binary looks for `agent.yaml` or `controller.yaml` in
  `.`, `$HOME/.rpingmesh`, and `/etc/rpingmesh`, and runs on defaults if none
  exists.
- **Environment.** Prefix the key with `RPINGMESH_` and upper-case it, for
  example `RPINGMESH_CONTROLLER_ADDR=controller.example:50051` or
  `RPINGMESH_LOG_LEVEL=debug`.
- **Flags.** Most scalar keys have a flag with hyphens instead of underscores,
  for example `--probe-interval-ms`. Run a binary with `--help` for the list.
- **Lists.** A list key (`allowed_device_names`, `excluded_gid_cidrs`, ...) is a
  YAML sequence in the file, whitespace-separated in an environment variable
  (`RPINGMESH_EXCLUDED_DEVICE_NAMES="mlx5_3 mlx5_8"`), and comma-separated on
  the command line (`--excluded-device-names mlx5_3,mlx5_8`).

Both binaries validate the configuration at startup and exit with an error that
names the first invalid key. The commented defaults are in
[`configs/agent.yaml`](../configs/agent.yaml) and
[`configs/controller.yaml`](../configs/controller.yaml).

## Agent

**Identity and topology**

| Key | Default | Description |
|-----|---------|-------------|
| `agent_id` | hostname | Agent identifier |
| `hostname` | `os.Hostname()` | Hostname reported for each RNIC |
| `tor_id` | `""` | ToR switch of the host's RNICs. Empty places them in one shared, untagged virtual rack. `unspecified` is reserved and rejected |
| `device_tor_ids` | `{}` | Per-device ToR (`mlx5_0: leaf-a`) for multi-rail hosts whose RNICs connect to different leaf switches |
| `plane_id` | `""` | Network plane (rail) of the host's RNICs. When set, inter-ToR and untagged pinglists pair an RNIC only with RNICs of the same plane |
| `device_plane_ids` | `{}` | Per-device plane, with the same rules as `device_tor_ids` |
| `lldp_tor_discovery` | `false` | Derive each device's ToR at startup from the LLDP neighbor of its netdev |
| `lldp_tor_id_field` | `system_name` | LLDP attribute used as the ToR ID: `system_name` or `chassis_id` |
| `lldpcli_path` | `lldpcli` | lldpd client binary |
| `lldp_discovery_timeout_sec` | `60` | Startup wait for every device to report a neighbor; `0` queries once |

A device's ToR comes from its `device_tor_ids` entry, then from LLDP (when
enabled), then from `tor_id`. A device's plane comes from its
`device_plane_ids` entry, then from `plane_id`. Device names match
case-insensitively, and map values must not be empty. Name the plane after the
largest set of mutually reachable RNICs (the rail), not after a leaf switch.

LLDP discovery runs `lldpcli -f json0 show neighbors` once at startup, so
restart the agent after re-cabling. It needs a running `lldpd` and access to
its socket (root or lldpd's group). lldpd learns a neighbor only from the
switch's next LLDP frame, which is why startup waits up to
`lldp_discovery_timeout_sec`. A device without a neighbor falls back to
`tor_id` with a warning.

See [ToR mapping on multi-rail hosts](design/multi-rail-tor-mapping.md)
for how to choose these values and for the tools in `scripts/topology/`.

**Probing**

| Key | Default | Description |
|-----|---------|-------------|
| `controller_addr` | `localhost:50051` | Controller gRPC address |
| `probe_interval_ms` | `500` | Minimum interval between two probes to the same target (a per-target rate ceiling of `1000 / probe_interval_ms` probes/s) |
| `target_probe_rate_per_second` | `10` | Uniform per-target rate cap; the fallback for a per-type cap left at `0` |
| `tor_mesh_probe_rate_per_second` | `0` | Per-target rate cap for ToR-mesh targets (`0` inherits the uniform cap) |
| `inter_tor_probe_rate_per_second` | `0` | Per-target rate cap for inter-ToR targets (`0` inherits the uniform cap) |
| `pinglist_update_interval_sec` | `300` | Regular pinglist refresh interval; also the interval at which traced service flows are re-resolved |
| `flow_label_rotation_period_sec` | `3600` | Period after which the rotating 20% of each target's flow labels changes |
| `service_tracing_enabled` | `false` | Trace the host's application RDMA connections with eBPF and probe their flows; see [Service tracing](design-notes.md#service-tracing) |
| `service_tracing_probe_rate_per_second` | `100` | Aggregate service-tracing probe rate per RNIC, shared by all of its traced flows |
| `service_tracing_probe_interval_ms` | `10` | Minimum interval between two passes over an RNIC's traced flows |

The built-in per-type caps inherit the uniform cap, so a configuration that
sets only `target_probe_rate_per_second` keeps one rate for every target. The
shipped `configs/agent.yaml` sets the paper's differentiated caps instead:
10 probes/s per ToR-mesh target and 1 probe/s per inter-ToR target. A cap
applies per target; the target's flow labels share it. The probe interval
also limits the rate, so with the shipped 500 ms interval ToR-mesh targets
get 2 probes/s; see
[Per-pinglist-type probe rates](design-notes.md#per-pinglist-type-probe-rates).

Besides the regular refresh, the ClusterMonitor refreshes early when a
pinglist comes back empty or when every probe to a target keeps timing out
(for example, a restarted peer with a new QPN). Early refreshes back off from
30 s up to `pinglist_update_interval_sec`.

**RDMA**

| Key | Default | Description |
|-----|---------|-------------|
| `gid_index` | `0` | GID table index (0–255) |
| `service_level` | `0` | Service Level (PFC priority, 0–7) of every address handle; does not select the queue with `trust dscp` |
| `traffic_class` | `0` | GRH traffic class (0–255) of every address handle: DSCP in the upper 6 bits, ECN in the lower 2 |
| `cq_poll_mode` | `auto` | `event`, `busy`, or `auto`; see [Event-driven completion handling](design-notes.md#event-driven-completion-handling) |
| `event_ring_capacity` | `1024` | Completion events each prober and responder [event ring](design-notes.md#event-delivery-through-an-spsc-ring) holds: a power of two from 64 to 65536, 80 bytes per event, two rings per device. Beyond about one second of inbound probes a larger ring buys little, because a probe answered more than 1 s after it arrived is rejected as `responder_delay_too_large` instead of timing out |
| `allowed_device_names` | `[]` | Devices to open; empty opens all |
| `excluded_device_names` | `[]` | Devices never to open. A device in both lists is a configuration error |
| `excluded_gid_cidrs` | `[]` | Networks (`10.0.0.0/24`) whose devices are never used, matched against each device's GID at `gid_index` |
| `mapped_devices_only` | `false` | Use only the devices listed in `device_tor_ids`; requires a non-empty `device_tor_ids` |

The right `gid_index` depends on the device. Many NVIDIA NICs place a RoCE v1
entry at index 0 and the RoCE v2 entry at a higher index; check with
`ibv_devinfo -d <dev> -v`. Validation rejects only values outside 0–255. If the
index does not resolve to a usable GID on a device, the agent exits with an
error that names the device, port, and GID table size.

Kernel RDMA device names (`mlx5_N`, `mlx5_bond_N`) follow driver probe order
and RoCE LAG state, so they can change across reboots. A bond's RDMA device,
for example, can register as a plain `mlx5_N` before RoCE LAG forms and be
replaced by `mlx5_bond_0` later. Two options select devices without relying on
names alone:

- `excluded_gid_cidrs` skips a device whose GID (RoCE v2 IPv4-mapped GIDs
  match IPv4 networks) lies in a listed network, such as the management
  network. The device is opened to read its GID and closed before any queue is
  created; it is logged at info level with its name, netdev, and GID.
- `mapped_devices_only` skips every device without a `device_tor_ids` entry
  and logs it at warn level. Without it, such a device falls back to `tor_id`;
  when `device_tor_ids` is set, the agent warns about that fallback.

The agent also checks every 5 s the uverbs node of each opened device
(`/sys/class/infiniband_verbs/uverbsN`). If the node disappears or is
re-created (RoCE LAG change, NIC reset, driver reload, hot unplug), or the
device is renamed, the agent logs it, shuts down, and exits non-zero, so
systemd (`Restart=on-failure`) restarts it with the current devices. A rename
leaves the device working, but the device filters, `device_tor_ids`,
`device_plane_ids`, and the `source_rdma_device` label are keyed by name.
The kernel deletes the uverbs node before it waits for open contexts to
close, so this also releases a removal that waits for the agent (drivers
without context disassociation, such as rxe). Devices without a uverbs node
in sysfs at startup are not checked.

To choose `service_level` and `traffic_class`, see
[Choosing `traffic_class` and `service_level`](#choosing-traffic_class-and-service_level).

**Telemetry and analysis**

| Key | Default | Description |
|-----|---------|-------------|
| `metrics_enabled` | `true` | Export OTLP metrics |
| `otel_collector_addr` | `localhost:4317` | OTLP/gRPC collector as `host:port`, without a URL scheme |
| `otel_collector_tls_enabled` | `false` | Export over TLS, verifying the collector's certificate; see [OTLP export security](#otlp-export-security) |
| `otel_collector_tls_ca_file`, `otel_collector_tls_server_name` | `""` | CA bundle (empty uses the system roots) and name to verify (empty uses the host in `otel_collector_addr`) |
| `otel_collector_bearer_token_file` | `""` | Absolute path of a file holding a bearer token sent with every export; requires TLS |
| `metrics_target_rnic_labels` | `off` | Export `rpingmesh.target_rnic.*` metrics labelled with the destination RNIC (`target_hostname`, `target_rdma_device`, `target_netdev`): `off`, `counters` (probe counters only), or `all` (counters and RTT histograms). See [Metrics](observability.md#metrics) before enabling |
| `metrics_target_rnic_labels_scope` | `stable` | `stable` labels only targets whose set is stable across pinglist refreshes and gives sampled targets (inter-ToR, capped untagged ToR-mesh) the value `_sampled`; `all` labels sampled targets too |
| `metrics_prober_delay_target_tor` | `false` | Attach `target_tor` to `rpingmesh.prober_delay_ns`. Off by default because the prober delay is time spent on the probing host, so `target_tor` only multiplies its series by the ToRs probed |
| `metrics_responder_delay_target_tor` | `true` | Attach `target_tor` to `rpingmesh.responder_delay_ns`. It is the only default metric that localizes slow responders, because network RTT subtracts the responder delay; `false` saves series but loses that signal |
| `metrics_cardinality_limit` | `0` | Maximum attribute sets per metric instrument; extra sets fold into one `otel.metric.overflow="true"` series. `0` keeps the OTel SDK default (2000); otherwise it must be at least 2000, because the limit applies to every instrument |
| `analysis_report_enabled` | `true` | Send per-path summaries to the controller's analyzer. Reporting is best-effort and never blocks probing |
| `analysis_window_sec` | `30` | Per-path aggregation window |
| `log_level` | `info` | `debug`, `info`, `warn`, or `error`; any other value is rejected at startup |
| `log_format` | `console` | `console` or `json` (one object per line on stderr) |

**Self-protection**

| Key | Default | Description |
|-----|---------|-------------|
| `self_protection_enabled` | `false` | Throttle probing under local CPU or memory pressure; see [Self-protection](#self-protection) |
| `watchdog_interval_sec` | `5` | Sampling interval of the watchdog |
| `max_memory_mb` | `0` | Soft Go memory limit (`GOMEMLIMIT`) in MiB; `0` disables it |
| `max_procs` | `0` | Cap on `GOMAXPROCS`; `0` keeps the Go default |
| `throttle_memory_ratio` | `0.9` | Fraction of `max_memory_mb` at which memory throttling starts |
| `throttle_cpu_percent` | `90` | Share of `GOMAXPROCS` cores at which CPU throttling starts |

`max_memory_mb` and `max_procs` apply whenever they are positive, even with
self-protection disabled.

**TLS** — see [TLS](#tls)

| Key | Default | Description |
|-----|---------|-------------|
| `tls_mode` | `disabled` | `disabled`, `tls`, or `mtls` |
| `tls_cert_file`, `tls_key_file` | `""` | Client certificate and key (`mtls`) |
| `tls_ca_file` | `""` | CA that signed the controller's certificate (`tls`, `mtls`) |
| `tls_server_name` | `""` | Name to verify instead of the host in `controller_addr`; needed when that is an IP address |

## Choosing `traffic_class` and `service_level`

Probes observe what a workload (for example, NCCL collectives) observes only
if they travel in the same switch and NIC priority queue. A probe in another
priority does not see that queue's PFC pauses, queueing, or loss. With the
defaults (`traffic_class: 0`, `service_level: 0`), probes usually land in a
lossy default queue even when the workload uses a lossless one. In a lossless
queue, probes see pause-induced latency rather than congestion drops.

Before choosing values:

- DSCP selects the queue only for RoCE v2, because DSCP is carried in the IP
  header. Make sure `gid_index` points at a RoCE v2 GID; index 0 is often the
  RoCE v1 entry.
- Use identical values on every agent. A responder sends its ACKs through
  address handles built from its own `traffic_class` and `service_level`, so
  mismatched values put probes and ACKs in different queues.
- The values apply to the whole agent and take effect only after a restart.

**1. Do not rely on the workload's configuration.** NCCL often runs in user
containers, where `NCCL_IB_TC` and `NCCL_IB_SL` may be set in the image, the
job script, or the container's `/etc/nccl.conf`, none of which the host can
see. If nothing sets it, NCCL uses traffic class `0` unless the communicator
configures one. Newer NCCL versions also have `NCCL_IB_FIFO_TC` for control
messages, which follows `NCCL_IB_TC` by default. NCCL does not use the RDMA
CM, so the RDMA CM `default_roce_tos` setting does not affect it.

**2. Check for a NIC-level override.** NVIDIA's MLNX_OFED/DOCA mlx5 driver can
force a traffic class, shown in
`/sys/class/infiniband/<dev>/tc/<port>/traffic_class` (for example
`Global tclass=106`); inbox drivers may not expose this file. When it is set,
the workload effectively uses that class. NVIDIA documents the override for
RC QPs, whereas R-Pingmesh probes are UD and set the traffic class per address
handle (rdma-core's mlx5 provider copies it into the UD address vector). The
driver source applies the override only to connected QPs, but whether it also
applies to UD on the wire
[has not been verified](https://github.com/yuuki/rpingmesh/issues/71)
([runbook](design/ud-tclass-verification.md)), so set `traffic_class`
explicitly to the same value. This also keeps probes in the right queue if the
override is later removed.

**3. Determine the queue empirically.** This works regardless of containers:

- Trust mode (`dscp` or `pcp`), DSCP-to-priority map, and PFC-enabled
  priorities: `mlnx_qos -i <netdev>` (MLNX_OFED), or, where the driver
  supports it, `dcb apptrust show dev <netdev>`,
  `dcb app show dev <netdev> dscp-prio`, and
  `dcb pfc show dev <netdev> prio-pfc`.
- Per-priority byte counters, sampled twice while jobs run:
  `ethtool -S <netdev> | grep -E '(rx|tx)_prio[0-7]_bytes'`. They count all
  traffic in a priority, not only RoCE.
- Per-priority PFC pause counters (for example `(rx|tx)_prio<N>_pause`) are
  only a hint: they move only under congestion, so an idle counter does not
  prove that a priority is unused.

`scripts/topology/collect_qos_facts.py` collects these facts for each RDMA
port, together with the override from step 2 and the RoCE v2 GID indices, and
prints one JSON object per host. It needs no privileges and changes nothing.
Run it on every host while jobs run, then summarize the results in one place:

```sh
python3 scripts/topology/collect_qos_facts.py --interval 5 > qos-$(hostname -s).json
python3 scripts/topology/summarize_qos_facts.py qos-*.json   # add --json for tooling
```

The summary lists the PFC-enabled priorities and the DSCPs that map to them,
candidate `traffic_class` values, and the busiest priority. It also lists
every port whose trust mode, PFC priorities, DSCP map, or override differs
from the majority. It only suggests values and changes no configuration.

**4. Map the queue to configuration values.**

- `traffic_class` is `DSCP << 2` plus the two ECN bits, for a DSCP that maps
  to the workload's priority. For DSCP 26, `104` is Not-ECT and `106` is
  ECT(0). Where a queue uses WRED/ECN, Not-ECT packets may be dropped where
  ECT packets would be CE-marked. Prefer the value the workload emits on the
  wire (for example an override value such as `106`), and verify the observed
  ECN bits instead of assuming how the NIC sets them.
- `service_level` does not select the queue with `trust dscp`, which is typical
  for RoCE v2 without VLANs; leave it at `0`. Only with `trust pcp` and
  VLAN-tagged RoCE does SL map to the PCP; then use the lossless priority.
- Confirm with the network team that switches classify the chosen DSCP into
  the same queue and do not re-mark it.

**5. Overhead.** Each probe causes three packets (the probe and two ACKs),
each with a 40-byte payload, or about 110 bytes on the wire including
Ethernet, IP, UDP, BTH, DETH, and ICRC headers. A target receives at most
`min(1000 / probe_interval_ms, per-target cap for its type)` probes per
second, shared by its flow labels; at the default 500 ms interval that is at
most 2 probes/s, or about
6 packets/s per target across both directions. An RNIC sends this for each of
its targets and also answers every peer that targets it, so its load is about
`targets × 6` packets/s, which is negligible next to line rate and PFC buffer
capacity.

**Pitfall.** If the workload's traffic class comes from per-device setup,
such as the override above, that misses some RNICs (for example after devices
are renamed), traffic on those rails silently falls back to the default
class. Compare the override, and the probes' `traffic_class`, across hosts and
devices; `summarize_qos_facts.py` reports such ports as override outliers.

## Controller

| Key | Default | Description |
|-----|---------|-------------|
| `listen_addr` | `:50051` | gRPC listen address |
| `database_uri` | `http://localhost:4001` | Registry database: an `http://` or `https://` rqlite URL, or a `postgres://` or `postgresql://` PostgreSQL URI (see [Using PostgreSQL](deployment.md#using-postgresql)) |
| `database_connect_timeout_sec` | `120` | How long to retry connecting to the database at startup (backoff from 1 s to 30 s); `0` tries once |
| `active_threshold_sec` | `300` | An RNIC that has not re-registered within this window is left out of pinglists |
| `stale_threshold_sec` | `900` | An RNIC that has not re-registered within this window is deleted |
| `inter_tor_sample_size` | `5` | Number of remote ToRs sampled for each inter-ToR pinglist |
| `unspecified_mesh_max_targets` | `32` | Cap on ToR-mesh targets returned to an RNIC without a ToR; `0` disables the cap |
| `ecmp_paths_assumed` | `16` | Assumed number of ECMP paths (`m`) |
| `ecmp_coverage_probability` | `0.9` | Target probability (`p`) of covering every ECMP path |
| `ecmp_max_flow_labels` | `64` | Cap on flow labels per target (at most 4096) |
| `analyzer_enabled` | `true` | Run the analyzer |
| `analyzer_slo_loss_ratio` | `0.02` | Loss ratio above which a window violates the SLO |
| `analyzer_slo_network_rtt_p99_ns` | `500000` | p99 network RTT above which a window violates the SLO; `0` disables the check |
| `analyzer_service_slo_loss_ratio` | `0.02` | Loss ratio above which a service-network window (a traced service flow's path) violates its SLO |
| `analyzer_service_slo_network_rtt_p99_ns` | `500000` | p99 network RTT above which a service-network window violates its SLO; `0` disables the check |
| `analyzer_window_retention` | `20` | No effect; still accepted and validated (`>= 1`) for compatibility. It sized an in-memory ring of recent windows that nothing read, and the ring was removed |
| `analyzer_localization_enabled` | `false` | Run [fault localization](architecture.md#fault-localization). Needs `analyzer_enabled`: with localization on and the analyzer off the controller does not start |
| `analyzer_localization_topology_file` | `""` | File that states the rail and spine group of each ToR ([`configs/topology.yaml`](../configs/topology.yaml)). Empty: faults above the ToRs are reported as not localizable. Read once at startup; the controller exits on an invalid file |
| `analyzer_localization_windows` | `4` | Evidence span: recent closed windows pooled per evaluation, 1 to 64. A fault is reported once a third window confirms it (two adjacent windows can hold one burst); use 3 or more |
| `analyzer_localization_baseline_loss_ratio` | `0.001` | Loss ratio of a healthy path, in (0, 1). A component is suspected only for loss beyond it |
| `analyzer_localization_min_confidence` | `0.95` | Posterior probability, in [0.5, 1), that a suspect needs to be reported as localized; below it the finding lists the candidates |
| `analyzer_localization_max_paths_per_window` | `200000` | Cap on the paths kept per window. It bounds the memory: about 57 bytes per path and retained window for a real fabric, and at most 100 bytes per path of the cap plus 1 MiB per window whatever the reports hold, with at most `analyzer_localization_windows` + 6 windows retained (at most 220 MiB at the defaults). One agent holds at most a quarter of a window, and at most 8192 paths |
| `analyzer_metrics_cardinality_limit` | `20000` | Maximum attribute sets per analyzer metric instrument; extra sets fold into one `otel.metric.overflow="true"` series. `rpingmesh.analyzer.slo_violations_total` can need up to 4 × T × (T−1) series for T ToRs, all at once in a wide outage; the default covers about 70 ToRs. `0` keeps the OTel SDK default (2000); otherwise at least 2000 |
| `otel_collector_addr` | `localhost:4317` | OTLP/gRPC collector for analyzer metrics |
| `otel_collector_tls_enabled`, `otel_collector_tls_ca_file`, `otel_collector_tls_server_name`, `otel_collector_bearer_token_file` | `false`, `""`, `""`, `""` | As for the agent; see [OTLP export security](#otlp-export-security) |
| `log_level`, `log_format` | `info`, `console` | As for the agent |
| `tls_mode` | `disabled` | `disabled`, `tls`, or `mtls` |
| `tls_cert_file`, `tls_key_file` | `""` | Server certificate and key (`tls`, `mtls`) |
| `tls_ca_file` | `""` | CA that signed the agents' client certificates (`mtls`) |

The controller also accepts `tls_server_name` for symmetry with the agent but
ignores it.

`analyzer_sla_loss_ratio` and `analyzer_sla_network_rtt_p99_ns` are the
deprecated names of the two cluster thresholds. They still work from the file,
the `RPINGMESH_ANALYZER_SLA_*` environment variables and the
`--analyzer-sla-*` flags, and the controller logs a warning at startup for
each one in use; when an old and a new name are both set, the new one wins.
The old names are removed in the next minor release.

The RNICs without a ToR form one shared virtual rack. Their ToR-mesh pinglist
is capped by `unspecified_mesh_max_targets` so that a fleet that forgot to set
`tor_id` does not turn into an all-to-all mesh. The cap applies after the
same-host, address-family, and plane filters; a named ToR's mesh is never
capped.

## TLS

Controller–agent gRPC is plaintext by default, and both binaries log a warning
at startup in that mode. Set the same `tls_mode` on both sides to enable
transport security. The `tls_*` keys cover only this connection; the metric
export to the OpenTelemetry Collector has its own keys (see
[OTLP export security](#otlp-export-security)).

| Mode | Controller needs | Agent needs | Authentication |
|------|------------------|-------------|----------------|
| `tls` | `tls_cert_file`, `tls_key_file` | `tls_ca_file` | Agent verifies the controller |
| `mtls` | `tls_cert_file`, `tls_key_file`, `tls_ca_file` | `tls_cert_file`, `tls_key_file`, `tls_ca_file` | Both sides verify each other |

Use `mtls` in production. One CA may sign both the server and the client
certificates. Missing or unreadable files fail validation at startup. Server
certificate verification cannot be disabled, and certificates are loaded once,
so rotating them requires a restart.

Without `mtls` the controller cannot tell agents apart, so it bounds what any
client can do instead:

- Requests over 1 MiB, registrations of more than 256 RNICs, and reports of
  more than 1024 path summaries are rejected. GIDs and IP addresses must
  parse, and string fields are limited to 255 bytes. Summaries with oversized
  fields or a window starting more than 10 minutes in the future are dropped.
- A GID registered by another `agent_id` is not taken over while that row is
  active (updated within `active_threshold_sec`). The registration succeeds
  for the agent's other RNICs, and the controller logs the skipped GIDs. A
  genuine move, such as a renamed host or an RNIC moved to another host, takes
  effect on a heartbeat once the old row is inactive.
- The agent accepts a probe ACK only from the GID and QPN of the responder it
  probed, and keeps at most 4096 targets from one pinglist response.

These limits do not authenticate anyone. A client that can reach the
controller can still read the registered topology and register GIDs that no
active agent holds.

## OTLP export security

The agent's metrics and the controller's analyzer metrics go to
`otel_collector_addr` over OTLP/gRPC. Both binaries secure that connection
with the same four keys:

| Key | Default | Description |
|-----|---------|-------------|
| `otel_collector_tls_enabled` | `false` | Use TLS and verify the collector's certificate chain and host name. `false` keeps plaintext gRPC, the behavior of earlier releases. Only boolean values are accepted: `yes` or `on` is an error, not `false` |
| `otel_collector_tls_ca_file` | `""` | PEM bundle of the CAs that sign the collector's certificate; empty uses the system roots (the controller's container image includes them) |
| `otel_collector_tls_server_name` | `""` | Name verified against the certificate and sent as SNI; empty uses the host in `otel_collector_addr`. Set it when that is an IP address or a name the certificate does not carry |
| `otel_collector_bearer_token_file` | `""` | Absolute path of a file holding a bearer token, sent as `authorization: Bearer <token>` with every export; empty sends none |

Certificate verification cannot be disabled. A failed handshake fails the
export, and the exporter never retries in plaintext, whatever the
`OTEL_EXPORTER_OTLP_*` environment variables say. Export failures, such as a
rejected token or an unverifiable certificate, are reported by the
OpenTelemetry SDK on stderr (the journal under systemd) and do not stop
probing.

Both binaries refuse to start, with an error that names the key and the file,
when:

- `otel_collector_tls_enabled` is not a boolean;
- a token file, CA file or server name is set without
  `otel_collector_tls_enabled: true` (the token is never sent over plaintext);
- `OTEL_EXPORTER_OTLP_HEADERS` or `OTEL_EXPORTER_OTLP_METRICS_HEADERS`, which
  the exporter also honors, sets an `authorization` header while TLS is off,
  or while a token file is set (the request would carry two tokens). Other
  headers in these variables keep working;
- the CA file is unreadable or holds no PEM certificate;
- the token file path is relative (the value is then not echoed, in case it
  is the token itself), or the file is unreadable, empty, larger than 16 KiB,
  or contains whitespace, control or non-ASCII characters inside the token.

These checks run whenever the keys are set, even with `metrics_enabled: false`
or `analyzer_enabled: false`.

**The token.** The token is read only from the file, never from YAML, an
environment variable or a flag, so it does not appear in the configuration or
on the command line. The file holds the token alone, without the `Bearer`
scheme; surrounding whitespace such as a trailing newline is ignored. Neither
binary logs the token or puts it in an error: logs and errors show at most the
file's path and whether TLS and a token are configured. Keep the file readable
by the service only (for example owner `rpingmesh`, mode `0400`, or owner
`root`, group `rpingmesh`, mode `0440`); a binary logs a warning when the file
grants any permission to users outside its owner and group. Under systemd 248
or later, pass it as a credential instead, so the source file can stay readable
by root only. The drop-ins
`packaging/systemd/rpingmesh-{agent,controller}.service.d/30-otel-collector-token.conf`,
which the packages ship under `/usr/share/doc/rpingmesh-*/examples/`, do this:

```ini
[Service]
LoadCredential=otel-collector-token:/etc/rpingmesh/otel-collector-token
Environment=RPINGMESH_OTEL_COLLECTOR_BEARER_TOKEN_FILE=%d/otel-collector-token
```

**Changing the CA bundle or the token requires a restart.** Both are read once
at startup. To rotate the token without losing data, make the Collector
accept the new token while it still accepts the old one, replace the token
file and restart every agent and the controller, then retire the old token.
To rotate the Collector's CA, distribute a bundle holding both CAs and restart
the senders before the Collector switches certificates.

### Migrating to TLS and authentication

A Collector that requires TLS or a token rejects every sender that is not yet
configured for it. Change the senders first, and make the Collector strict only
after all of them have moved:

1. **Prepare.** Issue the Collector a server certificate for the name the
   senders will verify, and put the CA bundle (unless a public CA signed the
   certificate) and the token file on every agent host and the controller
   host.
2. **Add a TLS receiver next to the plaintext one.** Give the Collector a
   second OTLP/gRPC receiver with TLS but without authentication, on another
   port, in the same metrics pipeline. For example, with
   `opentelemetry-collector-contrib`:

   ```yaml
   receivers:
     otlp:                    # existing plaintext receiver, removed in step 4
       protocols:
         grpc:
           endpoint: 0.0.0.0:4317
     otlp/tls:
       protocols:
         grpc:
           endpoint: 0.0.0.0:4319
           tls:
             cert_file: /etc/otelcol/collector.crt
             key_file: /etc/otelcol/collector.key
   service:
     pipelines:
       metrics:
         receivers: [otlp, otlp/tls]
   ```

3. **Move the senders.** On the controller and on the agents, a few hosts at a
   time, point `otel_collector_addr` at the TLS receiver, set
   `otel_collector_tls_enabled: true`, `otel_collector_tls_ca_file` and
   `otel_collector_tls_server_name` as needed, and
   `otel_collector_bearer_token_file`, then restart. The token is sent before
   the Collector checks it, which is harmless. An invalid setting stops the
   binary at startup, and an agent that does not start does not probe, so try
   a few hosts first. Check that their series keep updating and that their
   journals show no export errors. Until step 4, reverting these settings and
   restarting rolls a host back.
4. **Make the Collector strict.** Once the plaintext receiver accepts no more
   data points (the Collector's own `otelcol_receiver_accepted_metric_points`
   metric, `..._total` in some Collector versions, labelled by `receiver`),
   require the token on the TLS receiver and
   remove the plaintext one:

   ```yaml
   extensions:
     bearertokenauth:
       filename: /etc/otelcol/rpingmesh-token
   receivers:
     otlp/tls:
       protocols:
         grpc:
           endpoint: 0.0.0.0:4319
           tls:
             cert_file: /etc/otelcol/collector.crt
             key_file: /etc/otelcol/collector.key
           auth:
             authenticator: bearertokenauth
   service:
     extensions: [bearertokenauth]
     pipelines:
       metrics:
         receivers: [otlp/tls]
   ```

A deployment that only adds a token to an existing TLS connection follows the
same order: configure the token on every sender first, then enable the
authenticator.

## Self-protection

With `self_protection_enabled: true`, a watchdog samples the agent's memory
(`runtime/metrics`, the same accounting as `GOMEMLIMIT`) and CPU time
(`getrusage`) every `watchdog_interval_sec`. While either resource is above its
threshold, the watchdog moves a probe-rate multiplier one step per interval
down the ladder `1.0 → 0.5 → 0.25 → 0.1`, and moves it back up once usage
drops below 75% of the threshold. The multiplier scales every Prober's
per-target caps.

- Memory throttling starts at `throttle_memory_ratio × max_memory_mb` and is
  active only when `max_memory_mb > 0`.
- CPU throttling starts at `throttle_cpu_percent` of the cores the process may
  use (`GOMAXPROCS`).

The multiplier never reaches 0: an agent that stops probing would create a
monitoring blind spot, so self-protection slows probing but never stops it.
The agent logs a warning when throttling starts and when it fully recovers,
and exports the multiplier as `rpingmesh.agent.self_throttle`.
