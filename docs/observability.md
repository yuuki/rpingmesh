# Observability

[Metrics](#metrics) · [Dashboards and alerts](#dashboards-and-alerts) · [Logs](#logs)

## Metrics

Agent metrics:

| Metric | Type | Description |
|--------|------|-------------|
| `rpingmesh.network_rtt_ns` | Histogram | Network RTT of successful probes |
| `rpingmesh.prober_delay_ns` | Histogram | Prober processing delay |
| `rpingmesh.responder_delay_ns` | Histogram | Responder processing delay |
| `rpingmesh.probe_total` | Counter | Recorded probes |
| `rpingmesh.probe_success_total` | Counter | Probes with a valid RTT |
| `rpingmesh.probe_failed_total` | Counter | Failed or invalid probes, by `reason` |
| `rpingmesh.probe_invalid_total` | Counter | The `reason="invalid_rtt"` probes, by rejection `kind` (see [6-timestamp protocol](architecture.md#6-timestamp-protocol)) |
| `rpingmesh.event_ring_dropped_total` | Counter | Completion events dropped because an event ring was full, by `ring` (`prober`, `responder`) |
| `rpingmesh.event_ring_occupancy_max` | Gauge | Highest number of events waiting in a ring since the previous export, by `ring`; the fullest ring of all devices |
| `rpingmesh.event_ring_capacity` | Gauge | Events a ring holds (`event_ring_capacity` rounded up to a power of two), by `ring` |
| `rpingmesh.agent.hw_timestamps` | Gauge | `1` when a queue reads NIC hardware timestamps, `0` when it falls back to software timestamps, by `rdma_device` and `queue` (`prober`, `responder`) |
| `rpingmesh.agent.self_throttle` | Gauge | Self-protection multiplier (`1.0` = unthrottled); exported only with self-protection enabled |

With `service_tracing_enabled`, the agent also exports:

| Metric | Type | Description |
|--------|------|-------------|
| `rpingmesh.service.network_rtt_ns`, `prober_delay_ns`, `responder_delay_ns`, `probe_total`, `probe_success_total`, `probe_failed_total`, `probe_invalid_total` | as above | The same instruments for probes sent along traced service flows, with the same attributes and optional `service`. Service probes never count in the `rpingmesh.*` cluster instruments |
| `rpingmesh.agent.service_trace_active` | Gauge | `1` while the eBPF tracer is attached, `0` when service tracing is degraded |
| `rpingmesh.agent.service_qps_unbound` | Gauge | Existing connected-transport user QPs without a usable recovered address vector; by `source_rdma_device`, excluded from probe targets |
| `rpingmesh.agent.service_connections` | Gauge | Connected application queue pairs traced on a local RNIC, by `source_rdma_device` and optional `service` |
| `rpingmesh.agent.service_flows` | Gauge | Distinct traced flows by `source_rdma_device`, optional `service`, and `state`. Each flow has one of the four states below |
| `rpingmesh.agent.service_trace_events_total` | Counter | Queue pair lifecycle events, by `kind` (`create`, `connect`, `reset`, `destroy`, `context_close`, `unknown_qp`) |
| `rpingmesh.agent.service_trace_dropped_total` | Counter | Events lost before reaching the connection table, by `reason` (`ring_buffer`, `parse`, `decode`) |

The agent classifies each `service_flows` entry in this order.

- `local` covers GIDs of this host, including the source RNIC itself.
- `family_mismatch` covers other GIDs whose address family differs from
  the device's probing GID.
- `probed` means a probe target is available, including a cached target
  retained after a failed refresh.
- `unresolved` means no target is available for a remaining flow. The
  registration may be missing or stale, the controller may have excluded
  a peer the agent could not identify as local, or the lookup may have
  failed. The agent retries these flows after one minute.

`probed` and `unresolved` include zero counts. The agent exports `local`
and `family_mismatch` only for positive counts. Allow up to four series
per active device and service pair, including `_unspecified` when in use.
Without service labels, count each device once. For N pairs, a
`metrics_cardinality_limit` of at least 4 × N + 1 leaves room for the
SDK's reserved overflow series. For example, 512 pairs can need 2049,
above the default of 2000. Overflow can cause gauge totals to undercount.

Probe metrics carry these attributes:

- `source_tor`, `target_tor`: ToR IDs, or `unspecified` for an RNIC without a
  ToR. `rpingmesh.prober_delay_ns` omits `target_tor` unless
  `metrics_prober_delay_target_tor` is `true`.
- `source_rdma_device`, `source_netdev`: the local RNIC that sent the probe
  (for example `mlx5_0` and `ens1f0`), or `unspecified` when unknown.
- `reason` (on `probe_failed_total` only): `timeout`, `send_error`,
  `invalid_rtt`, or `unknown`.
- `kind` (on `probe_invalid_total` only): one of the seven rejection kinds.

Analyzer metrics, exported by the controller with
`service.name=rpingmesh-analyzer`:

| Metric | Type | Attributes | Description |
|--------|------|-----------|-------------|
| `rpingmesh.analyzer.path_summaries_total` | Counter | — | Ingested per-path window summaries |
| `rpingmesh.analyzer.slo_violations_total` | Counter | `network` (`cluster`, `service`), `source_tor`, `target_tor`, `kind` (`loss`, `rtt`) | Detected SLO violations; `network` separates the controller's pinglist paths from the paths of traced service flows |

With `analyzer_localization_enabled`, the analyzer also exports:

| Metric | Type | Attributes | Description |
|--------|------|-----------|-------------|
| `rpingmesh.analyzer.localization_suspects` | Gauge | `kind` (`loss`), `state` (`localized`, `ambiguous`, `not_localizable`), `component`, and the `tor`, `spine_group` and `rail` that apply | Components currently suspected. A series exists only while its finding lasts |
| `rpingmesh.analyzer.localization_suspect_confidence` | Gauge | the same | Highest relative model score (0 to 1, uncalibrated) among the suspects of the attribute set |
| `rpingmesh.analyzer.localization_runs_total` | Counter | — | Evaluations, one per change of the evidence |
| `rpingmesh.analyzer.localization_dropped_paths_total` | Counter | — | Path summaries left out because a window reached `analyzer_localization_max_paths_per_window` or its memory budget, or one agent its share of a window |
| `rpingmesh.analyzer.localization_refused_summaries_total` | Counter | `reason` (`foreign`, `unrecorded`, `implausible`, `out_of_range`, `unattributable`, `stale_qpn`) | Path summaries refused as evidence. `stale_qpn` indicates a target queue mismatch or mixed queues. `foreign`: the source RNIC is not registered to the reporting agent with this controller. `unrecorded`: the same while the controller's record of registrations (at most 262144 RNICs) is full, so the reporter may be an agent that could not be recorded. A steady rate means that fault localization gets less evidence than the agents send, or none |

`component` is `rnic`, `host`, `tor`, `tor_uplink`, `spine_group`, `rail`,
`fabric` or `background`. A suspected RNIC is counted under its ToR, and a
suspected host carries no location; their GID and agent ID are in the
finding's log line only. `spine_group` and `rail` take their values from the
topology file. Without localization enabled, none of these instruments
exists.

By default no metric carries a GID or any other identity of the destination
RNIC, because a fabric with thousands of RNICs would produce an unbounded number
of series. Per-probe detail, including GIDs, flow labels, and all six
timestamps, is logged at `debug` level instead.

`metrics_target_rnic_labels` opts in to per-destination-RNIC metrics, which
localize loss or latency to one remote RNIC. They are separate instruments
with the prefix `rpingmesh.target_rnic.`, carrying the default attributes
plus `target_hostname`, `target_rdma_device`, and `target_netdev`
(`unspecified` when unknown). The default metrics above are recorded exactly
as before, so the bundled dashboards and alerts are unaffected.

- `counters` exports `rpingmesh.target_rnic.probe_total`,
  `probe_success_total`, `probe_failed_total` (with `reason`), and
  `probe_invalid_total` (with `kind`), which is enough to find the RNIC behind
  a loss or a burst of invalid measurements.
- `all` also exports `rpingmesh.target_rnic.network_rtt_ns`,
  `prober_delay_ns`, and `responder_delay_ns`. Each label set costs about 50
  histogram series, so use it on small fabrics or for a time-boxed
  investigation.
- With the default `metrics_target_rnic_labels_scope: stable`, sampled targets
  carry `_sampled` in all three labels. The controller marks a target as
  sampled (`PingTarget.sampled`) when it re-picks it at random on every
  pinglist refresh: every inter-ToR target, and every target of an untagged
  ToR-mesh larger than `unspecified_mesh_max_targets`. The OTel SDK keeps every
  attribute set it has seen, so labelling them would grow the series count
  over time. An older controller does not set the flag; the agent still
  treats inter-ToR targets as sampled, but a capped untagged mesh is labelled.
  Whether an untagged mesh is sampled is decided on each refresh, so a mesh
  whose size crosses `unspecified_mesh_max_targets` switches its targets
  between their identity and `_sampled`, leaving both sets of series.
- Series are never removed while the agent runs: a target that leaves (a
  replaced host, a renamed netdev) keeps its series until the agent restarts.
- The OTel SDK caps each instrument at 2000 attribute sets per agent by
  default. `metrics_cardinality_limit` can only raise it, because the SDK
  applies one limit to every instrument, including the default ones. When a
  `target_rnic` instrument reaches the cap, further label sets fold into its
  `otel.metric.overflow="true"` series. Because the instruments are separate,
  the default metrics never overflow because of the destination labels. Query
  `{otel_metric_overflow="true"}` to detect it.
- `target_netdev` needs a controller and target agents that report netdevs
  (this release or later); otherwise it is `unspecified`. Upgrade every
  controller before enabling the option: an older controller sharing the
  rqlite database rewrites the RNIC rows it re-registers without the netdev,
  so the label would alternate between the netdev and `unspecified`.

"Estimating the series count" in
[`docs/design/grafana-dashboards.md`](design/grafana-dashboards.md) shows
how to size the metric volume.

The RTT histograms use these bucket boundaries in nanoseconds. They are dense
between 1 and 10 µs, where RoCEv2 RTTs usually fall, and include every
boundary the analyzer uses for its percentiles:

```
100, 250, 500, 1000, 1500, 2000, 2500, 3000, 3500, 4000, 4500, 5000, 6000,
7000, 8000, 9000, 10000, 12500, 15000, 20000, 25000, 50000, 100000, 250000,
500000, 1000000, 2500000, 5000000, 10000000
```

## Dashboards and alerts

The repository contains a local metrics stack: an OpenTelemetry collector
forwards OTLP metrics to VictoriaMetrics, Grafana shows two provisioned
dashboards without custom plugins, and vmalert evaluates the rules in
`deploy/observability/alerts/rpingmesh.rules.yml`. The rules cover probe loss,
black-holed ToR pairs, analyzer SLO violations, probe send errors, event-ring
drops, self-throttling, agents that stop reporting, and broken telemetry or
analyzer pipelines.

```sh
make obs-up       # start the stack; Grafana on localhost:3000 (admin/admin)
make obs-seed     # load synthetic demo data (no RDMA hardware needed)
make obs-verify   # check every dashboard query and alert rule against the seed
make obs-down     # stop the stack and delete its volumes
```

Dashboards are in the "R-Pingmesh" folder, and vmalert listens on
`localhost:8880`. The `admin/admin` login is for this local stack only. To feed
the stack from a real agent or controller, set `otel_collector_addr:
localhost:4317`.

The dashboards and rules match both the underscore metric names produced by a
Prometheus remote-write pipeline (`rpingmesh_probe_total`) and the dotted names
kept by a UTF-8 pipeline (`rpingmesh.probe_total`). The collector must not
append `_total` or unit suffixes, because the instrument names already include
them. [`deploy/observability/README.md`](../deploy/observability/README.md)
describes the required exporter setting, and
[`docs/design/grafana-dashboards.md`](design/grafana-dashboards.md)
describes the dashboards and alerts.

## Logs

Both binaries log to stderr through zerolog, either human-readable
(`log_format: console`) or as one JSON object per line (`log_format: json`).
`scripts/topology/rtt_tor_check.py` reads the JSON form. The JSON field names
are stable but differ by binary: the agent uses snake_case keys (`agent_id`,
`source_tor`), the controller camelCase ones (`listenAddr`, `requesterGID`). Per-probe detail is
logged only at `debug` level; its `Probe result recorded` line carries
`invalid_kind` and `validation_error` for a rejected measurement.

Rejected measurements are also logged at `warn` level, at most once every
10 s, with the kind, the validation error, all six timestamps, the three
derived values, the target host and device, and the number of rejections
suppressed since the previous line. The full count is on
`rpingmesh.probe_invalid_total`. A responder logs a warning, at most every
10 s, when ACK pairs failed after it posted them (a send completion error, or
a second ACK the CQ poller could not post); the prober sees each of them as a
timeout.
