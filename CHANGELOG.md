# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Internal

- Formal verification in Lean 4 (`lean/`, overview in [docs/verification.md](docs/verification.md)). The
  models of the probe life cycle and of the event ring moved there from Quint; their properties are now proved for
  any number of probes, slots and events. Tests record what the prober and the event ring do, and CI
  replays the traces with the transition functions that the proofs are about. The event ring
  has its first test with two threads. No change in behaviour.

## [0.12.0-rc.1] - 2026-12-28

### Added

- Experimental packet-loss localization in the controller (#145), off by default (`analyzer_localization_enabled`; it needs
  `analyzer_enabled`, and the controller does not start with localization
  on and the analyzer off). It pools the probes and losses of all cluster
  paths over the last closed windows (`analyzer_localization_windows`,
  default 4) and names the component that explains the excess over a
  baseline (`analyzer_localization_baseline_loss_ratio`, default 0.001): an
  RNIC, a host, a ToR, a ToR's uplinks, a spine group or a rail. It also
  finds loss that stays below the per-path SLO, such as one lossy uplink
  among several. RTT remains a per-path SLO check only. A finding is
  `localized` (one component whose relative model score reaches
  `analyzer_localization_min_confidence`, default
  0.95), `ambiguous` (the candidates, when several components explain the
  evidence) or `not_localizable` (the scope and its degraded members). The
  localizer never names the faulty member of an ECMP stage. It has been
  validated against a simulated fabric only. See
  [Fault localization](docs/architecture.md#fault-localization) and the
  [design](docs/design/analyzer-phase2-localization.md). The localizer
  filters these cases:
  - one burst: a fault is reported once a third window confirms it, about
    three minutes after it begins with the default 30 s windows;
  - an agent restart: the probes to an RNIC are left out of the evidence
    until 150 s after its agent registered a new responder queue pair.
    Later mismatches with a known queue are counted as `stale_qpn`. Agents
    report `target_qpn=0` for mixed queues while retaining all SLO counts.
    The direction check also filters losses when an RNIC stops answering
    but its own probes succeed.
  - the uplinks of a ToR under a spine group that is itself degraded (a ToR
    with fewer uplinks than its siblings loses more): the group is named,
    with the ToR as a member;
  - loss on all paths of a deployment with one ToR or one spine group: it
    is `not_localizable`.

  Short windows use a closing margin of at most two window lengths.
  A ToR change resets the affected RNIC's evidence. The controller logs
  changes to `silent` even when the same suspect remains open.

  A host that is down, or whose agent is stopped, for longer than the
  evidence span is reported as `host` or `rnic`, with `silent=true` in the
  finding's log line: it does not answer and does not report.
- Evidence for fault localization is taken only from the agent that
  registered a path's source RNIC with the controller process that receives
  the report. Summaries that fail this, that count more probes than their
  window has milliseconds, or whose window is not aligned to its length are
  refused and counted on
  `rpingmesh.analyzer.localization_refused_summaries_total` (attribute
  `reason`), with a warning in the controller's log. Behind a proxy that
  sends an agent's registrations and reports to different controllers,
  every summary is refused and nothing is reported. This is not
  authentication: registration is as open as the controller's port. The
  controller keeps this record of registrations only with fault
  localization enabled, for at most 262144 RNICs; the reports of agents
  that register while it is full are refused with `reason="unrecorded"`.
- With localization enabled, `ReportProbeAnalysis` rejects a report whose `agent_id` is longer than
  255 bytes or holds a NUL byte, as `RegisterAgent` does.
- An optional topology file for fault localization
  (`analyzer_localization_topology_file`, example in `configs/topology.yaml`)
  that states the rail and the spine group of each ToR. Without it, faults
  above the ToRs are reported as not localizable. The controller reads it
  once at startup and exits on a file it cannot interpret in full.
  `scripts/topology/build_device_tor_map.py --format topology` writes the
  ToRs and rails of a rail-optimized fabric, and stops with an error on a
  name the controller would reject.
- Analyzer metrics, exported only with fault localization enabled:
  `rpingmesh.analyzer.localization_suspects` and
  `rpingmesh.analyzer.localization_suspect_confidence` (gauges with the
  attributes `kind`, `state`, `component`, `tor`, `spine_group` and `rail`;
  a series exists while its finding lasts),
  `rpingmesh.analyzer.localization_runs_total`,
  `rpingmesh.analyzer.localization_dropped_paths_total` and
  `rpingmesh.analyzer.localization_refused_summaries_total`. No attribute
  carries a GID or a host: those are in the controller's finding logs. The
  bundled dashboards and alert rules do not use these metrics yet.
- `analyzer_localization_max_paths_per_window` (default 200000) bounds the
  memory of fault localization, together with a budget in bytes per window
  (100 bytes per path of the cap plus 1 MiB) and a share per agent (a
  quarter of a window, at most 8192 paths).

### Changed

- `PATENTS.md` now says that the optional fault localization is a method of
  this project, not the paper's.

### Fixed

- Slow sends no longer stop the inter-ToR and service-tracing probes. When
  every send took as long as the slot interval of the ToR-mesh probes or
  longer (5 ms for 100 targets by default), the prober sent only ToR-mesh
  probes. Types that are due at the same time now take turns.
- A copy of an ACK, which the network can deliver, no longer replaces T5 or T6
  of the first copy while the prober waits for the rest of the probe. The
  network RTT (T5) or the prober delay (T6) was then too large by the delay of
  the copy, and was exported as valid.
- When the network duplicates a probe, the responder answers twice, and the
  prober no longer combines the first ACK of one answer with the second ACK of
  the other. The responder delay and the network RTT were then wrong, and were
  exported as valid. The prober now matches the two ACKs by the T3 that both
  carry, which every released responder sends. A probe succeeds when both ACKs
  of either answer arrive; with only one ACK of each it now times out.
- The CQ poller now wakes the Go consumer, and checks whether the agent is
  stopping, after each poll of up to 32 completions. It did both only once
  the completion queue was empty. While completions arrived as fast as they
  were read, the consumer could sleep until the event ring dropped events, and
  the agent could not stop. The flag that tells Go whether the queue uses
  completion events is now read without a data race.
- A failed send no longer silences a queue for good. It can stop the send
  queue of a UD queue pair (state SQE), which then fails every later send, so
  the responder answered no probe, or the prober sent none, until the agent
  restarted. The CQ poller now moves the queue pair back to RTS and logs a
  warning. A queue pair in the error state (ERR) is still not repaired; this
  is logged once.

## [0.11.1] - 2026-12-12

### Changed

- `rpingmesh.agent.service_flows` has two more `state` values, and
  `unresolved` no longer includes them (#155). A traced flow whose remote GID
  belongs to an RDMA device of the same host is reported as `local`, and one
  whose remote GID is of another address family than the agent's probing GID
  as `family_mismatch`. Alerts on `unresolved` may see lower counts. This
  state still covers missing or stale registrations, controller exclusions
  the agent missed and failed lookups without a cached target.
- The two new states are emitted only for positive counts. With service
  labels enabled, budget up to four `service_flows` series per active
  device and service pair plus one reserved overflow series. Raise
  `metrics_cardinality_limit` if needed to avoid losing gauge values.
- The agent skips controller lookups and retries for local and cross-family
  flows. It checks the address family of its probing GID and reads the GID
  tables of all RDMA devices in sysfs at every `pinglist_update_interval_sec`.
  It keeps the previous set on read errors. The `Rebuilt service tracing
  targets` log has `local` and `family_mismatch` counts, and the controller's
  `Resolved service tracing targets` log an `excluded` count next to
  `unregistered`.
- Require Go 1.27.5 or later, the security release of 2026-12-08
  (`encoding/json`, `encoding/json/v2`, `mime`, `mime/multipart` and
  `net/http`), and build with Zig 0.17.1.
- Update Go module dependencies: OpenTelemetry Go v1.48.0 (semantic
  conventions v1.45.0 for the resource, as the SDK requires),
  `go.opentelemetry.io/proto/otlp` v1.12.0, `google.golang.org/grpc` v1.86.0,
  `github.com/jackc/pgx/v5` v5.13.0 and `golang.org/x/sys` v0.51.0. The
  development tools pinned in the `Makefile` move to golangci-lint v2.16.0,
  govulncheck v1.11.0, zizmor 1.33.1 and gh-actions-lock v0.5.1.
- The README now links to [guides](README.md#documentation) for setup,
  configuration, deployment, observability, architecture and development.

### Removed

- The archived previous implementation under `legacy/` (a separate Go
  module) and its `Legacy Tests` workflow. It was frozen, unsupported and not
  part of any release; the implementation at the repository root is
  unchanged.
- The controller's in-memory ring of recent analyzer windows. Nothing read
  it, and it kept up to 20 windows of 8192 path summaries each. The
  configuration key `analyzer_window_retention` is still accepted and
  validated, but it has no effect.

### Fixed

- The controller no longer shows a database password in its startup log or
  its errors for a `database_uri` that libpq and pgx would read as a
  keyword/value connection string (`host=db.example options=-cx://y
  password=...`), which the controller rejects, or in which net/url starts
  the query in the user information (`http://rqlite.example?@x&password=...`).
  Of such a string only the scheme is shown now, as it is when a port is not
  decimal digits (`postgres://rpm:...` with `@host` forgotten) or when a
  `password=` is written outside the query parameters
  (`postgres://db.example/rp;password=...`). Other URIs are shown as before,
  with their passwords masked.
- `PATENTS.md` no longer says that eBPF-based service tracing is not
  implemented; it shipped in 0.9.0. Only topology-aware fault localization
  remains unimplemented.

## [0.11.0] - 2026-11-11

### Added

- PostgreSQL as an alternative to rqlite for the controller's RNIC registry
  (#136). The scheme of `database_uri` selects the backend: `http://` or
  `https://` for rqlite, as before, and `postgres://` or `postgresql://` for
  PostgreSQL 15 or later. The URI takes pgx's connection parameters, and
  unset values come from the libpq environment variables, such as
  `PGPASSFILE`; the example drop-in `40-postgresql-pgpass.conf` passes a
  password file as a systemd credential. On startup the controller creates or
  migrates the table under an advisory lock, issuing DDL only for what is
  missing, so a role with row privileges suffices once the table exists, and
  without waiting more than 2 s for a lock. It warns when the server is not
  authenticated by TLS (`sslmode` other than `verify-full`, or `verify-ca`
  without `sslrootcert`, outside Unix sockets and loopback). A registration
  aborted by a deadlock or a serialization failure is retried.
  See README "Using PostgreSQL". `make test-e2e-controller` runs the suite
  against both backends.

### Fixed

- A host, RDMA device or netdev name that is not valid UTF-8 (Linux accepts
  such names) no longer breaks the agent: its registration request failed to
  marshal, so the agent never registered, and every OTLP metric export
  failed, so all of its metrics were lost. Such bytes are now sent as U+FFFD
  in the registration and in metric attributes; the agent still uses the
  raw names for its sysfs lookups.

### Changed

- Require Go 1.27.4 or later, the security release of 2026-11-10 (a race in
  `net/http`'s `MaxBytesReader`, and code execution at build time through
  cgo flags and directives).
- Update Go module dependencies: `golang.org/x/sys` v0.50.0,
  `golang.org/x/text` v0.44.0, `golang.org/x/sync` v0.25.0, and the
  `google.golang.org/genproto/googleapis` modules.
- The controller logs `database_uri` with its password masked, and quotes it
  masked in configuration errors. `database_uri` must now use one of the
  schemes above; any other was already unusable. While the database is not
  ready at startup, the controller logs `Registry database not ready;
  retrying` instead of `rqlite not ready; retrying`.
- `RegisterAgent` rejects a NUL byte in a free-form field (`agent_id`,
  `hostname`, the ToR, plane, device and netdev names), and `GetPinglist`
  in `tor_id`, with `InvalidArgument`, whichever the backend. PostgreSQL
  cannot store NUL, and a real name never contains one.
- Development tooling: `make check` (the pre-PR gate), `lint`
  (golangci-lint), `lint-actions` (actionlint and zizmor), `test-race`,
  `test-fuzz`, `test-integration`, `bench` and `vuln`; Go fuzz targets for
  the decoders of external input, goroutine-leak checks and fault-injection
  tests for unresponsive controllers and rqlite nodes; CI jobs for lint,
  fuzzing and the workflow audit, a CodeQL and govulncheck workflow,
  Dependabot, and every GitHub Action pinned to a commit. `make test` now
  also covers `internal/agent/servicetrace`, as documented.
- GitHub Actions: the actions the workflows use, transitive ones included,
  are pinned in the workflow dependency lockfile
  `.github/workflows/actions.lock`, and the workflows name them by release
  tag; `make lint-actions` checks the lockfile (`gh actions-lock --verify` in
  CI) and `make lock-actions` updates it after a `uses:` line changed.

## [0.10.0] - 2026-11-05

### Added

- TLS and bearer-token authentication for the OTLP metric export of the agent
  and of the controller's analyzer (#122), with four keys shared by both
  binaries: `otel_collector_tls_enabled`, `otel_collector_tls_ca_file`
  (empty uses the system roots), `otel_collector_tls_server_name` (empty uses
  the host in `otel_collector_addr`) and `otel_collector_bearer_token_file`.
  The defaults keep plaintext gRPC without authentication. With TLS the
  collector's certificate chain and host name are verified and a failed
  handshake never falls back to plaintext. The token is read only from a
  file given by an absolute path, such as a systemd credential, never
  appears in logs or errors, and is attached as per-RPC credentials that
  gRPC refuses to send without transport security. A non-boolean
  `otel_collector_tls_enabled`, a token, CA file or server name without TLS,
  and an unreadable or malformed CA or token file fail startup. The CA
  bundle and the token are read once at startup, so changing them requires
  a restart. The new `30-otel-collector-token.conf` systemd drop-ins
  (shipped as examples) pass the token as a credential, and README "OTLP
  export security" describes the staged migration: senders first, the
  Collector's authentication requirement last. These keys are independent of
  the controller–agent `tls_*` keys.
- The controller container image (`Dockerfile.controller`) installs
  `ca-certificates`, so a TLS export without `otel_collector_tls_ca_file`
  can verify the collector against the system roots.

### Changed

- Both binaries refuse to start when `OTEL_EXPORTER_OTLP_HEADERS` or
  `OTEL_EXPORTER_OTLP_METRICS_HEADERS` sets an `authorization` header while
  `otel_collector_tls_enabled` is false (the header would travel in
  plaintext, which earlier releases did), or together with
  `otel_collector_bearer_token_file`. Other headers in these variables are
  unaffected. See README "Upgrading".

### Deprecated

- The `analyzer_sla_*` keys deprecated in 0.9.0, with their flags and
  environment variables, still work in this release with the startup
  warning. They are removed in the next minor release.

## [0.9.0] - 2026-11-04

### Added

- Service tracing (the paper's section 4.2.2), opt-in with
  `service_tracing_enabled`. The agent loads an eBPF program (cilium/ebpf,
  compiled ahead of time with bpf2go and committed) that attaches kprobes to
  the uverbs entry points and parses the QP create, modify and destroy
  commands of the uverbs user-space ABI, so it works with any RDMA stack,
  including out-of-tree ones without module BTF. Traced RC/UC/XRC
  connections become `SERVICE_TRACING` probe targets, each probed with the
  flow's effective flow label (the kernel's `rdma_get_udp_sport` convention)
  so the probe takes the service flow's ECMP path, at an aggregate rate per
  RNIC (`service_tracing_probe_rate_per_second`, default 100) with passes
  spaced by `service_tracing_probe_interval_ms` (default 10). Results are
  recorded on the new `rpingmesh.service.*` instruments; the tracer's state
  is on `rpingmesh.agent.service_trace_active`, `service_connections`,
  `service_flows`, `service_trace_events_total` and
  `service_trace_dropped_total`. A tracer that cannot start (no Linux, no
  kernel BTF, missing `CAP_BPF`/`CAP_PERFMON`, `ib_uverbs` not loaded) is
  logged and the agent continues without it.
- `GetTargetRnicInfo` controller RPC, resolving the destination GIDs of
  traced flows into probe targets, and `PinglistType.SERVICE_TRACING`.
- The controller's analyzer evaluates the service network apart from the
  cluster network, as the paper's Analyzer does. The agent's path aggregator
  keys its windows by (source RNIC, target RNIC, pinglist type) and reports
  the type in the new `PathSummary.pinglist_type`; `SERVICE_TRACING`
  summaries are judged against the new `analyzer_service_slo_loss_ratio` and
  `analyzer_service_slo_network_rtt_p99_ns` thresholds (defaults equal to the
  cluster ones) and their findings carry `network="service"`.
  `rpingmesh.analyzer.slo_violations_total` (see Changed) gains a `network`
  attribute (`cluster` or `service`); the committed dashboards and the
  `RpingmeshSLOViolation` rule group by it, and the ToR pair drilldown gets
  a service-network row (success ratio, probe rate, RTT quantiles, failure
  reasons from `rpingmesh.service.*`). Agents report service summaries only
  to a controller that answers registration with `service_path_summaries`,
  checked both when results enter the analysis branch and when summaries
  are sent, so an older controller (or one downgraded while the agent runs)
  never judges them as cluster paths; upgrade the controller first.
- `analyzer_metrics_cardinality_limit` (default 20000) raises the OTel
  SDK's per-instrument cap of 2000 attribute sets for the analyzer, whose
  violation counter can need `4 × T × (T−1)` series for T ToRs now that it
  carries `network`.
- Service tracing recovers queue pairs that exist before the tracer starts
  (`rpingmesh.agent.service_qps_unbound` counts those without a usable
  address vector) and reconciles only the devices the agent inventoried.
- Optional bounded service identity labels: `service_tracing_service_labels`
  maps cgroup v2 paths to a fixed label set, reported as the optional
  `service` attribute on the service instruments. The default `[]` disables
  the attribute.
- Optional tracing of kernel ULP connections (NVMe-oF, NFS/RDMA, Lustre) with
  CO-RE probes, behind `service_tracing_kernel_ulp_enabled` (default
  `false`; needs `/sys/kernel/btf/ib_core`). A failure keeps uverbs tracing
  active. Kernel connections carry no PID or cgroup attribution.
- `cmd/dc-trace`, an experimental, opt-in Linux diagnostic collector for
  libmlx5 and UCX direct DC (dynamically connected) send submissions. DC is
  not part of the service-probe source; see
  `docs/design/ebpf-service-tracing.md`.
- `make generate-bpf` / `make check-bpf`, a systemd drop-in granting
  `CAP_BPF` and `CAP_PERFMON`
  (`packaging/systemd/rpingmesh-agent.service.d/10-service-tracing.conf`,
  shipped as an example by the agent package), and a soft-RoCE e2e test that
  traces `ibv_rc_pingpong`.

### Security

- The agent accepts a probe ACK only when its source GID and QPN are those of
  the responder it probed, so a host that guesses a sequence number cannot
  complete another target's probe with forged timestamps. Dropped ACKs
  (unknown sequence number or unexpected source) are reported as one
  rate-limited Warn summary instead of one log line each.
- The controller validates registrations: at most 256 RNICs, parseable GIDs
  and IP addresses, and string fields of at most 255 bytes. It no longer lets
  one `agent_id` take over a GID whose row another agent refreshed within
  `active_threshold_sec`.
- The controller caps inbound gRPC messages at 1 MiB and probe analysis
  reports at 1024 summaries. It drops summaries with oversized fields or a
  window starting more than 10 minutes in the future.
- `GetTargetRnicInfo` looks up its GIDs in batched `IN (...)` queries instead
  of one rqlite query per GID.
- The agent keeps at most 4096 targets from one pinglist response.

### Fixed

- The agent's analysis reporter sends its periodic reports on a goroutine
  of their own. A send is a synchronous RPC; on the drain loop it stopped
  the reporter from reading results for its duration, and the fan-in's
  non-blocking tee then dropped results once its channel filled, which at
  service-tracing rates took a second or two of controller latency.
- Each queue posts 256 receive buffers instead of 32, and its CQ holds 512
  completions instead of 256. A UD datagram that finds no posted receive is
  dropped silently, so a burst that arrived while the CQ poller slept (ACK
  pairs from many targets, or probes from many probers) was counted as
  probe loss. This made `TestResponderAckPairBurst` flaky on soft-RoCE.

### Changed

- The analyzer's quality targets are called SLOs, and the per-path loss ratio
  and p99 network RTT they are checked against SLIs, instead of "SLA": an SLA
  is a customer contract, these are internal objectives. The public
  identifiers follow the vocabulary:
  - the controller keys `analyzer_sla_loss_ratio` and
    `analyzer_sla_network_rtt_p99_ns` are now `analyzer_slo_loss_ratio` and
    `analyzer_slo_network_rtt_p99_ns` (flags `--analyzer-slo-*`, environment
    `RPINGMESH_ANALYZER_SLO_*`), matching the `analyzer_service_slo_*` keys
    added above;
  - the counter `rpingmesh.analyzer.sla_violations_total` is now
    `rpingmesh.analyzer.slo_violations_total`, with no alias: the old name
    is no longer emitted, so update dashboards and alert rules that read it
    when upgrading the controller. The committed dashboards and alert rules
    read the new name, and the `RpingmeshSLAViolation` rule is now
    `RpingmeshSLOViolation`;
  - `ProbeAnalysisAck.sla_violations` is now `slo_violations`. The field
    number is unchanged, so the wire format is identical and agents and
    controllers of different versions interoperate; only the generated Go
    field (`SloViolations`) and the proto JSON name change.

### Deprecated

- The old `analyzer_sla_*` keys, with their flags and environment variables,
  keep working for one minor release: a value set under an old name feeds the
  new key when the new one is not set, the new key wins when both are, and
  the controller logs a warning at startup for every old name in use. The
  aliases are removed in the next minor release: rename the keys before
  upgrading to it.

## [0.8.0] - 2026-10-22

### Fixed

- The CQ poller routes send and receive completions by `wr_id`, not by the
  opcode. libibverbs defines the opcode only for successful completions, so
  an error completion with an unset opcode read as a send: a flushed receive
  could free a send slot that still had a work request in flight, and a send
  error completion could leave a synchronous sender waiting out its timeout
  or leak an asynchronous ACK pair's slot without counting it in
  `async_ack_failures`. Send work requests now carry a flag bit in their
  `wr_id`.

### Changed

- Require Go 1.27.3 or later.
- The agent rejects an unknown `log_level` at startup, as the controller
  already did, instead of falling back to `info` with a warning.
- `PingTarget.source_port` and `priority` are marked deprecated in the proto.
  The controller still fills them, and no agent reads them.
- The README documents the list syntax per configuration source and that
  JSON log keys are snake_case on the agent and camelCase on the controller.
- Internal refactoring with no change to metric names, units, attributes, or
  the wire format: the Zig library (a leaf `wire.zig` for the probe codec,
  shared send-slot preparation, unified receive-completion handling,
  dead-code removal, ABI constants read from `rdma_bridge.h`), the agent (one
  struct per RNIC, shared component lifecycle), the controller, the
  configuration loader (one key table per binary), and the telemetry
  instruments.

### Removed

- The synchronous ACK exports `rdma_send_first_ack` and
  `rdma_send_second_ack`, and the Go wrappers `Queue.SendFirstAck` and
  `Queue.SendSecondAck`. Only tests used them; the responder answers probes
  with `rdma_send_ack_pair`.

## [0.7.0] - 2026-10-21

### Added

- `rpingmesh.probe_invalid_total` (and `rpingmesh.target_rnic.probe_invalid_total`
  with `metrics_target_rnic_labels`) splits the `reason="invalid_rtt"`
  failures by why the measurement was rejected: `kind` is one of
  `missing_timestamp`, `negative_network_rtt`, `network_rtt_too_large`,
  `negative_responder_delay`, `responder_delay_too_large`,
  `negative_prober_delay`, or `prober_delay_too_large`. Rejected measurements
  are also logged at `warn` level, at most once every 10 s, with the kind, the
  validation error, and all six timestamps, and the debug `Probe result
  recorded` line carries `invalid_kind` and `validation_error`.
- `rpingmesh.agent.hw_timestamps` reports per queue (`rdma_device`, `queue`)
  whether it reads NIC hardware timestamps (1) or software timestamps (0).
  The `Prober started` and `Responder started` lines log `device` and
  `hw_timestamps`, and the agent warns at startup about every queue that uses
  software timestamps.
- `rpingmesh.event_ring_occupancy_max` (the highest ring fill level since the
  previous export) and `rpingmesh.event_ring_capacity`, by `ring`, show a
  ring filling up before it drops events.
- Agent option `event_ring_capacity` (default 1024) sizes the prober and
  responder event rings.
- The README documents the agent's CPU budget and how a CPU quota shows up
  in the metrics.
- `PATENTS.md` records third-party patent information known to the
  maintainers, including the Chinese application CN118984289A, whose
  inventors include authors of the R-Pingmesh paper. It is informational
  only and adds no conditions to the license.

### Changed

- The responder no longer blocks on send completions. It posts the first ACK
  of each probe and returns; the Zig CQ poller posts the second ACK, which
  carries T4, as soon as the first ACK's send completion arrives. Before, the
  goroutine that drains the responder's event ring spin-waited for two send
  completions per probe, so slow completions (for example under a CPU quota
  on a busy host) stalled every probe behind them: the ring overflowed, and
  probes to the host came back as timeouts or as `invalid_rtt` with a
  ResponderDelay above 1 s. T4 keeps its meaning. The responder now creates
  one address handle per probe instead of two. The C ABI gains
  `rdma_send_ack_pair()`, `rdma_queue_async_ack_failures()`,
  `rdma_event_ring_take_max_occupancy()`, and `rdma_event_ring_capacity()`.
- The project license changes from MIT to the Apache License, Version 2.0,
  starting with this release. Releases up to and including v0.6.1 remain
  available under the MIT License. A `NOTICE` file is added, the deb/rpm
  package metadata declares `Apache-2.0`, and the packages and release
  archives now ship `LICENSE` and `NOTICE`.

## [0.6.1] - 2026-10-20

### Added

- Agent option `excluded_gid_cidrs`: skip RDMA devices whose GID at
  `gid_index` lies in one of the listed networks (for example the management
  network). Unlike `excluded_device_names`, it keeps working when the kernel
  renames a device.
- Agent option `mapped_devices_only`: use only the devices listed in
  `device_tor_ids` and warn about the rest. Off by default, so unmapped devices
  still fall back to `tor_id`; the agent now warns about that fallback when
  `device_tor_ids` is set.

### Fixed

- The agent no longer keeps probing through an RDMA device that the kernel
  removed after the agent opened it (RoCE LAG forming after boot, NIC reset,
  driver reload, hot unplug), which failed every probe with `send_error`
  until a manual restart. It checks every 5 s the uverbs node of each opened
  device; when the device is removed, re-registered, or renamed, the agent
  shuts down and exits non-zero, so systemd (`Restart=on-failure`) restarts
  it with the current devices. Agents run without such a supervisor stay down
  after a device loss.

## [0.6.0] - 2026-10-19

### Changed

- The agent's network RTT histogram and its two delay histograms use separate
  bucket ladders sized from production distributions, cutting their buckets
  from 30 each to 23 for `rpingmesh.network_rtt_ns` (2 µs–10 ms, densest in
  2–25 µs) and 11 for `rpingmesh.prober_delay_ns` and
  `rpingmesh.responder_delay_ns` (25 µs–10 ms). Queries using
  `histogram_quantile` keep working, but `le` series whose boundary was
  removed stop at the upgrade, so quantiles over a window spanning the upgrade
  mix the two ladders. Queries that select a specific removed `le` value must
  be updated. The exported ladder is no longer a superset of the analyzer's
  internal ladder; the controller warns at startup when
  `analyzer_sla_network_rtt_p99_ns` is not an RTT bucket boundary.
- `rpingmesh.prober_delay_ns` no longer carries `target_tor` by default, so
  its series scale with the source RNICs instead of the ToRs probed. Set the
  new agent option `metrics_prober_delay_target_tor: true` to keep it; queries
  that group or filter the prober delay by `target_tor` need it. The ToR Pair
  Drilldown now plots the prober delay by `source_tor` only.
  `rpingmesh.responder_delay_ns` keeps `target_tor` by default because it is
  the only default metric that localizes slow responders; the new option
  `metrics_responder_delay_target_tor: false` drops it.
  `rpingmesh.network_rtt_ns`, the probe counters, and the
  `rpingmesh.target_rnic.*` instruments keep `target_tor`.

### Added

- Opt-in per-destination-RNIC agent metrics, `rpingmesh.target_rnic.*`,
  labelled with `target_hostname`, `target_rdma_device`, and `target_netdev`
  on top of the default attributes. `metrics_target_rnic_labels` selects `off`
  (default), `counters` (`probe_total`, `probe_success_total`,
  `probe_failed_total`), or `all` (also the RTT histograms). They are separate
  instruments, so the existing probe metrics are unchanged and can never fold
  into the OTel overflow series because of them.
  `metrics_target_rnic_labels_scope` (default `stable`) gives sampled targets
  `_sampled` instead of their identity, because their set rotates on every
  pinglist refresh.
- The controller marks targets it samples at random on every refresh
  (`PingTarget.sampled`): inter-ToR targets and the targets of a capped
  untagged ToR-mesh.
- `metrics_cardinality_limit` raises the OTel SDK's per-instrument
  attribute-set cap (default: the SDK's 2000). It applies to every
  instrument, so values below 2000 are rejected.
- Agents register each RNIC's netdev (`RnicInfo.netdev`), the controller stores
  it in a new `rnics.netdev` column (added automatically to existing tables),
  and pinglists carry it as `PingTarget.target_netdev`.

## [0.5.3] - 2026-10-16

### Added

- Agent probe metrics (`rpingmesh.network_rtt_ns`, `prober_delay_ns`,
  `responder_delay_ns`, `probe_total`, `probe_success_total`,
  `probe_failed_total`) now carry the local RNIC that sent the probe:
  `source_rdma_device` (e.g. `mlx5_0`) and `source_netdev` (e.g. `ens1f0`, the
  netdev bound to the probing port/GID, resolved from sysfs at startup for
  every device). Either is `unspecified` when it cannot be resolved (e.g. a
  bonded RNIC). RNICs of a multi-rail host that share a ToR no longer collapse
  into one series. Series grow by at most the RNICs per host; queries that
  aggregate with `sum by (source_tor, target_tor)` (all bundled dashboards and
  alerts) are unchanged. See "Estimating the series count" in
  `docs/design/grafana-dashboards.md`.
- The `RpingmeshProbeSendErrors` alert is grouped by source RNIC and names the
  device in its summary.

### Fixed

- The controller no longer exits when rqlite is not ready at startup (for
  example `store is not open` while rqlite and the controller start
  together). It retries the connection and schema setup, including the
  `plane_id` migration, with exponential backoff (1s doubling to 30s) for
  `database_connect_timeout_sec` (default 120; also
  `--database-connect-timeout-sec` / `RPINGMESH_DATABASE_CONNECT_TIMEOUT_SEC`;
  `0` restores the single attempt), logging each failed attempt as a warning.
  SIGINT/SIGTERM aborts the wait.
- Runtime errors from the agent and the controller no longer print the full
  flag usage after the error; usage is still printed for flag-parsing errors.
- `rpingmesh-controller.service` now also `Wants=rqlite.service`, and the
  README documents making a co-located rqlite unit signal readiness via
  `/readyz`.
- The agent paces ToR-mesh and inter-ToR probes independently. Previously a
  binding per-type cap (the shipped 1 probe/s inter-ToR cap) also slowed
  ToR-mesh targets to ~1 probe/s. Each type now runs at
  `min(cap, 1s/probe_interval_ms)` per target times the self-protection
  multiplier, so the multiplier also takes effect for caps above the
  `probe_interval_ms` ceiling. A pinglist update abandons the stale passes.
  (#77)

## [0.5.2] - 2026-10-13

### Added

- `log_format` for the agent and the controller: `console` (default,
  unchanged human-readable output) or `json` (zerolog's native one JSON
  object per line on stderr). Also settable via `--log-format` and
  `RPINGMESH_LOG_FORMAT`; any other value fails startup. With `json`,
  `scripts/topology/rtt_tor_check.py` reads `journalctl -o cat` output
  directly (it found no records in console output). The tool now has
  fixture-based tests (`make test-scripts`).
- Plane (rail) restriction for rail-isolated fabrics: the agent's `plane_id`
  and per-device `device_plane_ids` (same rules as `device_tor_ids`; also
  `--plane-id` / `RPINGMESH_PLANE_ID`) give each RNIC a plane, which it
  registers and sends with its pinglist requests. When the requester has a
  plane, the controller samples inter-ToR targets (and ToR representatives)
  and builds the untagged (empty ToR) mesh only from RNICs of the same plane,
  so cross-rail probes that can never succeed no longer show up as loss.
  Named ToR-meshes are unchanged; a ToR whose RNICs report different planes
  is logged as a warning. The requester's plane is the one registered for
  its GID, else the one in the request. RNICs without a plane behave exactly
  as before, and no metric gains a plane label. The rqlite `rnics` table
  gains a `plane_id` column, added automatically on controller startup
  (older controllers keep working on the migrated table). **Upgrade the
  controller first:** an older controller ignores planes; the agent detects
  this via the new `per_rnic_plane_id` registration flag and warns once.

## [0.5.1] - 2026-10-12

### Added

- `excluded_device_names`: RDMA devices the agent must never open (for
  example a storage-only or faulty RNIC). Names match case-insensitively and
  are filtered before the device is opened, so no verbs resources are
  allocated on them. The list applies on top of `allowed_device_names`;
  naming a device in both is a config error. Also settable via
  `--excluded-device-names` and `RPINGMESH_EXCLUDED_DEVICE_NAMES`.

## [0.5.0] - 2026-10-10

### Added

- Per-device ToR IDs for rail-optimized multi-rail hosts: the agent's
  `device_tor_ids` maps each RDMA device to its leaf switch, and every device
  registers, requests pinglists, and labels metrics/analysis summaries with
  its own ToR. The controller now keeps an RNIC's own `tor_id` instead of
  overwriting it with the agent-wide one and says so in the registration
  response (`per_rnic_tor_id`); upgrade the controller first. Against an
  older controller, an agent with per-device ToRs logs an error and falls
  back to `tor_id` for every device instead of silently getting empty
  ToR-meshes.
- `scripts/topology/` tooling to collect RNIC facts, derive `device_tor_ids`
  from LLDP, subnets, or group/rail layout, and cross-check a mapping against
  measured RTTs. Per-probe debug logs now include `source_gid`.
- Opt-in `lldp_tor_discovery`: the agent derives each device's ToR from the
  LLDP neighbor of its RoCE netdev (via lldpd's `lldpcli`) at startup, so
  `device_tor_ids` need not be maintained where hosts see their leaf over
  LLDP. `device_tor_ids` entries still win, and devices without a neighbor
  fall back to `tor_id`. Related settings: `lldp_tor_id_field`
  (`system_name` or `chassis_id`), `lldpcli_path`,
  `lldp_discovery_timeout_sec`.

### Changed

- Require Go 1.27.2 or later, and run the controller e2e tests against rqlite
  10.5.3.
- Update `golang.org/x/sys` to v0.49.0, `golang.org/x/net` to v0.60.0, and
  `github.com/mattn/go-colorable` to v0.1.16.

## [0.4.0] - 2026-10-07

### Added

- Alerting rules (`deploy/observability/alerts/rpingmesh.rules.yml`) for probe
  loss and black-holed ToR pairs, analyzer SLA violations, probe send errors,
  event-ring drops, agent self-throttling, agents that stop reporting, and a
  broken telemetry or analyzer pipeline. The observability demo stack runs
  them in vmalert, and `make obs-verify` checks that exactly the expected
  rules fire on the seeded data.

### Changed

- The agent no longer polls for RDMA completions on timers. Each queue's CQ
  poller thread now sleeps on a completion channel (`ibv_req_notify_cq` +
  `poll()`) and wakes the Go consumer through an `eventfd` on the event ring,
  which the Go runtime waits on in its netpoller. Previously every RDMA device
  cost two Zig threads waking ~10k times/s and two Go goroutines polling on
  100 µs timers, so an 8-device host used about half a CPU regardless of
  probe load; at the same load it now uses a few percent. NetworkRTT is
  unchanged with NIC hardware timestamps, and ProberDelay/ResponderDelay drop
  because completions no longer wait for the next poll.
- New `cq_poll_mode` agent setting (`auto`, `event`, `busy`; default `auto`).
  `auto` uses the event-driven path with NIC hardware timestamps and keeps the
  previous polling behavior with software timestamps (for example soft-RoCE),
  whose accuracy depends on prompt polling. Providers that cannot create a
  completion channel or arm the CQ fall back to polling.
- C ABI: `rdma_create_queue()` takes a `cq_poll_mode` argument,
  `rdma_queue_info_t` gains `uses_cq_events`, and
  `rdma_event_ring_notify_fd()` is new.

### Fixed

- Dashboards showed no data on backends that store unescaped OTLP metric names
  (`rpingmesh.probe_total`) instead of `rpingmesh_probe_total`. Dashboards and
  alert rules now match either style, and the seed script can produce both
  (`NAME_STYLE=dotted`).
- `make obs-verify` now derives its queries from the committed dashboards
  instead of a hand-maintained list, and the README and dashboard design doc
  list the current histogram bucket ladder.

## [0.3.0] - 2026-10-07

### Changed

- Require Go 1.27.1 or later and Zig 0.17.0 (the Zig library now gets its C
  bindings from a build-system TranslateC step, since Zig 0.16 removed
  `@cImport`).
- Update Go module dependencies (OpenTelemetry 1.47.0, gRPC 1.84.0, and
  others), build/runtime images to Debian trixie, and the e2e rqlite image to
  10.5.2.
- Update the observability demo stack to Grafana 13.2.3, VictoriaMetrics
  1.153.0, and otel-collector-contrib 0.162.0; the collector config now uses
  the `prometheus_remote_write` exporter with `translation_strategy`.
- `make build-zig` builds `librdmabridge.a` in ReleaseSafe (previously Debug,
  because `preferred_optimize_mode` only applies with `--release`).
- The RTT/delay histograms use a denser bucket ladder in 1–10 µs, where
  RoCEv2 network RTTs typically land, and are a superset of the analyzer's
  aggregation buckets. Dashboards keep working; quantiles become finer.
- The OTel resource also carries `host.name`, so collector pipelines that drop
  `service.instance.id` still keep agents on distinct series.

### Fixed

- The controller's stale-entry cleanup deleted every registered RNIC every
  five minutes when rqlite ran on a host whose timezone is not UTC: rqlite
  rewrites SQLite's `'now'` in write statements using local time, so the
  cleanup saw fresh rows as hours old. Agents then got empty or partial
  pinglists until their next heartbeat re-registered. Activity windows are
  now computed from the controller's clock and bound as epoch cutoffs.
- `librdmabridge.a` is built for the baseline CPU of the target architecture
  instead of the build machine's CPU. With the ReleaseSafe build, an agent
  built on an AMD CI runner contained SSE4a instructions and crashed with
  SIGILL on Intel hosts as soon as it processed a completion. Pass
  `-Dcpu=native` to `zig build` for a host-tuned local build.
- Release agent binaries are linked inside an Enterprise Linux 9 container, so
  they run on glibc 2.34+ (RHEL 9 family) instead of requiring the newer glibc
  of the CI runner. `make package-build-agent-el9` (or
  `AGENT_BUILDER=el9` with `make package`/`make archive`) builds the same
  portable binary, and the build fails if the glibc floor is exceeded.
- Link `librdmabridge.a` with older system linkers (e.g. GNU ld 2.35 on
  RHEL 9): always emit it through LLVM and bundle compiler-rt.
- The agent's default `otel_collector_addr` was `grpc://localhost:4317`, which
  the OTLP exporter cannot dial, so metrics were silently never exported
  without an explicit setting. The default is now `localhost:4317`, and both
  agent and controller reject an address with a URL scheme at startup.
- After a peer agent restarts (new responder QPN), probers no longer report
  100% loss to it until the next pinglist update (default 300 s): a streak of
  ACK timeouts to a target triggers an early, backed-off pinglist refresh, and
  an empty pinglist is retried early as well.

## [0.2.1] - 2026-08-24

### Changed

- Require Go 1.27.0 or later for building the agent and controller.

## [0.2.0] - 2026-08-24

### Changed

- `tor_id` is optional. Unset agents register into an empty-ToR virtual rack,
  emit the OTel/PathSummary label `unspecified`, and have their ToR-mesh capped
  by `unspecified_mesh_max_targets` (default 32). Agents refuse to start with
  the reserved `tor_id` `unspecified`. Upgrade the controller before agents;
  inventory any existing ToR actually named `unspecified` first. Rolling back
  the controller rejects empty `tor_id` again and also restores an uncapped
  empty-ToR mesh for remaining empty rows — drain untagged agents before
  rollback.

### Fixed

- Wait for prober loops after context cancel so Stop cannot destroy a queue
  while SendProbe or a ring poll is still running.
- Keep UD address handles until send completion, publish send-slot handles
  atomically, and skip destroying them if QP destroy fails.
- Cap analyzer summaries per window so a stuck `window_start` cannot grow
  without bound.
- Drop short or version-mismatched RDMA recv completions instead of parsing
  stale slot bytes.
- Read Zig `last_error` on the same OS thread as the failing Cgo call, and
  record an error when event-ring allocation fails.
- Fail startup when an explicit `--config` file is missing, and require
  `stale_threshold_sec >= active_threshold_sec`.
- Run Go unit tests with the race detector in CI, and fail RDMA e2e only when
  soft-RoCE actually loaded.

## [0.1.1] - 2026-07-28

### Added

- Linux/amd64 `.tar.gz` archives containing the agent and controller binaries
  for installations that do not use a system package manager; both are covered
  by the release `checksums.txt` file.

## [0.1.0] - 2026-07-28

### Added

- Initial public release of the R-Pingmesh RDMA network monitoring system.
- Controller-managed ToR-mesh and inter-ToR probe target distribution over gRPC.
- Linux system packages for the agent and controller in `.deb` and `.rpm` formats.
- OpenTelemetry metrics and Grafana dashboards for mesh health and probe analysis.

### Requirements

- The controller runs on Linux and requires access to its configured rqlite
  endpoint.
- The agent requires Linux, an RDMA-capable RoCE device or soft-RoCE device,
  and the runtime `libibverbs` and `librdmacm` libraries.
- The packaged agent service needs access to `/dev/infiniband/*` through the
  system `rdma` group.

### Known limitations

- GitHub-hosted runners cannot reliably load the soft-RoCE kernel module, so
  the RDMA end-to-end test remains best-effort in CI.
- Topology-aware Phase 2 fault localization and eBPF service tracing are not
  included in this release.
