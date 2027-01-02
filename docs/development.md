# Development

[CONTRIBUTING.md](../CONTRIBUTING.md) describes how to propose changes;
[AGENTS.md](../AGENTS.md) holds the compatibility contracts and the Git
conventions.

## Repository layout

| Path | Contents |
|------|----------|
| `cmd/` | Agent and controller entry points (cobra CLIs) |
| `internal/agent/` | Prober, Responder, ClusterMonitor, analysis reporter, watchdog, service monitor |
| `internal/agent/servicetrace/` | eBPF tracer of application queue pairs (program source under `bpf/`, compiled objects committed) and the connection table |
| `internal/controller/` | gRPC service, RNIC registry (rqlite or PostgreSQL), pinglist generation, analyzer |
| `internal/probe/` | Probe results, RTT calculation, per-path aggregation, rate limiting |
| `internal/rdmabridge/` | Cgo bindings to librdmabridge |
| `internal/telemetry/` | OpenTelemetry metrics |
| `internal/config/` | Configuration loading and validation (Viper) |
| `internal/lldp/` | LLDP-based ToR discovery |
| `zig/` | RDMA data-path library and its C ABI header |
| `proto/` | gRPC service definition (generated code is not committed) |
| `configs/` | Default agent and controller configuration, and an example topology file for fault localization |
| `packaging/` | systemd units and nfpm package definitions |
| `dashboards/`, `deploy/observability/` | Grafana dashboards, alert rules, local metrics stack |
| `scripts/topology/` | Read-only tools for multi-rail ToR maps and QoS (`traffic_class`) facts |
| `lean/` | Formal models of the probe life cycle and of the event ring in Lean 4, with proofs and the checker of recorded traces ([overview](verification.md)) |
| `specs/`, `scripts/quint/` | Formal models of CQ polling, of the responder's ACK pairs, of the controller's registrations and pinglists, and of the prober's rate limiters in Quint, and the runner of their checks |
| `e2e/` | End-to-end tests (Docker, soft-RoCE) |
| `docs/design/` | Design documents |

The Go module is `github.com/yuuki/rpingmesh`. It was previously
`github.com/yuuki/rpingmesh/rebuild`; there is no compatibility shim for the
old import path.

## Tests

```sh
make check          # pre-PR gate: lint, lint-actions, test-race, test-zig, test-scripts (Linux)
make test           # Go tests of every pure-Go package (no Cgo, no RDMA hardware)
make test-race      # Go tests with the race detector (Linux: every package except e2e/)
make test-zig       # Zig unit tests (needs libibverbs headers, not hardware)
make test-scripts   # Python tests of scripts/topology/ and scripts/quint/ (standard library only)
make test-lean      # check the proofs in lean/, explore the finite instances, test the trace checker (Lean; make install-lean)
make test-trace     # record what the prober and the event ring do, and replay it with the Lean models
make check-lean     # check the proofs again in Lean's kernel, and audit their axioms
make test-quint     # model-check the formal models in specs/ (Node.js 20, Java 21)
make test-mbt       # replay random executions of the models against the implementation (Node.js 20, Lean)
make test-fuzz      # every Go fuzz target for FUZZTIME (default 30s)
make bench          # benchmarks into bench.txt (compare runs with benchstat)
make lint           # golangci-lint and go mod tidy -diff
make lint-actions   # actionlint and zizmor on the GitHub Actions workflows, and their lockfile
make lock-actions   # update .github/workflows/actions.lock after changing a uses: line
make vuln           # govulncheck
make vet            # go vet ./...
make test-all       # Zig tests and every Go package except e2e/ (Linux build environment)
```

Run one Go test with `go test -v ./internal/probe/... -run TestCalculateRTT`.

The end-to-end suites run in Docker:

- `make test-e2e-controller` runs the agent-to-controller tests twice, against
  a controller backed by rqlite and one backed by PostgreSQL.
- `make test-e2e` runs the RDMA tests in a privileged container with two
  soft-RoCE devices. It needs the host's `rdma_rxe` kernel module; on macOS,
  run `make setup-colima` once to install it in the Colima VM.

`TestProbeToOTelMetrics` in `make test-e2e` checks the shape of the exported
metrics and tolerates runs in which no probe succeeds. Soft-RoCE in the CI
topology does not complete every probe and ACK exchange, so that test does not
guarantee that the success path runs end to end.

## Changing the probe life cycle

[lean/PROBE_LIFECYCLE.md](../lean/PROBE_LIFECYCLE.md) describes a formal model of how the
prober collects the six timestamps and finalizes a probe, and the two tests that compare the prober
with it. Ordinary Go tests replay a few committed executions of the model against the prober
(`TestProbeLifecycleTraces`). After a change to `sendProbe`, `handleACKEvent`,
`cleanupStalePending` or `probe.PendingMeasurement`, also run `make test-trace` and `make test-mbt`;
after a change to the model, run `make test-lean update-mbt-traces test-mbt check-lean`.
A new step of the prober needs a call of `observeLocked`, or the replay does not see it.
CI runs `make test-trace` and the proofs on every pull request, and `make test-quint` and `make test-mbt`
every week on `main` and when the Tests workflow is started by hand.

## Changing CQ polling

[specs/CQ_POLLING.md](../specs/CQ_POLLING.md) describes a formal model of how
completions reach Go: arming, draining and sleeping on the CQ, the fallback to
busy polling, the event ring's eventfd and the shutdown. No test compares the
code with it. After a change to one of these in `cq.zig`, `ring.zig`,
`queue.zig`, `ring_waiter.go`, `ring_wait.go` or `lifecycle.go`, change the model
accordingly and run `make test-quint QUINT_ONLY=cq_polling`.

## Changing the event ring

[lean/EVENT_RING.md](../lean/EVENT_RING.md) describes a formal model of the
event ring itself: the slots, the head and tail counters, their memory orders,
drops and the eventfd. `zig/src/ring_trace.zig` runs two threads on a real ring and records each access to shared
memory, and `make test-trace` replays that with the model. Keep the memory orders in the constants of `ring.zig`, which
the trace carries. After a change to `push`, `poll` or `notify` in `ring.zig`, to `RingWaiter`, or to where `cq.zig`
calls `notify`, change the model accordingly and run `make test-lean test-trace check-lean`.

## Changing the responder's ACK path

[specs/RESPONDER_ACK.md](../specs/RESPONDER_ACK.md) describes a formal model of
the two ACKs of a probe: posting them from two threads, T4, the ownership of the
send slots and address handles, failed sends and the shutdown. No test compares
the code with it. After a change to one of these in `responder.go`, `packet.zig`,
`cq.zig`, `types.zig` or `queue.zig`, change the model accordingly and run
`make test-quint QUINT_ONLY=responder_ack`.

## Changing registration or pinglists

[specs/CONTROLLER.md](../specs/CONTROLLER.md) describes two formal models: how agents
register their RNICs in rqlite or PostgreSQL, and how the controller and the agent's
cluster monitor make and keep the pinglists. Ordinary Go tests replay a few committed
executions against the code (`TestPinglistTraces`, and `TestRegistrationTraces…` if
`RPINGMESH_TEST_POSTGRES_URI` or `RPINGMESH_TEST_RQLITE_URI` is set). After a change to
`internal/controller/registry/`, `internal/controller/pinglist/` or
`cluster_monitor.go`, also run `make test-mbt` with a database. After a change to a
model, run `make test-quint update-mbt-traces test-mbt`. `overlap_test.go` states
deviations that are known: when you repair one, change the test and the model.

## Code complexity

CI measures Cognitive and Cyclomatic Complexity with
[cccc](https://github.com/moznion/cccc) on pull requests and pushes to `main`
(`.github/workflows/complexity.yml`) and tracks them with
[octocov](https://github.com/k1LoW/octocov) as custom metrics: the number of
functions and the total, maximum, median and 90th percentile of each score. A
pull request gets a comment comparing them with `main`, each push to `main`
stores a report in the `octocov` branch, and the job summary ranks the 20 most
complex functions. Nothing fails on a score: the numbers point at hotspots and
show trends, such as a component taking on too much, instead of being a target.
`cccc.toml` lists what is not analyzed, such as tests and generated or vendored
code; the BPF programs are left out because the verifier constrains how they
can be split. To check locally, install cccc (a [release
binary](https://github.com/moznion/cccc/releases) or `cargo install cccc-cli`)
and run `make complexity`, which ranks the most complex functions.

## Changing the rate limiters or the send schedule

[specs/RATE_LIMITER.md](../specs/RATE_LIMITER.md) describes a formal model of when the
prober sends: the rate limiter of each kind of target, the passes over the targets, and
updates of the pinglists, the flows, the rate caps and the watchdog's multiplier in
between. Ordinary Go tests replay a few committed executions against the prober and the
watchdog (`TestRateLimiterTraces`), and run the whole probe loop under random changes
(`TestProbeLoopKeepsRates`). After a change to `internal/probe/ratelimit.go`, to the probe loop
in `prober.go` or to the ladder in `watchdog.go`, change the model accordingly, then run
`make test-quint QUINT_ONLY=rate_limiter`, `make update-mbt-traces` and `make test-mbt`.
The tests whose names end in `Today` in `prober_rate_loop_test.go` state known weaknesses:
if a change repairs one, change its test and the model.

## Changing the Zig library

1. If the C ABI changes, update `zig/include/rdma_bridge.h` first. After adding
   a struct field, set it in every Zig literal of that struct: the translated
   fields have default values, so the build does not report a missing one and
   Go reads 0.
2. Edit `zig/src/`, then run `make build-zig`.
3. Update `internal/rdmabridge/bridge.go` to match the header.
4. Run `make build-agent`.

## Changing the eBPF program

The service tracer's program lives in
`internal/agent/servicetrace/bpf/uverbs_trace.bpf.c`, with the uverbs ABI it
reads in `uverbs_uapi.h` and the few kernel types it needs in
`vmlinux_min.h`. After a change, run `make generate-bpf` (a clang with the
BPF backend, version 14 or later; on macOS point `BPF2GO_CC` and
`BPF2GO_STRIP` at Homebrew's LLVM, since Apple's clang lacks the target) and
commit the regenerated `*_x86_bpfel.*` and `*_arm64_bpfel.*` files (`uverbs`,
`kernel` and `dc`).
`make check-bpf` compiles the program into a temporary directory and fails
if the committed Go bindings are stale; CI runs it, and loads the committed
objects into the runner's kernel with `TestTracerOpenClose`. The soft-RoCE
e2e suite traces a real `ibv_rc_pingpong` run.

## Adding a gRPC method

1. Edit `proto/controller_agent/controller_agent.proto` and run
   `make generate-proto`.
2. Implement the method in `internal/controller/service.go`.
3. Call it from `internal/agent/controller_client/controller_client.go`.

## Adding a metric

Create the instrument in `NewMetricsCollector` in
`internal/telemetry/otel_metrics.go` and record it from `RecordProbeResult` or
a new method. Use only bounded attributes: ToR IDs and local RNIC names are
acceptable; GIDs and other destination-RNIC identities are not.
