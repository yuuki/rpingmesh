# Design notes

[Completion handling](#event-driven-completion-handling) · [ACKs](#responder-ack-path) · [ECMP](#ecmp-path-coverage-with-flow-labels) · [Probe rates](#per-pinglist-type-probe-rates) · [Service tracing](#service-tracing) · [Registry](#staleness-in-the-registry)

## Zig for the RDMA data path

All libibverbs calls, CQ polling, buffer management, and probe serialization
are in Zig. The data path therefore runs on its own threads, outside the Go
scheduler and garbage collector. C bindings are generated from `zig/src/c.h`
by the build's TranslateC step. The device info, queue info, completion event
and send result structs shared with Go are defined only in
`zig/include/rdma_bridge.h`: Zig uses the translated types and Go reads the
header through Cgo, so their layouts cannot differ. The library is built as
`zig/zig-out/lib/librdmabridge.a` and linked into the agent through Cgo.

## Event delivery through an SPSC ring

Completions travel from the Zig CQ poller thread to Go through a lock-free
single-producer, single-consumer ring buffer with cache-line-padded atomic
head and tail indices. Go drains the ring by calling
`rdma_event_ring_poll()`; Zig never calls back into Go. This avoids running Go
code on a foreign thread and avoids one Cgo transition per completion. Because
a queue writes into its ring, the ring is created before the queue.

## Event-driven completion handling

The agent should cost almost no CPU on the hosts it monitors, so in event mode
neither side of the ring polls on a timer:

- **Zig CQ poller.** Each CQ is attached to a completion channel. The poller
  arms the CQ (`ibv_req_notify_cq`), drains it, and sleeps in `poll()` until
  the next completion event. Arming before draining guarantees that a
  completion racing with the final empty poll still raises an event. A 100 ms
  `poll()` timeout re-arms and drains as a safety net.
- **Go consumer.** Each ring owns an `eventfd` that the poller signals after
  each CQ poll (up to 32 completions) that produced events, not only once
  the CQ is empty: under sustained load that may never happen. The poller also
  checks for a stop after each poll. The Go consumer waits on a duplicate of
  that descriptor through the runtime netpoller, so a waiting consumer is a
  parked goroutine rather than a blocked thread.

In busy mode, the poller sleeps about 50 µs between CQ polls and the Go
consumer polls the ring every 100 µs, which costs roughly 3% of a CPU per RDMA
device. Busy mode is also the fallback when a provider cannot create a
completion channel or arm the CQ.

With hardware timestamps, the poller's wake-up time does not affect T2–T5, so
event mode does not change the measured NetworkRTT. Software timestamps are
taken when the poller reads a completion, so wake-up latency becomes
measurement error. `cq_poll_mode: auto` therefore uses event mode with hardware
timestamps and busy mode with software timestamps. The `Prober started` and
`Responder started` log lines report the mode in effect as `cq_events`.

## Responder ACK path

The second ACK carries T4, the send completion time of the first ACK, so it
cannot be sent before that completion arrives. The responder does not wait for
it. For each probe, the Go goroutine calls `rdma_send_ack_pair()`, which
serializes both ACKs into one send slot (T4 still zero in the second), creates
one address handle, posts the first ACK, and returns. When the CQ poller
reads that ACK's send completion, it writes the completion timestamp into the
staged second ACK and posts it on the same slot and address handle, after the
current CQ poll ends. The second ACK's completion frees the slot.

The goroutine that drains the responder's event ring therefore never blocks on
a send completion and never spins while one is outstanding: the ring drains at
the inbound probe rate, and a late completion delays only its own probe. Up to
32 ACK pairs (the queue's send slots) can be in flight. When all of them are,
the goroutine retries for up to 1 s before giving up on the probe.

T4 is the same timestamp as before: the NIC's send completion time of the
first ACK, or with software timestamps the time the CQ poller read that
completion. Probes still use the synchronous path: the prober waits for each
probe's send completion to read T2.

### Failed sends

A send that completes with an error can stop the send queue of a UD QP: in the
state SQE it still receives, but every later send fails, too. After a poll of
the CQ in which a send failed, the CQ poller therefore asks for the state of
the QP and moves it from SQE back to RTS, before it posts any second ACK. This
keeps the QPN and the posted receives. The failed sends are not repeated: the
prober sees a timeout or a send error. If the attempt fails, the next failed
send leads to the next one. The poller logs the 1st, 2nd, 4th, 8th, ... attempt
as a warning. Prober and responder queues behave alike.

A QP in the state ERR is not repaired, since leaving it needs a reset that loses
the posted receives. `rdma_rxe` (soft-RoCE) goes to ERR, not SQE, after a failed
send. The poller logs this once; the agent has to be restarted.

## Address handles

Address handles are created with `ibv_create_ah()` rather than
`rdma_create_ah()`, which requires an RDMA CM connection context that UD
probing does not need. The data path does not use the RDMA CM.

## ECMP path coverage with flow labels

RoCEv2 UD does not let the sender choose the UDP source port, so the probes
select ECMP paths through the IPv6 flow label in `ibv_ah_attr.grh`. The
`source_port` field of `PingTarget` is informational only. The Zig library
creates an address handle for every send, so each probe can use a different
flow label.

A single flow label per target would always exercise the same ECMP path and
miss drops on the others. The controller therefore sizes a set of `n` labels
per target. If each probe picks one of `m` equally likely paths, a given path
is missed by `n` probes with probability `((m-1)/m)^n`. Treating the paths as
independent, all `m` paths are covered with probability at least `p` when

```
n = ceil( ln(1 - p^(1/m)) / ln((m-1)/m) )
```

This is Eq. (1) of the paper. The independence assumption makes `n` slightly
optimistic; the union bound `1 - m·((m-1)/m)^n ≥ p` gives the conservative
value. At the defaults (`m = 16`, `p = 0.9`) the two give 78 and 79 labels,
and the `ecmp_max_flow_labels` cap of 64 applies to both.

The controller stamps `flow_label_count = n` and a 32-bit `flow_label_seed`
into every `PingTarget`. The agent derives label `i` from a hash of the seed
and `i`, masked to 20 bits, and cycles through the labels round-robin. Every
fifth label index also mixes in the rotation epoch (`floor(unix_time /
flow_label_rotation_period_sec)`), so about 20% of the labels change each
period while the rest stay stable for time-series continuity. Wall-clock time
only selects labels and never enters a measurement. When `flow_label_count` is
0 or 1, the agent uses the legacy `flow_label` field unchanged.

The flow label of each probe appears in debug logs but never as a metric
attribute.

## Per-pinglist-type probe rates

The controller stamps `pinglist_type` (ToR-mesh or inter-ToR) into every
`PingTarget`. Each Prober keeps one rate limiter per type, with an aggregate
rate of the effective per-target rate below times the number of targets of
that type, recomputed on every pinglist update.

Each target is probed at

```
min(1000 / probe_interval_ms, per-target cap for its type) × throttle multiplier
```

probes per second. `probe_interval_ms` is a ceiling: while the targets and
the rates stay the same, a target never gets more than one probe per
interval ([specs/RATE_LIMITER.md](../specs/RATE_LIMITER.md#findings) has the
exact bound), so a cap has an effect only below `1000 / probe_interval_ms`
(2 probes/s at the default). When a per-type cap and
`target_probe_rate_per_second` are both `0`, the interval is the only limit.
The self-protection multiplier scales this effective rate, so a throttle
slows probing even when the cap is above the ceiling.

The Prober paces the two types independently: one goroutine interleaves them
and always sends the probe whose type is due first, with sends spread evenly
over each type's period. A binding cap on one type therefore does not slow
the other. Types that are due at the same time take turns. So when the sends
themselves are slow, every type loses some of its rate, but none of them
stops. Sends stay on one goroutine because the RDMA send path waits for
its completion through a single per-queue slot.

With the shipped configuration (500 ms interval, caps 10 and 1), ToR-mesh
targets get 2 probes/s and inter-ToR targets 1 probe/s. To reach the paper's
10:1 ratio, set `probe_interval_ms: 100`; this raises ToR-mesh probe traffic
fivefold, so check it against the overhead estimate in
[Choosing `traffic_class` and `service_level`](configuration.md#choosing-traffic_class-and-service_level) first.

## Service tracing

Cluster monitoring probes the paths the controller chooses. Service tracing
(the paper's section 4.2.2) probes the paths the applications use. An eBPF
program observes the application queue pairs on the host; for every
connected one the agent knows the local RNIC, the remote GID and QPN and the
flow label of the address vector, which together determine the flow's
5-tuple on the wire.

**Tracing.** The paper traces the kernel's `modify_qp` and `destroy_qp`. This
implementation attaches kprobes one layer up, to the entry points of the
uverbs character device (`ib_uverbs_ioctl`, `ib_uverbs_write`,
`ib_uverbs_close`), and parses the command buffers libibverbs passes in: the
QP create, modify and destroy commands of the uverbs user-space ABI, whether
they arrive through the legacy `write(2)` path or the ioctl `INVOKE_WRITE` and
`QP_CREATE`/`QP_DESTROY` methods. That ABI is stable across kernels and RDMA
stacks, so the tracer needs no type information for `ib_core`: out-of-tree
stacks ship their modules without BTF, and their `struct ib_qp` differs from
the in-tree one. Only two fields of the core kernel's `struct file` and
`struct inode` are relocated with CO-RE against the vmlinux BTF, to learn
which uverbs device a context was opened on. A create that succeeds yields
the QP's handle, number and type; a transition to RTR yields the address
vector; a destroy, or the release of the context (process exit), ends the
connection. The program is compiled ahead of time with `bpf2go` and
committed, so building the agent needs no clang.

**Kernel ULPs (optional).** With service tracing enabled, set
`service_tracing_kernel_ulp_enabled: true` (or
`--service-tracing-kernel-ulp-enabled`) to observe new kernel-owned
connected QPs, such as NVMe-oF, NFS/RDMA and Lustre connections.
This separately loaded CO-RE extension requires `/sys/kernel/btf/ib_core`.
If unavailable or incompatible, the agent warns and continues uverbs
tracing. It tracks successful RTR/reset/error/destroy operations and
reconciles missed removals against RDMA netlink. Kernel workers are not
service owners, so these flows have no PID/cgroup attribution. Pre-existing
kernel connections and DC sends are not discovered by this option; see
[coverage and the DC investigation](design/ebpf-service-tracing.md#optional-kernel-ulp-tracing).

**Flow labels.** A RoCEv2 driver derives a connected QP's UDP source port
from its flow label, or, when the application set none, from a symmetric hash
of the two QPNs (`rdma_calc_flow_label` in the kernel), and then folds the
label into the port with `rdma_flow_label_to_udp_sport`. The agent computes
the same effective label and probes the flow with it through its UD queue, so
the probe gets the flow's UDP source port and therefore its ECMP path.
Soft-RoCE derives the port from the local QPN instead, so this equivalence
holds on hardware NICs only.

**Targets.** The monitor groups the connections of each local RNIC into flows
by remote GID and effective label. It skips lookups and retries for local
flows, whose probes might never reach the fabric, and for flows that need
a different address family at `gid_index`. The agent reads the GID tables
of all RDMA devices in sysfs at the first rebuild and at every full refresh.
If a read fails, it keeps the previous set. At startup it uses the readable
entries and its own probing GIDs.

For the remaining flows, `GetTargetRnicInfo` supplies the responder QPN and
ToR of each resolved peer. The monitor pushes one `SERVICE_TRACING` target
per resolved flow to the RNIC's prober.
Targets are rebuilt about a second after the connection set changes and
re-resolved every `pinglist_update_interval_sec`, since a restarted peer
agent has a new responder QPN. Connections that predate the agent are not
seen until their QPs are modified again.

**Rate.** The prober runs a third pass next to the ToR-mesh and inter-ToR
ones. Its rate cap, `service_tracing_probe_rate_per_second`, is an aggregate
per RNIC rather than per target, because the applications, not the
controller, decide how many flows exist; the flows share the budget and each
pass visits them in a new random order, the paper's shuffled pinglist.
`service_tracing_probe_interval_ms` spaces the passes, so with few flows each
flow is probed at that interval (the paper's 10 ms) and with many flows the
cap paces them. The self-protection multiplier scales this rate too.

**Results.** Service probes are recorded on the `rpingmesh.service.*`
instruments, never on the cluster ones. The analysis reporter summarizes
them too, but apart from the cluster paths: the path aggregator keys its
windows by (source RNIC, target RNIC, pinglist type), so a service flow to
an RNIC that is also a pinglist target gets a summary of its own, reported
with `pinglist_type: SERVICE_TRACING`. The controller's analyzer evaluates
those summaries against `analyzer_service_slo_loss_ratio` and
`analyzer_service_slo_network_rtt_p99_ns` instead of the cluster thresholds
and tags their findings `network="service"`, so the service-tracing rate and
the flows' labels never skew the cluster evaluation. The paper's Analyzer
reports the service network per server rather than hierarchically per ToR:
the number of samples a path gets depends on how many flows the application
opened, so a ToR-level ratio would be dominated by the busiest servers. The
analyzer therefore judges each service path window on its own and logs the
finding with the agent and both GIDs; the ToR attributes on the counter only
bound its cardinality. Read the `rpingmesh.service.*` instruments per agent
(one per server) rather than summed over `source_tor` and `target_tor`. A
controller that predates `pinglist_type` answers registration with
`service_path_summaries: false`, and the agent then keeps service results
out of its reports (warning once) instead of letting them be judged as
cluster paths.

**Service identity (optional).** Set `service_tracing_service_labels` in the
agent's YAML to add a `service` attribute to every `rpingmesh.service.*`
instrument and the `service_connections` / `service_flows` gauges:

```yaml
service_tracing_service_labels:
  - cgroup_path: /system.slice/training.service
    service: training.service
  - cgroup_path: /kubepods.slice/kubepods-burstable.slice/pod123
    service: training-namespace/training-job
```

Paths start at the host's cgroup v2 mount (`/sys/fs/cgroup`), match whole
directories and their descendants, and use the longest match. Configure the
actual pod path for the host's cgroup driver; Kubernetes metadata is not
queried automatically. Several paths may use the same service name, for
example to group pods into a namespace or a tenant. An empty list (the
default) leaves the attribute absent. With a nonempty list, unmapped,
unreadable, zero, or removed cgroup IDs use `_unspecified`; the only possible
values are the configured service names plus this fixed fallback, even as
jobs churn. Service names are 1–128 bytes, cannot start with `_`, and cannot
have surrounding whitespace. Changes take effect after restarting the agent.
`RPINGMESH_SERVICE_TRACING_SERVICE_LABELS` overrides the YAML with a JSON
array of the same mappings; `[]` disables attribution.

The agent resolves the traced cgroup IDs at each target rebuild, using cgroup
file handles rather than process names. It needs read/search access to the
host cgroup v2 hierarchy; this does not require additional capabilities.
Directories on other filesystems, including cgroup v1 hierarchies in a
hybrid layout, are left unresolved rather than matched by their numeric IDs.
PID, comm, cgroup IDs, and paths are never metric attributes. The mapping
and labels stay on the agent; controller summaries retain their existing
per-path aggregation. A flow shared by several services is probed once and
its result is recorded once per distinct service, including send failures
and timeouts. Consequently, summing over `service` can count a shared flow
more than once, but does not increase the service probe rate.

## Staleness in the registry

The `rnics` table records each RNIC's last registration as
`last_updated_epoch` (Unix seconds; `INTEGER` in rqlite, `BIGINT` in
PostgreSQL). The controller stamps the value and computes the active and
stale cut-offs from its own clock, and binds them as query parameters, so the
checks are integer comparisons that can use an index. SQLite's `'now'` is
avoided because rqlite rewrites it in write statements using the server's
local time zone, which shifts it on a non-UTC host. Because the controller's
clock decides, controllers sharing a database must keep their clocks
synchronized (NTP), whichever the backend.
