# Deployment

[Packages](#packages) · [Releases](#github-releases) · [Manual installation](#manual-installation) · [rqlite](#running-rqlite-on-the-controller-host) · [PostgreSQL](#using-postgresql) · [Upgrading](#upgrading)

## CPU budget

The agent's CPU use scales with the probe rate it sends and the probe rate it
answers. Per probe answered, the responder handles one receive completion and
two send completions in its CQ poller thread, one ring event and one Cgo call
in Go, and one address-handle creation. Per probe sent, the prober also
spin-waits in Zig for the probe's send completion. In event mode an idle
queue costs no CPU; in busy mode each queue costs about 1% of a CPU even when
idle. Measure the agent's usage at the peak probe rate of your fabric (every
host answers the probes of all its ToR-mesh and inter-ToR peers) and size any
limit from that.

When the agent runs under a CPU limit such as a systemd `CPUQuota`, the kernel
stops every agent thread, CQ pollers included, for the rest of the scheduling
period (100 ms by default) once the quota is used up. Inbound probes then wait
in the responder's event ring. A probe answered more than 1 s after it arrived
is rejected as `invalid_rtt` (kind `responder_delay_too_large`), and once the
ring is full, further probes are dropped and time out at the prober. Both
show up on the probers that target the host, not on the host itself. Leave
headroom above the measured peak, and watch for these signs that the limit
is too low:

- `rpingmesh.event_ring_occupancy_max{ring="responder"}` approaching
  `rpingmesh.event_ring_capacity`, then `rpingmesh.event_ring_dropped_total`
  rising, on the host.
- `rpingmesh.probe_invalid_total{kind="responder_delay_too_large"}` (or the
  `rpingmesh.target_rnic.` variant, which names the host) on its peers.
- `nr_throttled` growing in the agent's cgroup `cpu.stat`.

Self-protection (`throttle_cpu_percent`) reduces only the probes the agent
sends, not the probes it answers.


## Packages

`make package` builds `.deb` and `.rpm` packages for both binaries into
`dist/` (it requires [nfpm](https://nfpm.goreleaser.com/install/)).
`package-agent` and `package-controller` build one of them, and `make archive`
builds binary-only `.tar.gz` archives. The version defaults to the tag on
`HEAD`, or `0.0.0+git.<short sha>`; override it with `VERSION=1.2.3`.

Packaging always builds Linux binaries for `NFPM_ARCH` (the Go host
architecture by default). The controller cross-compiles from any host. The
agent links libibverbs through Cgo, so build it on a matching Linux host, or
inside an Enterprise Linux 9 container with `AGENT_BUILDER=el9` (requires
Docker with buildx). The EL9 build needs only glibc 2.34 or later at runtime,
so it runs on RHEL 9-family hosts as well as Debian 12+ and Ubuntu 22.04+. A
native build inherits the build host's glibc.

Each package installs:

- the binary in `/usr/bin/`;
- a systemd unit in `/usr/lib/systemd/system/`;
- a sample configuration at `/etc/rpingmesh/{agent,controller}.yaml.example`.

Its post-install script creates the `rpingmesh` system user, adds it to the
`rdma` group (agent package only), and reloads systemd. It does not enable or
start the service. Copy the sample to
`agent.yaml` or `controller.yaml`, set at least `controller_addr` on agents,
then enable the service:

```sh
sudo systemctl enable --now rpingmesh-agent.service   # or rpingmesh-controller.service
```

The agent package depends on `libibverbs` and `librdmacm`. The host operator
remains responsible for the RDMA device and for access to `/dev/infiniband/*`.

## GitHub Releases

Each release tag publishes Linux/amd64 packages and archives for both binaries,
built with the EL9 agent builder, together with `checksums.txt`:

```sh
gh release download v0.11.0 --repo yuuki/rpingmesh \
    --pattern 'rpingmesh-*' --pattern checksums.txt
sha256sum -c --ignore-missing checksums.txt
```

On Debian or Ubuntu, install the controller on the registry host and the
agent on each RDMA host. On RPM-based distributions use `dnf install`
with the corresponding RPM.

```sh
sudo apt install ./rpingmesh-controller_*.deb   # controller host
sudo apt install ./rpingmesh-agent_*.deb        # RDMA hosts
```

Follow the [package setup steps](#packages) before starting the services.
The default controller configuration expects [rqlite](#running-rqlite-on-the-controller-host)
on the same host. You can also [use PostgreSQL](#using-postgresql).

Each archive contains the executable, license and notices in a versioned
directory. Provision the unit, configuration, dependencies and service
account as described in [Manual installation](#manual-installation).

## Manual installation

Build Linux binaries with `make package-build-controller` and
`make package-build-agent` (or `make package-build-agent-el9`). The plain
`build-*` targets produce binaries for the build host's platform. Then, on the
target host:

```sh
# Binary, unit, and configuration (shown for the controller; the agent is analogous).
sudo install -m 0755 bin/rpingmesh-controller /usr/bin/
sudo install -m 0644 packaging/systemd/rpingmesh-controller.service /usr/lib/systemd/system/
sudo install -D -m 0644 configs/controller.yaml /etc/rpingmesh/controller.yaml

# Service account expected by the units.
sudo groupadd --system rpingmesh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid rpingmesh rpingmesh

# Agent hosts only: the unit runs with SupplementaryGroups=rdma, and systemd
# refuses to start it if that group does not exist.
sudo groupadd --system rdma 2>/dev/null || true
sudo usermod -a -G rdma rpingmesh

sudo systemctl daemon-reload
sudo systemctl enable --now rpingmesh-controller.service
```

The agent unit grants only `CAP_IPC_LOCK` with `LimitMEMLOCK=infinity`, which
memory registration needs. The comments in
`packaging/systemd/rpingmesh-agent.service` explain why it does not grant
`CAP_NET_RAW`. If you enable LLDP discovery, also give the `rpingmesh` user
access to lldpd's socket.

Service tracing loads eBPF programs, which needs `CAP_BPF` and `CAP_PERFMON`
(Linux 5.8 or later) and the `bpf` and `perf_event_open` system calls. The
drop-in `packaging/systemd/rpingmesh-agent.service.d/10-service-tracing.conf`
grants exactly those; the package ships it under
`/usr/share/doc/rpingmesh-agent/examples/`. Install it only together with
`service_tracing_enabled: true`:

```sh
sudo install -D -m 0644 packaging/systemd/rpingmesh-agent.service.d/10-service-tracing.conf \
    /etc/systemd/system/rpingmesh-agent.service.d/10-service-tracing.conf
sudo systemctl daemon-reload && sudo systemctl restart rpingmesh-agent.service
```

Without the capabilities the agent logs `permission denied loading eBPF
programs` at startup and keeps probing without service tracing.

Existing mlx5 connections can also be recovered from the driver's raw QP
dump when `CAP_NET_ADMIN` is available. The separate optional example
`packaging/systemd/rpingmesh-agent.service.d/20-qp-recovery.conf` grants that
capability in addition to the service-tracing drop-in. It is shipped under
the package's examples directory, without being installed as a live grant.
Without it, or on unsupported drivers/firmware, existing QPs remain visible
on `rpingmesh.agent.service_qps_unbound`; live tracing continues. Recovery
uses strict PRM layout and path checks, and physical mlx5 validation is
opt-in. See [the service-tracing design](design/ebpf-service-tracing.md#qps-that-predate-the-agent)
for capability, firmware, lifecycle and test details.

## Running rqlite on the controller host

The controller unit starts after `rqlite.service` and wants it. `rqlited`
accepts connections before its store is open, so a `Type=simple` rqlite unit
can still let the controller start too early. The controller then logs
`Registry database not ready; retrying` and retries for `database_connect_timeout_sec`
before exiting. To order the start exactly, make rqlite report readiness only
once `/readyz` succeeds:

```ini
# /etc/systemd/system/rqlite.service.d/readyz.conf
[Service]
ExecStartPost=/bin/sh -c 'for i in $(seq 1 120); do curl -fsS -o /dev/null http://127.0.0.1:4001/readyz && exit 0; sleep 1; done; exit 1'
TimeoutStartSec=150
```

## Using PostgreSQL

The controller keeps its registry in PostgreSQL (15 or later) instead of
rqlite when `database_uri` is a `postgres://` or `postgresql://` URI:

```yaml
database_uri: "postgres://rpingmesh@db.example:5432/rpingmesh?sslmode=verify-full&sslrootcert=/etc/rpingmesh/db-ca.pem"
```

- **Database and role.** On startup the controller creates the `rnics` table
  and its indexes, and adds columns a newer release needs, so its role needs
  the `CREATE` privilege on the schema; since PostgreSQL 15, `public` no
  longer grants it to every role. A database the role owns is simplest:

  ```sql
  CREATE ROLE rpingmesh LOGIN;
  CREATE DATABASE rpingmesh OWNER rpingmesh;
  ```

  The controller inspects the catalog first and issues DDL only for what is
  missing. It waits at most 2 s for a lock on the table, so a long
  transaction elsewhere cannot hold up the queries of running controllers
  while an upgraded one adds a column; it retries within
  `database_connect_timeout_sec` instead. A role with only `USAGE` on the schema and `SELECT`, `INSERT`,
  `UPDATE` and `DELETE` on `rnics` therefore works once an owner has created
  the table, for example by starting a controller once with the owner's role;
  repeat that after an upgrade that adds a column. Select a schema other than
  the role's default with `search_path`, for example `&search_path=rpingmesh`.
- **Password.** Keep it out of `controller.yaml`. For anything the URI leaves
  out, the controller reads the libpq environment variables (`PGPASSWORD`,
  `PGSSLMODE`, ...) and the password file named by `PGPASSFILE` (default
  `~/.pgpass`). The drop-in
  `packaging/systemd/rpingmesh-controller.service.d/40-postgresql-pgpass.conf`,
  shipped with the package as an example, passes such a file to the unit as a
  systemd credential. The startup log shows `database_uri` with its password
  masked.
- **TLS.** Use `sslmode=verify-full`, with `sslrootcert` when the server's
  certificate does not chain to a system root, unless the database is
  reached over a Unix socket (`postgres:///rpingmesh?host=/var/run/postgresql`)
  or a loopback address. The controller warns at startup when a route
  connects without authenticating the server: `disable`, `allow`, `prefer`
  (the default), `require` without `sslrootcert`, or `verify-ca` without
  `sslrootcert`, which accepts any certificate a public CA issued.
- **Connection parameters.** The URI takes the parameters of the
  [pgx](https://pkg.go.dev/github.com/jackc/pgx/v5/pgxpool#ParseConfig)
  driver. `connect_timeout` defaults to 10 s, and `application_name` to
  `rpingmesh-controller`. `pool_max_conns` defaults to the larger of 4 and the
  number of CPUs. Several hosts with `target_session_attrs=read-write` follow
  a primary that moves. Behind a pooler in transaction mode, such as
  PgBouncer, add `default_query_exec_mode=exec`; the default mode keeps
  prepared statements on each server connection. A query without a deadline
  of its own is bounded at 10 s, like an rqlite request.
- **Availability.** PostgreSQL's high availability is up to its operator
  (a managed service, Patroni, ...). While the database is unreachable,
  registrations and pinglist requests fail, as with an rqlite cluster that
  lost its leader.
- **Switching backends.** The registry is soft state: agents re-register every
  60 s. A controller pointed at an empty database serves complete pinglists
  again once every agent has re-registered, so nothing needs to be copied
  from rqlite. Every controller that serves the same agents must use the same
  database.

When PostgreSQL runs on the controller host, the controller unit starts after
`postgresql.service`.

## Upgrading

v0.10.0, which added [OTLP export security](configuration.md#otlp-export-security), refuses
to start when `OTEL_EXPORTER_OTLP_HEADERS` or
`OTEL_EXPORTER_OTLP_METRICS_HEADERS` sets an `authorization` header while
`otel_collector_tls_enabled` is false, because that header would travel in
plaintext. Earlier releases sent it. Before upgrading a host that sets one,
move the token to `otel_collector_bearer_token_file` with TLS, or remove the
header.

Upgrade the controller before the agents. An older controller does not
understand per-device ToRs or planes: agents that set `device_tor_ids` log an
error and fall back to `tor_id` for every device, and agents that set a plane
log a warning while the controller ignores it.

Releases that made `tor_id` optional also need the following care:

- Before upgrading the controller, rename any ToR literally named
  `unspecified`. The new controller rejects heartbeats that carry it, and its
  metric series would merge with those of untagged RNICs.
- Older agents export an empty `source_tor`/`target_tor` until they are
  upgraded. The controller relabels empty ToRs when it ingests `PathSummary`
  reports, but only the new agent (or collector-side relabeling) fixes the
  probe metrics.
- Rolling back to an older controller rejects an empty `tor_id` again and
  removes the cap on the untagged mesh. Heartbeat failures do not stop
  probing, so stop untagged agents, or delete their registry rows, before
  rolling back.

The release that renamed the analyzer's "SLA" identifiers to SLO vocabulary
(see the changelog) renames the violation counter to
`rpingmesh.analyzer.slo_violations_total` without an alias: point dashboards
and alert rules at the new name and at `RpingmeshSLOViolation` when upgrading
the controller. The old `analyzer_sla_*` controller keys still work with a
startup warning. See [Controller settings](configuration.md#controller)
for the replacement names. The `ProbeAnalysisAck` field rename keeps its field number,
so agents and controllers of different versions still interoperate.
