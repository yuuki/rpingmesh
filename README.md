# R-Pingmesh

[![AI Generated](https://img.shields.io/badge/AI%20Generated-Claude-orange?logo=anthropic)](https://claude.ai/claude-code)
[![Tests](https://github.com/yuuki/rpingmesh/actions/workflows/test.yml/badge.svg)](https://github.com/yuuki/rpingmesh/actions/workflows/test.yml)
[![Security](https://github.com/yuuki/rpingmesh/actions/workflows/security.yml/badge.svg)](https://github.com/yuuki/rpingmesh/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/yuuki/rpingmesh)](https://github.com/yuuki/rpingmesh/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/yuuki/rpingmesh.svg)](https://pkg.go.dev/github.com/yuuki/rpingmesh)
[![Go version](https://img.shields.io/github/go-mod/go-version/yuuki/rpingmesh)](go.mod)
[![Zig](https://img.shields.io/badge/Zig-0.17.1-F7A41D?logo=zig&logoColor=white)](https://ziglang.org)
[![License: Apache-2.0](https://img.shields.io/github/license/yuuki/rpingmesh)](LICENSE)

R-Pingmesh measures packet loss and round-trip time between RDMA network
interfaces (RNICs) on a RoCEv2 fabric. Six timestamps separate network
latency from processing time on each host, even when the hosts' clocks
are out of sync.

## Architecture

![Agents exchange RoCEv2 probes directly and report path summaries to a controller backed by rqlite or PostgreSQL.](docs/architecture.svg)

[Follow a probe through the system](docs/architecture.md#probe-lifecycle)

The controller assigns probe targets within and across racks. Agents probe
those targets directly and report per-path loss and p99 latency. The
controller flags paths that exceed their thresholds. When enabled,
[experimental packet-loss localization](docs/architecture.md#fault-localization) uses reports
from multiple agents to identify components that lossy paths share,
from an RNIC up to a rail.

Optional [eBPF service tracing](docs/design-notes.md#service-tracing) lets
agents probe the ECMP paths used by application traffic.

## Getting started

For a first measurement, use two Linux hosts with RoCEv2 or soft-RoCE and
a controller backed by rqlite 10.x or PostgreSQL 15+. Follow the
[two-host walkthrough](docs/getting-started.md) to build from source, start
the processes and verify the first probes. To explore the dashboards
without RDMA hardware, [run the Grafana demo](deploy/observability/README.md#quick-start)
with synthetic data.

For Linux/amd64, [download a release](https://github.com/yuuki/rpingmesh/releases/latest)
and follow the [package installation instructions](docs/deployment.md#github-releases).
The defaults use plaintext. Configure [gRPC security](docs/configuration.md#tls)
and [OTLP security](docs/configuration.md#otlp-export-security) before
deploying on an untrusted network.

## Documentation

| Guide | Topics |
| --- | --- |
| [Getting started](docs/getting-started.md) | Dependencies, source builds, soft-RoCE and a two-host test |
| [Architecture](docs/architecture.md) | Components, measurement protocol, wire format and limitations |
| [Configuration](docs/configuration.md) | Agent and controller settings, QoS, TLS and resource limits |
| [Deployment](docs/deployment.md) | Packages, systemd, database setup and upgrades |
| [Observability](docs/observability.md) | OpenTelemetry metrics, Grafana dashboards, alerts and logs |
| [Design notes](docs/design-notes.md) | RDMA queues, ECMP coverage, probe rates and service tracing |
| [Development](docs/development.md) | Repository layout, tests and changes to the Go and Zig code |

See [Contributing](CONTRIBUTING.md) for bug reports and pull requests.
[Report security issues privately](SECURITY.md).

## License

R-Pingmesh is a clean-room implementation of the system described by
[Liu et al. at SIGCOMM 2024](docs/architecture.md#references). This project
is unaffiliated with the authors.

R-Pingmesh is licensed under the [Apache License, Version 2.0](LICENSE).
Releases up to and including v0.6.1 were published under the MIT License.
See [PATENTS.md](PATENTS.md) for reported third-party patent information and
the limits of the license's patent grant.
