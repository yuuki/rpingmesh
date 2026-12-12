# Getting started

Use two Linux hosts on the same RoCEv2 network for your first measurement.
The controller can run on either host or a separate machine. It needs a
registry database but no RDMA hardware. For prebuilt packages and systemd
units, see [Deployment](deployment.md#packages).

## Prerequisites

| Dependency | Version | Needed for |
|------------|---------|------------|
| Go | 1.27.4+ | Both binaries |
| Zig | 0.17.0 | librdmabridge (the version used in CI and e2e) |
| protoc, protoc-gen-go, protoc-gen-go-grpc | protoc 3.x | gRPC code generation |
| libibverbs-dev, librdmacm-dev | any | Agent build (Linux only) |
| rqlite or PostgreSQL | rqlite 10.x or PostgreSQL 15+ | Controller runtime (the RNIC registry) |

The agent runs only on Linux with an RDMA-capable NIC (for example NVIDIA
ConnectX) or a soft-RoCE (`rxe`) device. The controller runs anywhere.

## Build

Clone the repository on a Linux build host. Run the commands below from
the repository root.

```sh
git clone https://github.com/yuuki/rpingmesh.git
cd rpingmesh
```

If you need the Go plugins for `protoc`, run `make install-protoc-plugins`
and add `$(go env GOPATH)/bin` to your `PATH`.

```sh
make build              # Zig library, protobuf code, then both binaries
```

Copy `bin/rpingmesh-agent` and `configs/agent.yaml` to each agent host.
Keep the same directory structure for the commands below. The agent needs
the libibverbs and librdmacm runtime libraries and access to
`/dev/infiniband/*`.

You can also run each build stage separately.

```sh
make build-zig          # zig/zig-out/lib/librdmabridge.a
make generate-proto     # proto/controller_agent/*.pb.go
make build-controller   # bin/rpingmesh-controller
make build-agent        # bin/rpingmesh-agent
```

The generated protobuf code is not committed, so run `make generate-proto`
before building a binary on its own. `build-agent` also needs
`librdmabridge.a` from `make build-zig`. Both binaries are built for the host
platform. See [Deployment](deployment.md) for Linux release builds.
Run `make clean` to remove `bin/`, `dist/` and Zig build output.

## Prepare the hosts

Check the available devices with `rdma link show`. If you have no RDMA
hardware, use a kernel with the `rdma_rxe` module on each host. Replace
`eth0` with the interface connected to the test network.

```sh
sudo modprobe rdma_rxe
sudo rdma link add rxe0 type rxe netdev eth0
rdma link show
```

Soft-RoCE uses software timestamps. See the [measurement
protocol](architecture.md#6-timestamp-protocol) for how that affects RTT.

## Run

Use a trusted test network for this example. The defaults use plaintext
for both [controller traffic](configuration.md#tls) and
[metric export](configuration.md#otlp-export-security). Leave each process
running and use a separate shell for the next command.

1. Start rqlite:

   ```sh
   rqlited -node-id 1 ~/rqlite-data
   ```

   Or point `database_uri` at PostgreSQL instead; see
   [Using PostgreSQL](deployment.md#using-postgresql).

2. Start the controller:

   ```sh
   ./bin/rpingmesh-controller --config configs/controller.yaml
   ```

   Wait for `RNIC registry initialized` and `gRPC server listening`.
   The controller retries while rqlite starts up.

3. Start an agent on each RDMA host. Replace `controller.example` with
   the controller's address. The two hosts in this example share a
   top-of-rack (ToR) switch named `tor-a1`.

   ```sh
   ./bin/rpingmesh-agent --config configs/agent.yaml \
       --controller-addr controller.example:50051 --tor-id tor-a1
   ```

On startup the agent opens its RDMA devices, creates one UD QP per device for
each of the Prober and Responder, registers its RNICs with the controller,
fetches each RNIC's pinglists, and starts probing and exporting metrics.

## Check the first probes

Look for `Agent registered with controller` and then `Fetched pinglists from
controller` in the agent logs. A nonzero `total_count` means the agent has
targets. If it stays at zero, check that the two hosts have distinct
hostnames, matching address families and the same `tor_id` for this test.

To verify successful probes, start an OpenTelemetry Collector or use the
[local metrics stack](../deploy/observability/README.md#quick-start) with
`make obs-up`. The agent and controller export to `localhost:4317` by
default. For a shared collector, set `otel_collector_addr` to its reachable
address in both configurations and restart the processes.

Check that `rpingmesh.probe_success_total` increases and inspect
`rpingmesh.network_rtt_ns` for the latency distribution. The local stack
[replaces dots with underscores](../deploy/observability/README.md#metric-name-contract).
For failed probes, see [metrics and logs](observability.md).
