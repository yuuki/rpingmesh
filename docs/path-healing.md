# Path healing advisories

Path healing is an opt-in feature of the agent. For every traced service
flow it judges the flow's ECMP path. When the path stays degraded while other
flow labels to the same remote RNIC stay healthy, the agent publishes an
advisory on a local Unix socket. A consumer (an NCCL net plugin, a host
networking daemon) reads the socket and moves the flow.

The agent only advises. It never changes a queue pair, and it does not know
whether a consumer acted.

This document is for operators who enable the feature and for authors of
consumers. The design, its reasons and its limits are in
[`design/ecmp-path-healing.md`](design/ecmp-path-healing.md). Read the
limits before you rely on the advice: the feature has not been validated on
RDMA hardware.

## Contents

- [Enabling](#enabling)
- [Configuration](#configuration)
- [How a verdict is reached](#how-a-verdict-is-reached)
- [The event stream](#the-event-stream)
- [Writing a consumer](#writing-a-consumer)
- [Access](#access)
- [Metrics](#metrics)
- [Troubleshooting](#troubleshooting)

## Enabling

1. Enable service tracing (`service_tracing_enabled: true`) and install its
   drop-in `10-service-tracing.conf`. Path healing judges the probes that
   service tracing sends.
2. Set `path_healing_enabled: true`.
3. Under the packaged systemd unit, install the drop-in
   `40-path-healing.conf`
   (`/usr/share/doc/rpingmesh-agent/examples/rpingmesh-agent.service.d/`).
   The unit runs with `ProtectSystem=strict`, so the agent cannot create its
   socket under `/run` without it.
4. Restart the agent. It logs `Path healing started` with the socket path.
5. Check with the example consumer:

   ```sh
   python3 /usr/share/doc/rpingmesh-agent/examples/path_healing_consumer.py
   # or, without Python:
   socat -u UNIX-CONNECT:/run/rpingmesh/path-healing.sock -
   ```

   The first line is a `hello` message. Advisories follow only when a flow
   is degraded.

When the socket cannot be created, the agent logs the reason, keeps probing
and reports `rpingmesh.agent.path_healing_active = 0`. The same holds when
service tracing could not start (its eBPF tracer needs the capabilities of
`10-service-tracing.conf`): without traced flows there is nothing to judge,
so the agent creates no socket and no consumer gets a `hello`.

## Configuration

All keys are agent keys. As for every key, the environment variable is
`RPINGMESH_` plus the upper-cased key and the flag is the key with hyphens.
The ranges are checked only when the feature is enabled.

| Key | Default | Description |
|-----|---------|-------------|
| `path_healing_enabled` | `false` | Judge the paths of traced service flows and publish advisories. Requires `service_tracing_enabled` |
| `path_healing_socket_path` | `/run/rpingmesh/path-healing.sock` | Unix stream socket of the event stream: a clean absolute path of at most 107 bytes. Its directory must belong to the agent's user or root and be writable by nobody else |
| `path_healing_socket_mode` | `"0660"` | Permission bits of the socket, three octal digits. Write it as a quoted string: an unquoted number is rejected, because `0660` is 432 or 660 depending on the YAML dialect |
| `path_healing_window_sec` | `10` | Evaluation window, 5 to 300 |
| `path_healing_degraded_windows` | `3` | Consecutive windows a flow must be degraded, and its alternates healthy, before an advisory; 2 to 10 |
| `path_healing_min_probes_per_window` | `5` | Probes a path needs in a window for that window to count; 3 to 1000 |
| `path_healing_loss_ratio_threshold` | `0.1` | Share of lost probes from which a window is degraded, in (0, 1]. At least two probes must be lost as well |
| `path_healing_degraded_rtt_ns` | `500000` | Network RTT that degrades a window when at least half of its probes reach it. `0` disables the RTT criterion |
| `path_healing_healthy_rtt_ns` | `250000` | Network RTT that no probe of a healthy window exceeds; at most the degraded RTT |
| `path_healing_min_healthy_alternates` | `2` | Healthy alternates an advisory to steer names at least; 1 to 4 |
| `path_healing_cooldown_sec` | `300` | After an advisory to steer, the flow and the labels it was offered get no further advisory for this time, so a consumer that followed is not steered again at once. A flow label that was degraded is not offered as an alternate for as long (the agent remembers at most 32 such labels per remote RNIC once nothing probes them; beyond that an older one can be offered earlier), and a `none` is repeated at most this often; 60 to 86400 |
| `path_healing_candidate_labels` | `4` | Extra flow labels the agent probes toward the remote RNIC of a degraded flow to find alternates; 0 to 16. `0` disables candidate probing; otherwise at least `path_healing_min_healthy_alternates` |
| `path_healing_candidate_probe_rate_per_second` | `100` | Aggregate rate of the candidate probes per local RNIC; 1 to 10000 |
| `path_healing_max_paths` | `4096` | Bound on the tracked paths (local RNIC, remote RNIC, flow label), about 1.5 KiB each; 16 to 65536. At most 256 labels are tracked per remote RNIC. A remote RNIC with a flow that cannot be steered (the host is down) holds about 13 paths, and about 77 when it is also on the cluster-monitoring pinglist, whose 64 labels are tracked then: allow 80 paths for every such remote RNIC that can be down at the same time (60 of them fill 4096) |

Three values follow from the keys and from the prober:

- **Probes per flow.** A traced flow gets
  `service_tracing_probe_rate_per_second / (flows of the RNIC)` probes per
  second, at most `1000 / service_tracing_probe_interval_ms`. A flow with
  fewer than `path_healing_min_probes_per_window` probes per window is never
  judged. At the defaults that limit is 200 flows per RNIC, and windows
  start to miss the minimum well before it, because the probes do not
  divide evenly: keep to about 100 traced flows per RNIC, or raise the
  service-tracing rate or the window.
- **Candidate budget.** A candidate label is probed about
  `2 × path_healing_min_probes_per_window` times per window. The candidate
  rate therefore pays for `rate × window / (2 × min probes)` labels at once:
  100 at the defaults, the candidates of 25 remote RNICs. More remote RNICs
  with a degraded flow take turns of five windows each. The agent refuses a
  rate that does not pay for the candidates of one remote RNIC.
- **Delay.** A lost probe is reported up to 41 s after it was sent, so the
  agent evaluates a window 45 s after the window ended. At the defaults, in
  a simulation in which one ECMP path of eight fails, the first advisory
  came 2 min 7 s to 2 min 16 s after the failure when up to 25 remote RNICs
  were affected, 3.5 minutes on average (5.5 at worst) with 100, and almost
  6 minutes on average (16 at worst) with 190, where the flows are short of
  probes. It comes sooner when the application already has other flows to
  the same remote RNIC. The design document has the table and the
  conditions.

## How a verdict is reached

The agent keeps windows per local RNIC, remote RNIC and flow label.

A path has a verdict for a window only when

- it has enough probes in that window,
- no probe result of the local RNIC is missing for that window, and
- every probe toward its remote RNIC in that window went to the responder
  that answered last. After the agent on the remote host restarted, its
  responder has a new queue pair number; until every probe uses it, the
  remote RNIC has no verdict. The agent asks the controller for the new
  number when it sees that the responder is silent, about a minute after
  the restart, instead of waiting for `pinglist_update_interval_sec`.

  There is one exception. While a flow sits on a failed ECMP member, its
  probes are lost in any case, and the agent sees that the responder was
  replaced only when a probe on another label goes unanswered. With the
  flow still on the failed member, the agent asked 5 min 5 s after the
  restart, and the periodic refresh had brought the new number 4 min 50 s
  after it. When the flow was moved after the restart, the agent never
  asked, and the periodic refresh repaired it.

Otherwise the window is unknown. Unknown is neither healthy nor degraded.
A probe counts for the window it was sent in, whenever its result arrives.

- A window is **degraded** when at least two probes were lost and the lost
  share reaches the threshold, or when at least half of its probes reach the
  degraded RTT.
- A window is **healthy** when no probe was lost, none failed, and none
  exceeded the healthy RTT.
- Any other window with a verdict is **mixed**.

A traced flow that was degraded in each of the last
`path_healing_degraded_windows` windows is decided:

- `steer` when at least `path_healing_min_healthy_alternates` other flow
  labels, between the same two RNICs, were healthy in each of those same
  windows, no measured label to that remote RNIC is mixed, and the paths of
  the local RNIC with scattered loss do not outnumber its healthy ones;
- otherwise the agent keeps looking. It probes candidate labels in turns:
  a turn that ends without a steer is followed by one that keeps the labels
  found healthy and tries new ones for the rest. After two such turns it
  says `none`, with the reason. A `none` is not final: the agent goes on,
  and a `steer` follows as soon as it is justified.

The alternates come from three sources: other traced flows of the
application to the same remote RNIC, cluster-monitoring probes when the
remote RNIC is in the pinglist, and candidate labels, which the agent
probes only while a flow to that RNIC is degraded.

## The event stream

The agent listens on a Unix stream socket (`SOCK_STREAM`). After a consumer
connects, the agent writes messages and reads nothing.

- Every message is one JSON object on one line, ended by `\n`, in UTF-8. A
  string never contains a raw newline.
- A line is at most 8192 bytes, the newline included.
- Every number is an integer below 2^53, so a parser that reads JSON numbers
  as doubles reads it exactly. Timestamps are in milliseconds for that
  reason.
- The first message on a connection is `hello`.
- The stream is one-way. A consumer that writes to the socket, or shuts
  down its sending side, is disconnected.

Every message has these three fields:

| Field | Type | Description |
|-------|------|-------------|
| `schema` | string | Always `rpingmesh.path_healing` |
| `version` | integer | Major version of the stream. This document describes version `1` |
| `type` | string | `hello`, `advisory` or `dropped` |

### `hello`

```json
{"schema":"rpingmesh.path_healing","version":1,"type":"hello","time_unix_ms":1764324000000,"agent_id":"node-a001","window_ms":10000,"degraded_windows":3,"cooldown_ms":300000,"truncated":false}
```

| Field | Type | Description |
|-------|------|-------------|
| `time_unix_ms` | integer | Wall-clock time the connection was accepted, in milliseconds since the Unix epoch |
| `agent_id` | string | The agent's `agent_id` |
| `window_ms` | integer | `path_healing_window_sec` in milliseconds |
| `degraded_windows` | integer | `path_healing_degraded_windows` |
| `cooldown_ms` | integer | `path_healing_cooldown_sec` in milliseconds |
| `truncated` | boolean | `true` when `agent_id` was cut to 128 bytes (see [Limits](#limits)) |

### `advisory`

One traced flow whose path is degraded.

```json
{"schema":"rpingmesh.path_healing","version":1,"type":"advisory","seq":7,"time_unix_ms":1764324045000,"advice":"steer","reason":"healthy_alternates","source":{"rdma_device":"mlx5_0","gid":"fe80:0000:0000:0000:0000:0000:0000:0a01","tor":"tor-a"},"destination":{"gid":"fe80:0000:0000:0000:0000:0000:0000:0b01","ip":"192.0.2.10","hostname":"node-b001","tor":"tor-b"},"flow":{"flow_label":74565,"udp_sport":58177,"services":["training"],"cause":"loss","probes":30,"lost":30,"rtt_mean_ns":0,"rtt_max_ns":0},"alternates":[{"flow_label":172033,"udp_sport":57355,"origin":"candidate","probes":30,"rtt_mean_ns":7800,"rtt_max_ns":12100},{"flow_label":48879,"udp_sport":65261,"origin":"service_flow","probes":41,"rtt_mean_ns":8100,"rtt_max_ns":15000}],"evidence":{"window_ms":10000,"windows":3,"until_unix_ms":1764324000000,"measured_labels":5,"healthy_labels":3,"degraded_labels":2,"mixed_labels":0},"truncated":false}
```

| Field | Type | Description |
|-------|------|-------------|
| `seq` | integer | Sequence number of the advisory. It starts at 1 when the agent starts and increases by one per advisory, whoever is connected. A gap means the consumer missed advisories |
| `time_unix_ms` | integer | Wall-clock time the advisory was made, in milliseconds since the Unix epoch |
| `advice` | string | `steer`: `alternates` lists healthy flow labels. `none`: moving the flow is not advised; `alternates` is empty |
| `reason` | string | Why; see the table below |
| `source.rdma_device` | string | Local RDMA device of the flow, for example `mlx5_0` |
| `source.gid` | string | Its GID, as eight groups of four hexadecimal digits |
| `source.tor` | string | Its ToR, or `unspecified` |
| `destination.gid` | string | GID of the remote RNIC, in the same form |
| `destination.ip` | string | Its address as the controller registered it; may be empty |
| `destination.hostname` | string | Its host; may be empty |
| `destination.tor` | string | Its ToR, or `unspecified` |
| `flow.flow_label` | integer | Effective flow label of the degraded flow, 1 to 1048575: the label the application set, or the one the kernel derives from the two queue pair numbers |
| `flow.udp_sport` | integer | RoCEv2 UDP source port of that label, 49152 to 65535 (`rdma_flow_label_to_udp_sport`) |
| `flow.services` | array of strings | Service names of the flow's queue pairs from `service_tracing_service_labels`; empty without that configuration; at most 8 |
| `flow.cause` | string | `loss`, `rtt` or `loss_and_rtt` |
| `flow.probes` | integer | Probes sent on the flow's path in the evaluated windows |
| `flow.lost` | integer | How many of them were lost |
| `flow.rtt_mean_ns`, `flow.rtt_max_ns` | integer | Mean and maximum network RTT of the probes that completed; `0` when none did |
| `alternates` | array | Up to 4 healthy flow labels. Every one of them is healthy. Their order differs from flow to flow: flows of one destination that are advised together get different first alternates, so consumers that take the first one do not all move onto the same path. Never `null` |
| `alternates[].flow_label`, `.udp_sport` | integer | The label and its UDP source port. The port differs from the flow's and from the other alternates' |
| `alternates[].origin` | string | What the label was probed for: `service_flow` (another traced flow uses it), `candidate` (the agent probed it to find an alternate) or `pinglist` (a cluster-monitoring probe) |
| `alternates[].probes`, `.rtt_mean_ns`, `.rtt_max_ns` | integer | Its probes in the evaluated windows, none of them lost |
| `evidence.window_ms`, `evidence.windows` | integer | The verdict rests on `windows` consecutive windows of `window_ms` |
| `evidence.until_unix_ms` | integer | End of the newest of those windows, in milliseconds since the Unix epoch. It is at least 45 s before `time_unix_ms` |
| `evidence.measured_labels` | integer | Other flow labels to the same remote RNIC with enough probes in every evaluated window |
| `evidence.healthy_labels`, `.degraded_labels`, `.mixed_labels` | integer | How the measured labels divide. They add up to `measured_labels` |
| `truncated` | boolean | `true` when a string of the message was cut to 128 bytes or `flow.services` to 8 names (see [Limits](#limits)) |

Values of `reason`:

| `advice` | `reason` | Meaning |
|----------|----------|---------|
| `steer` | `healthy_alternates` | Enough labels were healthy over the same windows |
| `none` | `no_alternate_evidence` | No other label to the remote RNIC has enough probes |
| `none` | `path_table_full` | The labels that were measured do not justify a steer, and the agent could probe no candidate labels toward the remote RNIC because its path table had no room for them: `path_healing_max_paths` is reached, or 256 labels toward this remote RNIC are tracked. The `evidence` counts say what was measured; without candidate labels they do not tell whether the fault is one ECMP member. The agent gives this reason in place of the three reasons around it whenever the candidates had no room |
| `none` | `no_healthy_alternate` | Other labels were measured and none is healthy. When candidate labels were probed, the fault is not one ECMP member: look at the remote host, the local host or a link both share. A remote host whose agent is stopped looks the same. With `path_healing_candidate_labels: 0` the measured labels are the application's own, which may share one failed member |
| `none` | `too_few_healthy_alternates` | Fewer healthy labels than `path_healing_min_healthy_alternates`, or the healthy ones were degraded within the cool-down |
| `none` | `not_path_specific` | Loss or delay is scattered over the labels instead of confined to some of them, so it does not follow the ECMP hash. A path that loses only part of its packets can look like this at first; the `steer` then follows |

A `none` comes after two turns of candidate labels without a steer, and
again at most once per cool-down while the flow stays degraded.

### `dropped`

```json
{"schema":"rpingmesh.path_healing","version":1,"type":"dropped","time_unix_ms":1764324046000,"count":3}
```

The consumer read too slowly and its queue of 256 messages was full: `count`
advisories were not delivered to it since the previous `dropped` message.
The gaps in `seq` say which.

### Limits

A message is bounded, so a consumer can read with a fixed buffer:

- A line has at most 8192 bytes, its newline included.
- A string has at most 128 bytes. A longer one is cut at a character
  boundary; this concerns names the agent does not choose (host names, ToR
  names, service names, the agent ID).
- `flow.services` has at most 8 names; further ones are left out.
- `alternates` has at most 4 entries.

A message in which a string or the service list was cut carries
`"truncated": true`. A cut name may no longer be unique: do not use it as
a key then.

Names reach the agent from the kernel and the controller, which accept
arbitrary bytes. In every string the agent replaces the following by U+FFFD
(the replacement character), so that a name cannot break the framing or act
on a terminal or a log viewer: bytes that are not valid UTF-8; control
characters (U+0000 to U+001F, U+007F, and U+0080 to U+009F, which include
the line break U+0085 and the escape introducer U+009B); format characters
such as the bidirectional overrides (U+202A to U+202E, U+2066 to U+2069),
the byte order mark U+FEFF and the zero-width characters; and the line and
paragraph separators U+2028 and U+2029. Letters outside ASCII are kept.

### Compatibility

The stream is a compatibility contract of this project. Within version 1:

- Fields are only added. No field is removed, renamed or given another type
  or meaning.
- New `type` values may appear.
- `reason`, `flow.cause` and `alternates[].origin` may get new values.
- `advice` may get new values.
- The bounds (line length, string length, number of alternates and
  services) do not grow.

A consumer must therefore ignore fields it does not know, skip messages of a
type it does not know, treat an `advice` it does not know as `none`, and
treat unknown `reason`, `cause` and `origin` values as opaque text.

Fields added since the first version of the format: `truncated` in `hello`
and `advisory`. A consumer treats a message without it as not truncated.
Values added since then: `path_table_full` for `reason`.

A change that breaks these rules increments `version`. A consumer must check
`version` in the `hello` message and disconnect when it is not the one it
was written for.

Golden files pin the bytes of every message type
(`internal/agent/pathheal/testdata/`).

## Writing a consumer

[`examples/path_healing_consumer.py`](examples/path_healing_consumer.py) is
a short, complete consumer that prints the advisories. A consumer should:

1. Connect, read `hello` and check `schema` and `version`.
2. Read line by line with a buffer of 8192 bytes. Ignore a last line without
   a newline: the agent closed the connection in the middle of a write.
3. On an `advisory` with `advice` equal to `steer`, find its queue pairs
   that go from `source.gid` to `destination.gid` and currently use
   `flow.flow_label` (or `flow.udp_sport`). If none does, ignore the
   advisory: the flow was moved already, or belongs to another process.
4. Move those queue pairs to one of the `alternates`, in one of two ways:
   - Reconnect the queue pair with `ah_attr.grh.flow_label` set to the
     alternate's `flow_label`. The agent's probe then describes the new path
     exactly.
   - On mlx5, call `mlx5dv_modify_qp_udp_sport(qp, udp_sport)` with the
     alternate's `udp_sport`. This changes the UDP source port only. On a
     fabric that also hashes the IPv6 flow label field, the queue pair then
     does not take the probed path. The agent does not see this change and
     keeps reporting the old label after each cool-down.
5. Never write to the socket, and keep reading. A consumer that stops
   reading for 2 seconds while its socket buffer is full is disconnected.
6. Reconnect when the connection closes. The agent closes it when it stops,
   and removes the socket file. Wait between two attempts, and treat a
   connect that fails with `EAGAIN` like one that was refused: the agent
   accepts at most 100 connections per second.

Things an advisory does not promise:

- It rests on probes sent 45 s to about 75 s before `time_unix_ms`. The
  path may have changed since, and the flow may have ended.
- A probe measures the round trip: out with the flow label, and back with
  the same label. The advisory cannot say which direction is degraded, and a
  consumer changes only the packets its own host sends. If the way back is
  the faulty one, the flow heals when the consumer on the remote host acts
  on the advisory of its own agent. The two agents do not coordinate and may
  name different alternates; that is fine, because each end steers only its
  own direction.
- The agent assumes that its probe with a flow label takes the path of a
  queue pair with that label. That holds when both use the same source GID
  and the driver derives the UDP source port from the label. It does not
  hold on soft-RoCE.
- The agent does not coordinate consumers. When one fabric link fails, many
  flows are advised at once. The alternates of each advisory are in an
  order of its own, so consumers that take the first one spread over them;
  a consumer that moves hundreds of queue pairs should still spread them
  itself, because the agent does not know the load of the alternates.
- After a `steer`, the flow gets no further advisory for the cool-down, and
  neither does a flow on one of the labels the steer offered: a consumer
  that followed the advice is not steered again at once when its new path
  degrades too. A flow that was not moved and stays degraded gets another
  `steer` after the cool-down. The price: when the new path fails for
  another reason within the cool-down, its advisory comes when the
  cool-down is over (measured: 3 min 50 s to 5 min 50 s after the second
  fault, instead of about 2 min), and so does the advisory of any other
  flow on a label that the steer named.
- A `none` starts no cool-down. A flow that cannot be steered gets a `none`
  about every six minutes (at the default cool-down) for as long as it
  stays degraded.
- While the agent on the remote host restarts again and again, its host
  gets little or no advice: every restart leaves the windows around it
  without a verdict. With a restart every minute, no advisory came in an
  hour of a real fault.
- An alternate had no lost probe in the evaluated windows; `probes` says
  how many that were, about 28 for a candidate label. That does not rule
  out a path that loses a few percent of its packets.

## Access

Whoever can connect to the socket learns which remote RNICs this host's
applications talk to (GID, address, host name, ToR), their flow labels and
the configured service names. Grant access accordingly.

- With the example drop-in, `/run/rpingmesh` has mode 0750 and belongs to
  `rpingmesh:rpingmesh`, and the socket has mode 0660. Root and the members
  of the group `rpingmesh` can connect.
- To use a separate group without adding consumers to `rpingmesh`, create a
  directory with the setgid bit and point the socket there. Files created in
  a setgid directory take the directory's group:

  ```
  # /etc/tmpfiles.d/rpingmesh-events.conf
  d /run/rpingmesh-events 2750 rpingmesh rpingmesh-events

  # drop-in for rpingmesh-agent.service
  [Service]
  ReadWritePaths=/run/rpingmesh-events

  # agent.yaml
  path_healing_socket_path: "/run/rpingmesh-events/path-healing.sock"
  ```

- For a consumer in a container, bind-mount the directory, not the socket
  file: the agent creates a new socket file at every start. The directory
  must stay the same directory across restarts of the agent. The example
  drop-in keeps it (`RuntimeDirectoryPreserve=yes`); with `RuntimeDirectory=`
  alone systemd removes it at every stop and makes a new one, and the
  container keeps the removed one. A directory from `tmpfiles.d`, as above,
  stays as well. Start the container when the directory exists: after the
  first start of the agent, or after `systemd-tmpfiles --create`.
- The agent refuses a directory that its owner's group or others can write,
  or that belongs to another user than the agent's or root. It checks every
  directory above it in the same way, up to `/`, on the path as configured
  and on the path with symbolic links resolved: whoever can write a
  directory above can swap the one below it. A directory above may be
  writable by others only when it has the sticky bit, as `/tmp` has; a
  symbolic link on the way must belong to the agent's user or root. The
  check reads owners and mode bits, not access control lists, and it is made
  when the agent starts. Do not place the socket directly in `/tmp`.
- At most 8 consumers connect at once. A further connection is closed
  without a `hello`.
- The agent logs the process, user and group IDs of a consumer that
  connects. It writes at most 10 lines about connections per 10 seconds;
  the next line then says how many it left out (`suppressed_lines`).

What a process that may connect can do, besides reading every advisory:

- Hold the 8 connections, so that other consumers are turned away.
- Connect in a loop. The agent accepts at most 100 connections per second
  and 16 wait to be accepted, so the connect of another consumer can fail
  with `EAGAIN` and has to be tried again.

It cannot make the agent spend more than that, grow the agent's memory,
fill its log or slow its probing: every consumer has a bounded queue and
its own writer, and the engine never waits for one. Give access to the
users of the consumers only.

## Metrics

Exported only with `path_healing_enabled: true`.

| Metric | Type | Attributes | Description |
|--------|------|-----------|-------------|
| `rpingmesh.agent.path_healing_active` | Gauge | — | `1` while the socket is listening and the engine runs, `0` when path healing could not start (no socket, or service tracing does not run) |
| `rpingmesh.agent.path_healing_consumers` | Gauge | — | Connected consumers |
| `rpingmesh.agent.path_healing_paths` | Gauge | `source_rdma_device` | Tracked paths |
| `rpingmesh.agent.path_healing_flows` | Gauge | `source_rdma_device`, `state` (`degraded`, `other`) | Tracked traced flows; `degraded` over the configured number of windows |
| `rpingmesh.agent.path_healing_candidate_labels` | Gauge | `source_rdma_device` | Candidate labels being probed |
| `rpingmesh.agent.path_healing_windows_total` | Counter | `source_rdma_device`, `result` (`evaluated`, `incomplete`) | Evaluation windows. In an `incomplete` window a probe result was missing, and no path of the RNIC got a verdict |
| `rpingmesh.agent.path_healing_advisories_total` | Counter | `source_rdma_device`, `source_tor`, `target_tor`, `outcome` | Advisories. `outcome` is `steer` or the reason of a `none` advisory |
| `rpingmesh.agent.path_healing_events_total` | Counter | `result` (`delivered`, `dropped`, `unconsumed`) | Deliveries to consumers: written, dropped because a consumer's queue was full, or published while nobody was connected |
| `rpingmesh.agent.path_healing_results_dropped_total` | Counter | `reason` (`queue_full`, `untracked`, `late`, `unusable`) | Probe results the engine could not use: its input queue was full, `path_healing_max_paths` was reached, the result arrived after its window was evaluated, or it had no send time |

No metric carries a GID, a flow label or a destination RNIC.

Candidate probes are counted in no probe metric: neither in `rpingmesh.*`
nor in `rpingmesh.service.*`, and not in the analysis reports.

## Troubleshooting

| Observation | Likely cause |
|-------------|--------------|
| `Path healing is enabled but could not start` in the log, `path_healing_active` is 0 | The socket's directory does not exist (the drop-in is missing), it or a directory above it is writable by group or others or belongs to another user, or the path is in use by another agent. The log line names the directory |
| `Path healing is enabled but service tracing does not run` in the log, `path_healing_active` is 0, no socket | The eBPF tracer of service tracing could not start; the log line before it says why. `rpingmesh.agent.service_trace_active` is 0 as well |
| `path_healing_socket_mode must be a quoted octal string` at startup | The mode is written without quotes in the YAML file |
| No advisory although a flow loses packets | Fewer than `path_healing_min_probes_per_window` probes per window on the flow (many flows share the service-tracing rate); loss below the threshold; `rpingmesh.agent.service_trace_active` is 0; or the windows are incomplete |
| `path_healing_windows_total{result="incomplete"}` grows steadily, and the log says `Path healing has no verdict for windows of this RNIC` (at most once per minute and RNIC, when three or more windows were incomplete) | Probe results are dropped before they reach the engine, and without every result of a window no path of that RNIC is judged. Check `path_healing_results_dropped_total{reason="queue_full"}`, the agent log for `Result channel full`, and whether the metrics export is blocked. A pinglist target with an unparsable GID has the same effect |
| The same during heavy loss | The prober reports lost probes in a batch every 10 s. When more than about 1000 probes of one RNIC are lost within 10 s (about 100 per second, all pinglists together), the batch does not fit its result queue of 1024 and the rest is dropped (`Result channel full`). Path healing gives no advice for that RNIC while this lasts. Loss of that size is not the fault of one ECMP path |
| Only `none` advisories with `no_alternate_evidence` | Candidate probing is off (`path_healing_candidate_labels: 0`) and the application has one flow per peer |
| `none` advisories with `path_table_full` | The path table is full (`path_healing_paths` is at `path_healing_max_paths`), so the agent probes no candidate labels: raise `path_healing_max_paths`. Or the host has more than 252 traced flows toward one remote RNIC. A flow gets this reason whenever its remote RNIC had no room for candidates and the other measured labels do not justify a steer, also when some of them are healthy or all are degraded; a `steer` that the application's own flows justify is still given |
| No advisory for the flows to a host whose agent was restarted | For one to two minutes after the restart the probes still go to the old responder and the remote RNIC has no verdict. The log says `resolving the destinations again`. If it lasts longer, check that the remote agent registered with the controller |
| The log says `Path healing has no verdict for destinations of this RNIC` (at most once per ten minutes and RNIC) | For five minutes or more the probes toward that many remote RNICs went to more than one responder queue pair, or not to the one that answers: the cluster-monitoring pinglist and service tracing have different queue pair numbers for the remote RNIC and do not converge. The flows to those remote RNICs get no advice while it lasts. Check the registration of the remote agent at the controller (a stale record, or two agents for one GID) |
| Only `none` advisories with `not_path_specific` | Many paths of the RNIC, or the other labels to that destination, lose a probe now and then or have probes above `path_healing_healthy_rtt_ns`. The loss or delay is not confined to one path, or the healthy RTT is set below what the fabric normally shows |
| The same `steer` advisory every cool-down | The consumer did not move the flow, or moved it in a way the agent does not see (a UDP source port change) |
| `events_total{result="unconsumed"}` grows | No consumer is connected |
