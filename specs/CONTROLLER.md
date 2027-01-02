# Formal models of registration and pinglists

The controller tells every agent which RNICs to probe. It keeps no state for this
of its own: the agents register their RNICs again and again, the rows are in rqlite
or PostgreSQL, and each pinglist is made from a query. Agents, controllers and the
database can each be late, fail or restart, so three things have to be shown: that
the table follows the running agents, that a pinglist follows the table and the
topology, and that both catch up after any trouble.

Two independent [Quint](https://quint-lang.org/) models state this:

- `registration.qnt`: agents that start, end and send heartbeats; their requests;
  the controllers; the transactions of the database; expiry and cleanup.
- `pinglist.qnt`: the queries of a controller, the choice of the targets, and the
  agent's cluster monitor, while the registry changes in any way that the first
  model allows.

[TLC](https://github.com/tlaplus/tlaplus) checks them in every reachable state of
small instances, and model-based tests replay their executions against the code. No
RDMA hardware is needed.

```sh
make test-quint QUINT_ONLY=registration.qnt
make test-quint QUINT_ONLY=pinglist.qnt
RPINGMESH_TEST_POSTGRES_URI=<uri> make test-mbt   # see "Model-based tests"
```

## Results

- With requests that end when their sender gives up or ends, all properties below
  hold for registration, on rqlite and on PostgreSQL.
- A request that outlives its sender breaks three of the eight safety properties, and two
  more on PostgreSQL; see [Findings](#findings). The next heartbeat repairs it, within
  60 s if it gets through. None of the findings is fixed here.
- Every single pinglist is right for the registry that the controller read. The two
  lists of an RNIC together can have the same RNIC twice for one update interval.
- The lists of an agent become right again after the registry has stopped changing,
  whatever failed before.

## Findings

Each has a counterexample in `checks.json` and a test. The tests state the
behaviour of today, so a repair makes them fail.

### 1. A late registration replaces a newer one (both databases)

The registry has no order between the processes of an agent. `rqlite_late` violates
`NoStaleOverwrite`, `AckedIsRegistered` and `NoGapDuringUpdate`:

1. A process sends its registration with queue pair number (QPN) 1, and a controller
   passes it on. The host loses power.
2. The host starts again. The new process registers QPN 2 and gets its response.
3. The database executes the first request. The row has QPN 1 again.

Until the next heartbeat of the new process, every prober that fetches a pinglist
sends to a queue pair that does not exist, and reports a loss that the network did
not have. The window is small: the RPC ends after 10 s, and the new process has to
be faster than the old request. A late request of the *same* process does less
harm: it sets `last_updated_epoch` back. Test: `TestPostgres_LateRegistrationWins`.

### 2. Overlapping registrations of one agent do not replace each other (PostgreSQL only)

Under READ COMMITTED the `DELETE` of the second registration waits for the rows that
the first one deleted. When the first commits, the `DELETE` skips them, and it does
not see the rows that the first inserted, because its snapshot is older. The
`INSERT … ON CONFLICT` does see them
([PostgreSQL documentation](https://www.postgresql.org/docs/current/transaction-iso.html)).
`postgres_late` shows two results:

- **The agent's own row refuses the new QPN** (`SkipsAreJustified`). Both sets have
  the same RNIC. The insert finds an active row and leaves it. The response blames
  "another active agent", and the comment in `RegisterRNICs` that the `DELETE` has
  removed the agent's own rows is not true here.
- **The rows of both sets stay** (`WholeSetReplaced`), when the new process has other
  RNICs than the old one.

rqlite executes the transactions one after another, so the second set wins there.
Test: `TestPostgres_OverlappingRegistrations`, with real transactions.

### 3. A GID in another spelling is another RNIC (both databases)

`RegisterAgent` checks that a GID can be parsed, but stores its text, which is the
primary key. `fe80::1` and `fe80:0:0:0:0:0:0:1` get two rows (`two_spellings` violates
`UniqueRegistration`). Then a pinglist has the RNIC twice, and the RNIC itself as a
target (`two_spellings` of `pinglist.qnt`). It is also a way around the rule that an
active GID cannot be taken over. Agents always send one spelling, so this needs
another client. Test: `TestRegisterAgent_KeepsGIDSpelling`.

### 4. An RNIC can be in both lists of one prober

The agent fetches its two lists with two RPCs. If an RNIC moves to another ToR
between them, or one RPC fails and the agent keeps the old list, it is in both
(`controller` violates `NoDuplicateTarget`). The prober then probes it twice as often
as others, once with a wrong ToR, until the next update. `fixed_tors` has the
property.

### 5. RNICs of the same host can become targets

This is documented behaviour: if the requester's row is missing or cannot be read,
the controller does not know its host. `controller` violates `NoSameHost`, and
`known_requester` has it.

### Repairs that the models checked

| Repair | Instances | Result |
|--------|-----------|--------|
| A row for each agent with the number of its newest process and stamp. A registration locks it first and is refused if it is older | `rqlite_fenced`, `postgres_fenced` | Every safety property holds, also with late requests. Repairs findings 1 and 2 |
| Store every GID in one spelling | `canonical_gids` | `UniqueRegistration` holds. Repairs finding 3 |

The first one changes the protocol and the schema: agents have to send a number that
grows with each process. On PostgreSQL, locking the agent for the transaction alone
(an advisory lock) would repair finding 2 without it, but not finding 1.

## Properties of registration

Safety needs no fairness assumption.

| Property | Meaning |
|----------|---------|
| `UniqueRegistration` | At most one row is active for a GID. |
| `IdempotentRegistration` | Executing a registration twice leaves the table as executing it once, with the same answer. The next heartbeat only changes the time. |
| `NoStaleOverwrite` | No row is from an earlier process of its host than the newest one that has registered, nor from an earlier stamp. |
| `WholeSetReplaced` | All rows of an agent are from one process: an RNIC that is gone does not stay. |
| `SkipsAreJustified` | An RNIC is refused only because another agent holds an active row for it. |
| `AckedIsRegistered` | A registration that was acknowledged is in the table until it is older than `active_threshold_sec`, whatever restarts or is cleaned up. |
| `NoGapDuringUpdate` | A heartbeat does not take the RNICs out of the table for a moment. |
| `ReadsAreActive` | Reads return no row that is not active. |

Liveness needs fairness.

| Property | Meaning | Assumes |
|----------|---------|---------|
| `EventualExpiration` | The rows of a host that has gone for good leave the reads. | `TimePasses`, `RequestsEnd` |
| `EventualRemoval` | They leave the table. | also `ControllersRun`, `CleanupRecurs` |
| `EventualRecovery` | A process that keeps running is registered with its own queue pairs again and again, whatever happened before: failures, restarts, an expiry, a late request, or an RNIC that came from another host. | `TimePasses`, `RequestsEnd`, `CallsEnd`, `ControllersRun`, `HeartbeatsRecur`, `HeartbeatsGetThrough` |

## Properties of the pinglists

| Property | Meaning |
|----------|---------|
| `NoSelfProbe` | No RNIC is its own target. |
| `NoKnownSameHost` | No target is in the requester's host, if the controller found the requester's row. `NoSameHost` is the same without the condition. |
| `NoDuplicateInList` | No list has a GID twice. `NoDuplicateTarget` says it of both lists together. |
| `ValidTarget` | Every target was active, with this queue pair and location, when the controller queried the registry for the list. |
| `TopologyConsistency` | Mesh targets are in the requester's ToR. Inter-ToR targets are in other ToRs, one in each. All have the requester's address family. Between ToRs, and in the mesh without a ToR, all are on the requester's plane (rail), if it is known. |
| `BoundedAssignment` | No list is longer than `inter_tor_sample_size`, `unspecified_mesh_max_targets` (mesh without a ToR) and the agent's 4096. |
| `FullCoverage` | Nothing is left out without a reason: the mesh has every eligible RNIC up to its limit, and the inter-ToR list has as many ToRs as the sample and the eligible RNICs allow. |
| `NoRollback` | No list is replaced by one from an older state of the registry. |
| `FailureKeepsList` | A failed RPC does not take a list away. |
| `EventualConvergence` (liveness) | Once the registry stops changing, every list becomes and stays right for it: valid, complete, with the present queue pairs. Assumes `MonitorsRun`, `CallsSucceed` and `LeaderKnown`. |

The mesh of a named ToR has no limit in the controller. `ValidTarget` speaks of the
time of the query: a target can end, move or get another queue pair right after it
(`NeverOldResponder` shows this). `EventualConvergence` bounds how long this matters.

## rqlite and PostgreSQL

| | rqlite | PostgreSQL |
|---|--------|------------|
| Transaction of a registration | All statements in one HTTP request and one entry of the Raft log (`executeAll`) | `BEGIN`, the statements in one batch, `COMMIT`, under READ COMMITTED (`beginDelete` … `commit`) |
| Isolation | One after another | The statements interleave. Row locks make some of them wait |
| Deadlock | None | Detected; `execTx` begins again, at most 3 times, with the same stamp (`abort`) |
| Executed twice | Yes: after an error the client sends the request to the next node (`repeated`) | No |
| Reads | Level `weak`: for less than a second after a change of the leader a node can answer from an old state ([documentation](https://rqlite.io/docs/api/read-consistency/); `old_reads`) | The committed state |
| Deviations | Finding 1 | Findings 1 and 2 |

`old_reads` violates `NoRollback`: a stale read can replace a newer list. The other
properties hold with it, and `EventualConvergence` too, since the state ends.

The times in the table come from the clocks of the controllers, not of the database.
The cut-off for a takeover is computed together with the stamp, before the
transaction.

## Who guarantees what

What the environment has to provide:

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| A request ends when its sender gives up or ends | `OUTLIVES = false` | The RPC deadline of 10 s, which travels with the request, only bounds this. Not guaranteed: finding 1 |
| The clocks of the controllers agree to much less than `active_threshold_sec` | `OFFSET`; `skewed_clocks` violates `AckedIsRegistered` | NTP on the controllers |
| Every host has an `agent_id` of its own | `shared_agent_id` violates `AckedIsRegistered` | The configuration; the default is the host name |
| Two running hosts do not have the same GID | `shared_gid` violates `EventualRecovery` for the second one | The fabric |
| Clients spell a GID in one way | `two_spellings` | The agent (`gidToString` in Zig). Not checked by the controller: finding 3 |
| An acknowledged transaction is durable, and transactions are atomic | `DURABLE`, `ONE_TRANSACTION` | The databases |
| A stale read of rqlite is one change old, and ends (`LeaderKnown`, weak fairness) | `OLD_READS` | rqlite, by its election timeout |
| The clocks run (`TimePasses`, weak fairness) | `tick` | The hosts |
| Requests and calls end (`RequestsEnd`, `CallsEnd`, weak fairness) | `ends`, `receive` | The deadlines of the RPC and of the database calls |
| The controllers do not crash for ever (`ControllersRun`) | `crash`, `restart` | systemd |
| Not every heartbeat fails, and not every fetch (`HeartbeatsGetThrough`, `CallsSucceed`, strong fairness) | `advances`, `answersFor` | The network and the database |

There is no assumption that a message arrives, that messages keep their order, or
that a controller that answers has answered before.

The implementation has to provide the rest. Each duty is a constant of a model, and
an instance without it must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `merge_set` | Deleting the agent's rows first | `WholeSetReplaced`, `IdempotentRegistration` |
| `two_transactions` | One transaction for `DELETE` and `INSERT` | `NoGapDuringUpdate` |
| `take_over_active` | Leaving active rows of other agents alone | `AckedIsRegistered` |
| `never_take_over` | Taking over inactive ones | `EventualRecovery` |
| `volatile_rows` | Keeping the rows outside the controller | `AckedIsRegistered` |
| `no_heartbeat` | Registering again and again | `EventualRecovery` |
| `reads_everything` | The condition of the reads on the age | `ReadsAreActive` |
| `early_cleanup` | `stale_threshold_sec` ≥ `active_threshold_sec` (checked by the configuration) | `AckedIsRegistered` |
| `slow_requests` | An RPC deadline shorter than `active_threshold_sec` | `EventualRecovery` |
| `probe_self`, `probe_own_host` | Leaving out the requester, and its host | `NoSelfProbe`, `NoKnownSameHost` |
| `any_family`, `any_plane`, `any_tor`, `many_per_tor` | The rule in the name | `TopologyConsistency` |
| `sample_first` | Filtering before the sample is taken | `FullCoverage` |
| `unlimited` | The limits | `BoundedAssignment` |
| `cached_registry` | A query for each request | `ValidTarget` |
| `forget_on_failure` | Keeping the last list of each type | `FailureKeepsList` |
| `any_response` | Matching a response to its call (gRPC) | `NoRollback` |

`slow_requests` matters for the configuration: with an `active_threshold_sec` of 10
or less, a registration can be inactive when it is stored. The controller accepts
such a value.

The `…Without…` properties leave out one fairness assumption each and must fail. The
`Never…` checks show that the models reach the interesting situations.

## How the models fit together

Each model assumes what another one guarantees. No state is shared, and nothing
checks these links by machine: they were compared by hand.

| `registration.qnt` guarantees | `pinglist.qnt` assumes |
|-------------------------------|------------------------|
| `UniqueRegistration` | The registry has one row for a GID (`changes`). `two_spellings` shows what happens otherwise |
| `ReadsAreActive`: a query returns committed active rows | `readsCandidates`, `selects` |
| `NoGapDuringUpdate` | Nothing: `pinglist.qnt` lets any row disappear at any time, so safety does not depend on it |
| `EventualRecovery`, `EventualExpiration` | The registry in the end has the running agents and no others, so `EventualConvergence` is about the right RNICs |

| The controller's models guarantee | Assumed by |
|-----------------------------------|------------|
| `ValidTarget`: a GID and a QPN that belong together | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md): an ACK is recognized by the target's GID and QPN |
| `NoSelfProbe`, `TopologyConsistency` | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md) has no assumption about the target: a wrong one ends as a timeout |

Neither model assumes anything of `cq_polling.qnt`, `responder_ack.qnt` or
the [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md). A list with an old queue pair does not break the probe life
cycle. It only makes the probe time out, and many timeouts make the agent fetch its
lists early.

## Mapping to the code

| Step of `registration.qnt` | Code |
|------|------|
| `start` | `internal/agent/agent.go`: the RNICs found at start, new responder queue pairs |
| `send` | `agent.go`: the registration at start with its retries, and the heartbeat every 60 s; `buildRegistrationRequest` |
| `giveUp`, `receive` | `internal/agent/controller_client/controller_client.go`: `rpcTimeout` |
| `stamp` | `internal/controller/registry/registry.go` `RegisterRNICs`: `now` and `activeCutoff` |
| `executeAll` | `rqlite.go` `execTx` |
| `beginDelete`, `deleteRow`, `endDelete`, `insertRow`, `commit`, `abort` | `postgres.go` `execTx`, `execTxOnce`; the rest is PostgreSQL |
| `cleanup` | `registry.go` `CleanupStaleEntries`; `cmd/controller/main.go` `runStaleEntryCleanup` |
| `crash`, `restart` | The controller process |
| `end`, `vanish`, `tick` | The environment |
| `refuse` | None; only with `FENCE` |
| `visible` | `registry.go`: the condition on `last_updated_epoch` of every read |

| Step of `pinglist.qnt` | Code |
|------|------|
| `begin` | `internal/agent/cluster_monitor.go` `updateTargets`, by the timer or an early refresh |
| `readsCandidates` | `internal/controller/pinglist/pinglist.go`: `GetRNICsByToR`, `GetActiveRNICsInOtherToRs` |
| `selects` | `resolveRequester`, `eligible`, `GenerateTorMeshPinglist`, `GenerateInterTorPinglist` |
| `receives`, `fails` | `cluster_monitor.go` `fetchPinglists`, `capTargets`; `prober.go` `UpdateTargets` |
| `receivesLate` | None; only without `MATCH_RESPONSES` |
| `register`, `expire` | The registry |

| State | Code |
|-------|------|
| `rows` | The table `rnics`; `age` is the time since `last_updated_epoch` |
| `inc` of a row, `responder` | `qpn` |
| `host` of a row in `registration.qnt` | `agent_id` |
| `kept` | `lastTorMeshTargets`, `lastInterTorTargets` |
| `using`, `probed` | `Prober.targets` |

`newest`, `wrongSkips`, `ack`, and `from`, `me`, `version` and `rolledBack` exist for the
properties only.

## Model-based tests

| Test | Replays | Against |
|------|---------|---------|
| `internal/controller/registry/registration_mbt_test.go` | The instance `replayed` of `registration.qnt`: late and repeated requests, two controllers with different clocks, two spellings | `RnicRegistry` on a real PostgreSQL and rqlite. After every step the whole table, the answers of the registrations and the four reads are compared |
| `internal/agent/pinglist_mbt_test.go` | The instance `replayed` of `pinglist.qnt`: an RNIC with a ToR and one without | `ClusterMonitor`, `ControllerService` and `PinglistGenerator`. The test plays the RPC and the registry. After every choice and every step the targets are compared |

`go test` replays the committed executions, and `make test-mbt` new ones. The
registry's tests skip without a database: set `RPINGMESH_TEST_POSTGRES_URI`, and
`RPINGMESH_TEST_RQLITE_URI` for rqlite, whose table `rnics` they empty. The committed
executions and new ones ended without a difference on both databases (see below).
To see whether the tests notice a fault, 14 changes were made to the code by hand,
such as a shifted threshold, no `DELETE`, no check of the host, or no kept list. The
committed executions noticed all of them.

What they do not cover: transactions of PostgreSQL that overlap (`overlap_test.go`
has the two of finding 2), the random choice when the mesh without a ToR is cut (a
unit test), and the agent's own registration loop.

The replay found a mistake of the model, not of the code: the ages of very old
requests and rows stopped at the same value, so that the model refused a takeover
that the database allowed.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4 and two
checks at a time, with other work on the machine. Times differ between machines; the
state counts of the passing checks do not. About 30 s of each time is the start of
Quint and TLC.

`registration.qnt`: all 51 checks ended as expected. The passing ones, each of which explored its
instance completely:

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `rqlite` | 8 safety properties | 194,981 | 35 | 41 s |
| `postgres` | 8 safety properties | 1,000,947 | 66 | 66 s |
| `repeated` | 8 safety properties | 380,511 | 38 | 61 s |
| `two_controllers` | 8 safety properties | 142,288 | 27 | 46 s |
| `long_ttl` | 8 safety properties | 70,137 | 29 | 40 s |
| `rqlite_live` | 8 safety properties | 1,628 | 24 | 38 s |
| `postgres_live` | 8 safety properties | 3,136 | 37 | 37 s |
| `rqlite_live` | `EventualExpiration` | 1,628 | 23 | 42 s |
| `rqlite_live` | `EventualRemoval` | 1,628 | 23 | 40 s |
| `rqlite_live` | `EventualRecovery` | 1,628 | 23 | 40 s |
| `postgres_live` | `EventualExpiration` | 3,136 | 37 | 44 s |
| `postgres_live` | `EventualRemoval` | 3,136 | 37 | 47 s |
| `postgres_live` | `EventualRecovery` | 3,136 | 37 | 135 s |
| `rqlite_late_live` | `EventualRecovery` | 301,862 | 31 | 181 s |
| `rqlite_late` | 5 safety properties | 609,932 | 31 | 96 s |
| `postgres_fenced` | 8 safety properties | 1,182,804 | 42 | 115 s |
| `canonical_gids` | 8 safety properties | 66,908 | 38 | 59 s |
| `rqlite_fenced` | 8 safety properties | 205,112 | 27 | 70 s |

Of the other 33, 26 must find a violation and 7 must show that a situation is reachable.
All did.

`pinglist.qnt`: all 36 checks ended as expected. The passing ones, each of which explored its
instance completely:

| Instance | Checked | Distinct states | Depth | Time |
|----------|---------|-----------------|-------|------|
| `controller` | 9 safety properties | 341,510 | 19 | 55 s |
| `two_samples` | 9 safety properties | 7,618 | 18 | 39 s |
| `fixed_tors` | 10 safety properties | 243,860 | 19 | 48 s |
| `known_requester` | 10 safety properties | 32,708 | 19 | 36 s |
| `untagged` | 10 safety properties | 789,462 | 19 | 74 s |
| `untagged_unlimited` | 10 safety properties | 4,064 | 18 | 35 s |
| `short_agent_cap` | 9 safety properties | 32,021 | 18 | 39 s |
| `rails` | 10 safety properties | 8,906 | 18 | 34 s |
| `two_monitors` | 9 safety properties | 111,306 | 32 | 40 s |
| `old_reads` | 8 safety properties | 2,693,492 | 27 | 203 s |
| `monitor_live` | `EventualConvergence` | 5,885 | 19 | 36 s |
| `old_reads_live` | `EventualConvergence` | 66,460 | 27 | 65 s |

Of the other 24, 18 must find a violation and 6 must show that a situation is reachable.
All did.

`rqlite_late` has five of the eight safety properties; finding 1 is about the rest.
The checks of the two models take about 20 and 15 minutes with two at a time. Three at a
time ran out of memory in a container with 15 GB, and a check that is killed is reported
as failed.

Replayed in CI without a difference, with 40 steps each: 1000 new executions of
`registration.qnt` on PostgreSQL 15.19 and 1000 on rqlite 10.7.5, and 1000 of
`pinglist.qnt`. The committed ones also pass on PostgreSQL 16.

## Limits

- **The models are finite.** Registration has up to two hosts with two processes
  each, two RNICs, two requests at a time and two controllers. The pinglists have up
  to nine RNICs, three or four ToRs, two planes, two monitors and two changes of the
  registry. More of each is not expected to add behaviour, but that is an argument
  and not a proof.
- **Time is logical.** One tick stands for 100 to 300 s: `active_threshold_sec` is two
  ticks and `stale_threshold_sec` three. The models say in which order things can
  happen, not how long they take.
- **The databases are modelled from their documentation.** The two overlaps of finding
  2 and one-after-another transactions were compared with real servers. A stale read
  of rqlite and its repeated request were not.
- **The table of probe sources**, which fault localization uses, in `ControllerService` is not in
  the models. Neither are service tracing targets and flow labels.
- **`EventualConvergence` assumes that the registry stops changing.** In a fabric that
  always changes, a list is as old as the update interval.
- **A change of the topology configuration** is a restart of the agent with another ToR
  or plane. The requesting RNICs of `pinglist.qnt` do not move themselves.
