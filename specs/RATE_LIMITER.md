# Formal model of the rate limiters and the send schedule

One goroutine of the prober, the probe loop, sends all probes of an RNIC. It works
through lists of three *kinds*: the ToR mesh, the inter-ToR targets and the traced
service flows. Each kind has a rate limiter of its own. Meanwhile, other goroutines
replace the lists, change the rate caps, and slow everything down when the host is
overloaded. This directory has a [Quint](https://quint-lang.org/) model of it,
`rate_limiter.qnt`, which answers three questions: does the prober ever send more than
it is allowed to, does every target get its probes, and does the full rate come back
after a slowdown?

[TLC](https://github.com/tlaplus/tlaplus) checks the model in every reachable state of
small instances. [Apalache](https://apalache-mc.org/) proves the rate bound of one
limiter for intervals of any length. Model-based tests replay executions of the model
against the code. No RDMA hardware is needed.

```sh
make test-quint QUINT_ONLY=rate_limiter.qnt
make test-mbt
```

## Results

- While no kind loses all its targets, every limiter keeps its rate, in every window of
  time and however the configuration changes.
- When a kind loses all its targets, one probe can escape the limiter; see [finding
  1](#findings).
- If the updates of the lists are not too close, every target is served, also when the
  sends are slow.
- After an overload the full rate comes back.
- The prober and the watchdog agreed with the model in every step of 1000 new random
  executions.
- [Finding 2](#findings), slow sends that starve two of the three kinds, is repaired. The
  others are not. The model checked repairs for two of them.

## What the code does

**The limiter is a token bucket with room for one token.** `RateLimiter` does not count
tokens. It keeps the time of the next free slot and the interval between two slots.
Reserving a slot moves the next one by an interval. This is the same as a bucket of
capacity one that refills in one interval: a token is worth `interval` ticks, and the
model's `owed` is what is missing from a full bucket. A slot that passes unused is lost,
so there is no burst after a pause.

**A limiter belongs to a kind, not to a target.** Its rate for the two pinglist kinds is
`min(1 / probe_interval, cap) × targets × multiplier`. For the flows it is
`service_tracing_probe_rate_per_second × multiplier`, whatever their number is. There is
no limit for all kinds together: the total is the sum of the three.

**A target gets its share by passes.** A pass visits every target of its kind once.
Passes of one kind start at least `probe_interval_ms` apart
(`service_tracing_probe_interval_ms` for the flows).

**A change of the rate does not move the next slot.** The new interval counts from the
next permit on.

## Findings

Each has a counterexample in `checks.json`. Findings 1, 3 and 4 also have a test that
states today's behaviour. A repair makes the test fail: then change the model, too.

### 1. One probe escapes the limiter when a kind loses its last target

`emptied_window` violates `ReconfigurationSafety`, `RateBound` and `BurstBound`:

1. The loop refreshes its passes. The mesh pass still has targets, and its next slot is
   some time away.
2. A pinglist update arrives that has no mesh targets. The rate becomes 0, which
   `SetRate` reads as "no limit".
3. The loop asks the limiter, which is off, and sends the next probe of the old pass at
   once.

The next iteration sees the new list, so there is at most one such probe for each update
(`BoundedExcess`). It goes to a target that has just been removed. If the targets come
back before the slot is booked, the limiter still charges the probe. This heals by
itself at once. Repair that the model checked: keep the limiter of a kind without
targets on (`limits_empty`). Test: `TestSendAfterLastTargetToday`.

### 2. Slow sends starved the other kinds (repaired)

The loop sends one probe at a time and waits for its completion. If every send takes as
long as the slot interval of the ToR mesh, or longer, a mesh slot is free at every look.
The loop used to prefer the first kind among those that are ready, so it always took the
mesh. The inter-ToR targets and the flows got **no probe at all** as long as this lasted.
The instance `mesh_first` has this behaviour and violates `NoStarvation`.

The slot interval of the mesh is `probe_interval_ms / targets / multiplier`: 5 ms for
100 targets with the default configuration. A send normally takes microseconds, so this
needs a fault, such as send completions that are late, or a very short
`probe_interval_ms`.

Now the kinds that are ready take turns (`turn`, `sendTurn` in the code), and
`slow_sends` has `NoStarvation`. Slow sends still slow all kinds down: when all are always
ready, each gets a third of the sends. Test: `TestSlowSendsStarveNoKind`.

### 3. After an update a kind can pause for up to 10 s

`pinglists` violates `NoOversleep`. An update cuts the running passes. If the interval
of a cut pass has not ended yet, the loop forgets that this kind has targets, and sleeps
until the next slot of another kind. This can be long when that kind has few targets: 10
s for one inter-ToR target at 1 probe/s and a multiplier of 0.1. The loop never sleeps
longer than 10 s. The pause happens once after an update. Repair that the model checked:
remember that the kind has targets (`knows_new`). Test: `TestUpdateDelaysPassToday`.

The loop also does not wake up when a rate or a list changes. A recovery or a new target
thus takes effect after the present sleep, of up to 10 s.

### 4. Two probes to a target can be closer than the interval

`target_window` and `flow_window` violate `TargetSpacing`. Passes start an interval
apart, but a target can be late in one pass and early in the next. For the pinglist
kinds this needs an update or a change of the rate. The flows have a new random order in
every pass, so for them it is normal when the slots are shorter than the interval, that
is, with `service_tracing_probe_rate_per_second` above `1000 /
service_tracing_probe_interval_ms`. The defaults (100 and 10 ms) are just not above it.
The average holds: a window of `W` has at most `W / interval + 2` probes to a target
(`PerTargetBound`), and while nothing changes, pinglist targets have the exact spacing
(`SteadyTargetRate`). Test: `TestTwoProbesWithinIntervalToday`.

### 5. Updates that come faster than a pass starve the end of a list

`endless_updates` violates `PinglistsServed`: every update starts the list from its
beginning. Updates that leave time for a pass do no harm (`spaced_updates`). A mesh pass
takes `probe_interval_ms / multiplier`, so 0.5 s to 5 s by default, and an inter-ToR
pass at 1 probe/s takes 1 s to 10 s. Regular updates come every 300 s and early ones not
more often than every 30 s. So this needs an unusual configuration, for example
`probe_interval_ms` above 3000 together with a long throttle and early refreshes.

New flows do not cut the pinglist passes, however often they come (`flow_churn`). The
flows themselves need changes that leave time for the first send of a pass, and a random
order. The service monitor waits 1 s after a change, which provides the first.

## Properties

Safety needs no fairness assumption. A *window* is any span of time of up to `HORIZON`
ticks. The model lets one start at any permit, or at any attempt.

| Property | Meaning |
|----------|---------|
| `RateBound` | In any window a kind gets at most one permit, and one more for each interval that passes. When the rate changes in the window, the shortest interval counts. |
| `ChargeBound` | The exact bound while the rate changes: every permit but the last is paid for with the interval that was set when it was given. |
| `BurstBound` | No two permits at the same time, and no credit for unused slots: the capacity is one token. |
| `TokenConservation` | Every tick either pays for a permit or is lost because the bucket was full. What was charged is what was paid plus what is still owed. |
| `AggregateRateBound` | All kinds together get at most the sum of what the configuration allows each of them. |
| `ReconfigurationSafety` | A permit is given only when its slot has come, whatever changed before, also between the check and the booking. |
| `MultiplierConsistency` | Every limiter has the interval that follows from the lists, the caps and the multiplier, and the multiplier is the one of the watchdog, once it has told the prober. |
| `FailSlow` | The multiplier slows probing down to the end of the ladder, and never stops it. |
| `RoundingBound` | The rounding of an interval makes a round of all targets shorter by less than one time unit for each. |
| `AttemptsNeedPermits` | A success needs an attempt, and an attempt a permit. |
| `AttemptBound` | In any window there are at most two attempts more than intervals. |
| `PerTargetBound` | In any window a target gets at most two permits more than pass intervals. |
| `SteadyTargetRate` | While nothing changes, permits for a pinglist target are as far apart as its rate says. For a flow this holds on average. |
| `BoundedExcess` | What is left of `RateBound` with finding 1: each time a kind loses all its targets, one permit may be early or free. |

Liveness needs fairness.

| Property | Meaning | Assumes |
|----------|---------|---------|
| `NoStarvation` | Once the changes have ended, every listed target gets permits again and again. | `TimePasses`, `LoopRuns`, `ChangesEnd` |
| `PinglistsServed` | The same while changes go on for ever, for targets that are in every list. | `TimePasses`, `LoopRuns`, and time for a pass between two updates (`GAP`) |
| `FlowsServed` | The same for the flows. | also `OrderIsRandom` |
| `EventualRecovery` | After the overload, the multiplier returns to 1 for good, all limiters have their full rates, and every target is served. | also `WatchdogRuns` |
| `LooksAgain` | The loop begins another iteration again and again, also when sends are slow. | `TimePasses`, `LoopRuns` |

### Steady and changing rates

While the rate stays the same, a kind gets at most `1 + W / interval` permits in a
window of `W`. This is exact (`NeverFull` shows a window that has as many), and it is
also the integral of the rate, plus one (`FluidBound`).

When the rate changes, two different bounds are possible. The model has the first one:

- `RateBound` with the **fastest** rate of the window holds.
- The integral of the rate, plus one, does **not** hold (`fluid_window` violates
  `FluidBound`). A permit costs the interval of its moment. If the rate drops right
  after it, the next slot still comes after the old, short interval. In the other
  direction the loop is slower: after the rate has risen, the slot that was booked last
  still counts by the old, long interval.

### Permit, attempt and success

| | In the model | In the code |
|---|---|---|
| Permit | `books` | `reserveSend`: the slot is taken |
| Attempt | `transmits` | `sendProbe` calls `transmit`. A malformed GID has a permit and no attempt (`rejects`) |
| Success | `returns(true)` | `SendProbe` returned T1 and T2. It says nothing about the delivery |

The limiter counts permits. The time of a permit is the loop's reading of the clock, and
the attempt comes later. So two attempts can be closer than two permits
(`AttemptSpacing` is violated), but over any window there is only one more. A failed
send gives no slot back; otherwise failures would raise the rate (`refunds`).

## Who guarantees what

What the environment has to provide:

| Assumption | In the model | Who provides it |
|------------|--------------|-----------------|
| The clock of the prober does not go back | `tick` | Go's monotonic clock |
| A list has every target once | `PINGLISTS`, `FLOWS` | `NoDuplicateInList` of `pinglist.qnt`. An RNIC that is in both lists gets the probes of both |
| A kind keeps a target | needed by `RateBound`; `emptied_window` lacks it | Nobody: finding 1 |
| A send returns (`LoopRuns`, weak fairness) | `returns` | The timeout of the send completion, 1 s |
| Updates leave time for a pass | `GAP`; needed by `PinglistsServed` | `ClusterMonitor` and the service monitor, by their minimum delays: finding 5 |
| The order of the flows is random (`OrderIsRandom`, strong fairness) | `chooses` | `rand.Shuffle` in `passTargetsLocked` |
| The flows have a rate cap | `uncapped_flows` violates `BurstBound` without it | The configuration, which refuses 0 |
| The pressure on the host ends (`ChangesEnd`), also below 75 % of the threshold | `samples(Clear)` | The host. Between the two thresholds the multiplier stays as it is |
| The watchdog runs (`WatchdogRuns`, weak fairness) | `samples`, `throttles` | The Go runtime |

The implementation has to provide the rest. Each duty is a field of `CODE`, and an
instance without it must fail:

| Instance | Without | Violates |
|----------|---------|----------|
| `unbooked` | Booking a slot for each send | `RateBound`, `TokenConservation` |
| `credit` | Losing the slots that pass unused | `BurstBound`, `RateBound`, `TokenConservation` |
| `fresh_start` | Keeping the next slot when the rate changes | `RateBound`, `TokenConservation` |
| `forgets_multiplier` | Keeping the multiplier over a pinglist update | `MultiplierConsistency` |
| `old_count` | Counting the targets again at an update | `MultiplierConsistency` |
| `early_restart` | Ending the interval of a pass that an update cut | `PerTargetBound` |
| `restarts_all` | Keeping the pinglist passes when the flows change | `PinglistsServed` |
| `refunds` | Charging failed sends, too | `AttemptBound` |
| `stays_slow` | Stepping the ladder up again | `EventualRecovery` |
| `mesh_first` | Taking turns among the kinds that are ready | `NoStarvation` |

The `…Without…` properties leave out one fairness assumption each and must fail. The
`Never…` checks show that the model reaches the interesting situations.

## How the models fit together

No state is shared, and nothing checks these links by machine: they were compared by
hand.

| This model assumes | Guaranteed by |
|--------------------|---------------|
| A list has every target once | `pinglist.qnt`: `NoDuplicateInList` |
| At most 4096 targets of a kind, so that no interval is rounded to 0 (`NeverOff`) | `pinglist.qnt`: `BoundedAssignment` |
| The lists stop changing, or leave time for a pass | `pinglist.qnt` has no such guarantee: its monitor fetches at any time. The delays of `ClusterMonitor` provide it |
| A send returns | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md) assumes the same (`SendsReturn`); the bridge's timeout provides it |

| This model guarantees | Assumed by |
|-----------------------|------------|
| `LooksAgain`: the loop begins another iteration after each send, and after 10 s at the latest when it sleeps | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md): `SweepRecurs`, the sweep of stale probes runs however many sends there are |
| One send at a time (`loop` has one target) | The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md), instance `prober`: one loop sends and sweeps |
| `PinglistsServed`, `NoStarvation` | Nothing. Together with `EventualConvergence` of `pinglist.qnt`: the right targets are probed in the end |

The argument is not circular: the rates do not depend on ACKs or results, and
The [model of the probe life cycle](../lean/PROBE_LIFECYCLE.md) makes no assumption about when a probe starts. There is one loop
back: three timeouts of a target ask for an early refresh of the pinglist, which cuts
the passes. This is why `ClusterMonitor` has to keep these refreshes apart.

## Mapping to the code

| Step | Code |
|------|------|
| `looks` | `internal/agent/prober.go` `probeLoop`: `time.Now()`; `refreshPasses` |
| `chooses`, `sleeps` | `chooseSend`, the second half of `nextSend`; `sendDelay`; `RateLimiter.Delay` |
| `books` | `reserveSend`; `RateLimiter.Reserve` (`internal/probe/ratelimit.go`) |
| `transmits`, `rejects`, `returns` | `sendProbe` |
| `wakes` | The timer of `probeLoop` |
| `updatesPinglists` | `UpdateTargets`, called by `ClusterMonitor` |
| `updatesFlows` | `UpdateServiceTargets`, called by the service monitor |
| `setsCaps` | `SetPerTypeRateLimit` |
| `samples` | `internal/agent/watchdog.go` `tick`, `assess`, `nextLevel` |
| `throttles` | `SetRateMultiplier` |
| `calms` | None: the environment |
| `tick` | The clock |

| State | Code |
|-------|------|
| `limits` | `torMeshRate`, `interTorRate`, `serviceRate`: `minInterval`, and `next` minus the loop's `now` |
| `passes` | `sendPass`: `targets[next:]`, whether `targets` is empty, and `notBefore` minus `now` |
| `lists`, `periods` | `targets`, `serviceTargets`; `perTypeRate.pps`, inverted |
| `slow` | `rateMultiplier`, inverted |
| `news` | `targetsGen`, `serviceGen` against `seenGens` |
| `turn` | `sendTurn` |
| `level`, `pending` | `levelIdx`; the time between two calls of `SetRateMultiplier` |

`calm`, `gap` and `window` exist for the properties only.

**Locks and steps.** Each step holds the locks that the code holds. The loop reads the
lists under `targetsMu` and the limiters under `rateMu`, one after the other, so a
change can come between `looks`, `chooses` and `books`. `UpdateTargets` changes the list
and the rates under `targetsMu`, and the loop sees the new list only after both, so it
is one step. `chooses` asks up to three limiters in one step, although the code takes
the lock for each: whether one limiter allows a send does not depend on the others.

## Model-based tests

| Test | What it does |
|------|--------------|
| `TestRateLimiterTraces` (`internal/agent/rate_limiter_mbt_test.go`) | Replays the committed executions of the instance `replayed` against the `Prober` and the `Watchdog`, step by step, on a clock of its own. After each step it compares the limiters, the passes, the decision of the loop, the multiplier and the level of the watchdog. A second prober shows that the watchdog reaches all of them |
| `TestRateLimiterModel` | The same with new executions (`make test-mbt`) |
| `TestProbeLoopKeepsRates` (`prober_rate_loop_test.go`) | Runs the whole `probeLoop` on the fake clock of `testing/synctest`, while another goroutine changes the lists, the caps and the multiplier. It checks `AttemptBound` and `PerTargetBound` on the sends, and that every target gets its rate after the changes |
| `TestSlowSendsStarveNoKind` (same file) | Runs the loop with sends that take as long as a slot of the ToR mesh, and longer: every kind gets its turns |
| `…Today` (same file) | State findings 1, 3 and 4 |

For the replay, `nextSend` was split into its two halves, so that an update can come
between them. Its behaviour is the same. The test fails unless the executions reach each
of the situations that `rateSituations` lists, such as an update between check and
booking, the longest sleep, or each reading of the watchdog at each step of the ladder.

To see whether the tests notice a fault, 32 changes were made to the code by hand, such
as a multiplier that is not applied, a limiter that is off by 1 ms, or a pass that
starts early. The replay or the tests of the loop noticed every one.

## Verification results

Measured on Linux x86-64 with 4 CPUs, Quint 0.35.0, the TLC of Apalache 0.62.4 and two
checks at a time, with other work on the machine. Times differ between machines; the
state counts of the passing checks do not. About 30 s of each time is the start of Quint
and TLC. All 63 checks end as expected, which takes about 25 min in total.

TLC explored each instance of the passing checks completely:

| Instance | What it is about | Checked | Distinct states | Depth | Time |
|----------|------------------|---------|-----------------|-------|------|
| `pinglists` | Two kinds, a list with a changing target count and order, throttling | 4 safety properties | 2,364,696 | 106 | 58 s |
| `three_kinds` | Three kinds, changes of the lists and flows | 4 safety properties | 1,338,842 | 136 | 46 s |
| `mesh_window` | Windows of one kind, all changes | 9 safety properties | 427,440 | 76 | 44 s |
| `caps_window` | Rate caps that change | 9 safety properties | 564,512 | 79 | 52 s |
| `ladder_window` | All four steps of the ladder | 9 safety properties | 449,579 | 89 | 45 s |
| `service_window` | Flows with one aggregate rate | 9 safety properties | 376,342 | 66 | 47 s |
| `pair_window` | Windows of two kinds | 9 safety properties | 8,283,030 | 129 | 174 s |
| `rounded_window` | An interval that is rounded | 9 safety properties | 258,544 | 86 | 47 s |
| `target_window` | Windows of one pinglist target | 11 safety properties | 2,468,434 | 94 | 125 s |
| `flow_window` | Windows of one flow | 11 safety properties | 1,261,422 | 87 | 67 s |
| `attempts_window` | Windows of attempts | 3 safety properties | 1,619,598 | 82 | 73 s |
| `steady_window` | Nothing changes | 14 safety properties | 804 | 68 | 36 s |
| `emptied_window` | A list that becomes empty: what holds in spite of finding 1 | 4 safety properties | 1,599,691 | 133 | 73 s |
| `pinglists_live` | Changes that end | `NoStarvation` | 82,964 | 121 | 50 s |
| `three_live` | The same with three kinds | `NoStarvation` | 488,078 | 202 | 112 s |
| `slow_sends` | Sends that take as long as a slot of the mesh | `NoStarvation`, `LooksAgain` | 347,070 | 149 | 81 s |
| `recovery_live` | An overload that ends | `EventualRecovery` | 28,384 | 55 | 36 s |
| `spaced_updates` | Endless updates with time between them | `PinglistsServed` | 3,114 | 51 | 30 s |
| `flow_churn` | Endless changes of the flows | `PinglistsServed` | 273,304 | 202 | 42 s |
| `spaced_flows` | The same with time between them | `FlowsServed` | 613,706 | 259 | 104 s |
| `cut_flows` | Changes that let a pass begin, but not always end | `FlowsServed` | 39,228 | 75 | 34 s |
| `limits_empty` | Finding 1 repaired | 9 safety properties | 191,453 | 89 | 39 s |
| `knows_new` | Finding 3 repaired | 5 safety properties | 2,258,708 | 96 | 58 s |

Three passing checks are with Apalache, about 30 s each:

| Module | Checked | For |
|--------|---------|-----|
| `window_starts`, `window_goes_on` | `RateBound`, `ChargeBound`, `TokenConservation` by induction | One limiter, any intervals and any length of the window |
| `interval_proof` | `NeverOff`, `NearlyExact` | Up to 4096 targets, pass intervals from 1 ms on |

The other 36 checks have to fail, and do: the counterexamples of the findings, the
bounds that are not true, the instances without one duty or one assumption (also
`early_permits`, the proof without the check of the slot), and the situations that must
be reachable.

The replay compared 1000 new executions of 40 steps with the race detector on, and 400
executions of 80 steps. There was no difference between the model and the code.

## Limits

- **The model is finite.** It has up to three kinds, three targets of a kind, intervals
  of a few ticks and windows of up to 12 ticks. Longer windows follow for one limiter
  from the Apalache proof: it has no bound on time, intervals or permits. The proof is
  about the limiter alone, without the loop, and with a limiter that is always on.
- **Time is discrete.** One tick is the smallest difference that the model knows. A tick
  has no fixed length: in the replay it is 10 ms. Changes within one tick happen in any
  order.
- **Floating point is not modelled.** The code computes a rate as a `float64` and turns
  it into a whole number of nanoseconds, rounded down. The model divides whole numbers
  and rounds down, too (`rounded_window`). `interval_proof` shows for whole numbers, up
  to 4096 targets and `probe_interval_ms` from 1 on, that an interval is at least 244
  ns, so that it never becomes 0, and that rounding raises the rate by less than 1/244
  in the worst case. With 100 targets and 500 ms it is less than one part in a million.
  The error of `float64` itself, about 1 ns here, comes on top of this and is not
  proved. The replay accepts a difference of 1 µs.
- **The properties speak about the prober's clock.** A probe leaves the RNIC later than
  `transmit` is called, and the queues of the RNIC and the fabric can compress the
  spacing. The model says nothing about the rate on the wire.
- **`NoStarvation` gives no time.** It says that a target is served, not how soon.
  `TestProbeLoopKeepsRates` checks the achieved rate for one configuration.
- **Limits are per RNIC.** Each prober has its own limiters. The probes that a target
  receives from all probers are not in the model.
- **Not in the model:** how the watchdog measures CPU and memory (the replay covers the
  thresholds), flow labels, the stop of the prober, and probes that the responder
  answers.
