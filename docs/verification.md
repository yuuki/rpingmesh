# Formal verification

Parts of R-Pingmesh have formal models. This page says which, what is shown about them and
how, and what is not. Three kinds of statement must be kept apart:

| Statement | How it is shown | What it does not say |
|-----------|-----------------|----------------------|
| **The model is correct**: every execution of the model has the property | A proof in Lean 4 for any number of probes, slots and events; or, for the models that are still in Quint, a search of every state of small instances | Nothing about the code |
| **The code behaved like the model** in the executions that were recorded | Trace replay: tests record what the code does, and the transition function of the proofs must be able to do the same. The prober also runs executions that the model generates | Nothing about executions that were not recorded |
| **The code is correct** | Nobody has shown this | – |

## What is verified by what

| Target | Model | Model shown correct by | Code compared with the model by |
|--------|-------|------------------------|---------------------------------|
| Life cycle of a probe, `internal/agent/prober.go` | [lean/PROBE_LIFECYCLE.md](../lean/PROBE_LIFECYCLE.md) | Lean proofs: 12 safety properties and 1 liveness property | Replay of recorded traces, also of concurrent runs; executions of the model run against the code |
| Event ring between Zig and Go, `zig/src/ring.zig` | [lean/EVENT_RING.md](../lean/EVENT_RING.md) | Lean proofs: 11 safety and 3 liveness properties, with weakly ordered memory | Replay of traces of two threads |
| CQ polling, `zig/src/cq.zig` | [specs/CQ_POLLING.md](../specs/CQ_POLLING.md) | Quint and TLC, small instances | Nothing |
| ACK pairs of the responder | [specs/RESPONDER_ACK.md](../specs/RESPONDER_ACK.md) | Quint and TLC, small instances | Nothing |
| Registration, pinglists | [specs/CONTROLLER.md](../specs/CONTROLLER.md) | Quint and TLC, small instances | Executions of the model run against the code |
| Rate limiters, send schedule | [specs/RATE_LIMITER.md](../specs/RATE_LIMITER.md) | Quint, TLC and Apalache, small instances | Executions of the model run against the code |

## Method

The method follows the [Lean verification of Microsoft CCF](https://github.com/microsoft/CCF/tree/main/lean).

- A model is an ordinary Lean function `next : State → Action → Option State`. There is no
  language of its own on top of Lean. The proofs, the search of finite instances, the
  generator of executions and the trace replay all call this one function.
- Model, properties, proofs and trace checker are separate files, so a reader can judge what is
  claimed without reading a proof.
- Safety is proved with an inductive invariant. Liveness is proved from fairness assumptions that
  are written out as in TLA+.
- `Config.Contract` lists the mechanisms that the code must have. For each mechanism and each
  assumption there is a proved counterexample without it. For each theorem there are
  executions that satisfy its premises (`Witnesses.lean`), so no theorem is true only because its premises
  never hold.
- CI builds all proofs with warnings as errors, which refuses `sorry`; checks them again in
  Lean's kernel, apart from the tactics that found them; and refuses every axiom besides `propext`,
  `Classical.choice` and `Quot.sound`. Nothing needs an AI tool.

[lean/README.md](../lean/README.md) says how to run it and how to change it.

## Survey and priorities

The order follows what a fault would cost, how hard it is to see in a test, and the faults that were
found before.

| Priority | Target | Why | State |
|----------|--------|-----|-------|
| 1 | Life cycle of a probe | Every exported RTT and loss comes out of it. Three inputs arrive in any order on two goroutines. Three faults were found in it, each of which gave wrong measurements without any error | In Lean |
| 2 | Event ring | Without a lock between two languages. A wrong memory order loses or corrupts events, and tests on x86-64 cannot show it | In Lean |
| 3 | CQ polling | A lost wake-up stops all measurements of a queue. Three faults were found in the code | In Quint. Next |
| 4 | ACK pairs of the responder | Ownership of send slots between two threads; a fault corrupts answers | In Quint |
| 5 | Registration, pinglists | A database does the locking; its deviations are known and have tests | In Quint |
| 6 | Rate limiters | Mostly arithmetic about time, no concurrency | In Quint |

### The move from Quint to Lean

A model moves as a whole, in this order, and its Quint file is removed only at the end:

1. Write the model in Lean and compare it with the Quint model in the same finite instances:
   the reachable states, the transitions, every property, and every known counterexample.
2. Prove the properties for any size.
3. Record traces of the code and replay them.
4. Remove the Quint file, its checks in `specs/checks.json` and its CI job.

Both models that moved had the same results in Lean as in Quint. "Same graph" means that the sets of
states and of transitions were compared one by one and were equal, apart from steps that change nothing.

| Instance | States | Transitions | Compared |
|----------|--------|-------------|----------|
| `probe_lifecycle`: `contract_one_probe` | 48 | 74 | same graph |
| `probe_lifecycle`: `three_ack_pairs` | 1,657 | 5,099 | same graph |
| `probe_lifecycle`: `separate_emit` | 5,476 | 15,147 | same graph |
| `probe_lifecycle`: `two_ack_pairs` | 58,564 | 241,556 | same graph |
| `probe_lifecycle`: `prober_endless` | 44,668 | 222,975 | same graph |
| `probe_lifecycle`: `contract`, `contract_endless` | 110,592 | | same number of states |
| `event_ring`: `ring` | 48,752 | 132,904 | same graph |
| `event_ring`: `sequential` | 20,916 | 41,520 | same graph |
| `event_ring`: `ring_on_eventfd` | 30,392 | | same number of states |
| `event_ring`: `relaxed_sequential` | 20,916 | | same number of states |

The Quint models had 48 and 51 checks. Each has a counterpart: a theorem for a check that had to
pass, a proved counterexample for one that had to fail. Three instances of the ring that ran for ever
(`ring_endless`, `ring_of_four`, `wide_counter`) have no finite counterpart of the same size in Lean. The
theorems cover them, since they hold for any size and for endless executions, and `lake exe explore` runs a
finite `ring_of_four`. The comparison itself was made once and is not part of CI, because its other half is gone.

Still in Quint, and not lost: CQ polling, the responder's ACK pairs, registration, pinglists and
the rate limiters, with all their safety and liveness checks. Moving CQ polling is the next step. The
rule for weak fairness (`Behavior.leadsTo`) and the explorer can be used for it as they are; what is
missing is a recorder in `cq.zig` and a trace format for the verbs that it calls.

## Findings

Which side was wrong is stated for each.

| Finding | Wrong side | What was done |
|---------|-----------|---------------|
| A repeated ACK replaced T5 or T6, so an RTT could be too large | Code | Fixed before this work. Counterexample `last_copy_depends_on_order`, fixture `fault_last_copy_wins`, `TestProbeLifecycleTraces` |
| A failed send reported a probe that a sweep had already reported | Code (could not happen with one loop) | Fixed before this work. `unchecked_send_error_twice`, fixture `fault_send_error_after_timeout` |
| A duplicated probe mixed the timestamps of two ACK pairs | Code | Fixed before this work. Counterexample `any_pair_mixes`, fixture `fault_mixed_pairs` |
| With two ACK pairs, `AckOrderIndependence` and `FailuresAreJustified` do not hold | Requirement: no prober can satisfy it for a duplicated probe | The theorems state the premise of one pair; for more, `SinglePairSuccess`, `CompletePairSucceeds` and `FailuresLackAPair` hold |
| The counters of the ring would panic at 2^64 instead of wrapping around | None in practice: more than 500 years at a billion events per second | Documented. The theorems hold for wrapping counters |
| The tests of the ring ran in one thread, and no test could notice a weaker memory order | Test | `ring_trace.zig` runs two threads, and the replay refuses a trace whose memory orders break the contract |
| The move to Lean and the trace replay | – | No new difference between code and model was found |

## Assumptions and limits

- **The link between code and model is a test.** The recorders are in the code under test, and
  a step that they do not record is not compared. The
  tables "Mapping to the code" were made by hand.
- **Trusted:** Lean's kernel and the three axioms; that the definitions in `Properties.lean` say what
  was meant; for the replay and the explorer also Lean's compiler.
- **Trusted from the environment:** what each model lists under its assumptions, such as the
  memory order of an eventfd, or that the responder puts the same T3 into both ACKs.
- **Memory orders** are described by hand in the model of the ring. The compiler, the machine code and the atomics
  of Zig are not verified.
- **Each model stands alone.** That one guarantees what another assumes was compared by hand
  ([how the models fit together](../specs/RESPONDER_ACK.md#how-the-three-models-fit-together)).
- **Not in any model:** the verbs library and the RNIC, soft-RoCE, the contents of the metrics, the analyzer and its fault
  localization, LLDP, service tracing, and how long anything takes.
