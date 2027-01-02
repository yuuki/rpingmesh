# Lean models

Executable models of two parts of R-Pingmesh, proofs about them, and a checker that replays what the
code does. [docs/verification.md](../docs/verification.md) has the overview: what is shown, what is
not, and which models are still in Quint.

| Model | Describes | About |
|-------|-----------|-------|
| [PROBE_LIFECYCLE.md](PROBE_LIFECYCLE.md) | One result for each probe, with the right timestamps | `internal/agent/prober.go` |
| [EVENT_RING.md](EVENT_RING.md) | No event lost, repeated or torn, and no sleep with an event waiting | `zig/src/ring.zig` |

## Files

Each model has the same files in `Verification/<Model>/`. To judge what is claimed, read the first two and
the statements in `Theorems.lean` and `Liveness.lean`.

| File | Contents |
|------|----------|
| `Model.lean` | State, actions and the function `next`. Each mechanism of the code is a field of `Config` |
| `Properties.lean` | The properties, the fairness assumptions, and `Config.Contract`: what the code must provide |
| `Invariant.lean` | The inductive invariant and the proof that every step keeps it |
| `Theorems.lean`, `Liveness.lean` | The properties, proved for any size |
| `Instances.lean` | Finite instances, and what is expected of each |
| `Counterexamples.lean` | For each mechanism, an execution without it that breaks a property |
| `Witnesses.lean` | The premises of the theorems hold together, and each fairness assumption is needed |
| `Replay.lean` | The trace checker. It takes steps with `next` only, so the theorems hold for what it accepts |

`Verification/Lts.lean` has the shared definitions (reachable states, infinite executions, fairness), and
`Verification/Explore.lean` the search of finite instances. `exe/` has the programs: `explore`, `replay`, and
`sample`, which generates executions for the model-based test of the prober. `fixtures/` has traces that the
checker must accept (`valid_…`) or refuse, because they show a fault of the code (`fault_…`) or make no sense
(`broken_…`). The header of each of these names a part of the message. There are no dependencies besides Lean itself.

## Running

```sh
make install-lean   # Lean for Linux x86-64 into .cache/lean/bin; elan works as well
make test-lean      # build all proofs, explore the instances, test the trace checker
make test-trace     # record traces in the tests of the prober and of the event ring, and replay them
make check-lean     # check the proofs again in the kernel, and audit the axioms
```

`make check-lean` needs bubblewrap. Without it, or in a container, use
`make check-lean LAKE_CHECK_FLAGS=--inadvisably-no-sandbox`; the sandbox matters only for packages of others.
`LAKE_CHECK_FLAGS=--paranoid` also runs independent kernels and takes longer.
CI runs all of this on every pull request (jobs `lean` and `lean-check` in `.github/workflows/test.yml`).

`lean/.lake/build/bin/explore ring` runs only the instances whose name contains `ring`.
`lean/.lake/build/bin/replay <file>` replays one trace.

## Changing the code or a model

- **The replay refuses a trace.** The message names the step and the difference. Decide first which side is
  wrong: the code, the model or the requirement. If it is the code, fix it, and add a fixture or a test. Do not weaken a
  property or a premise to get a proof through. Note the finding in docs/verification.md.
- **A new step or a new mechanism.** Add it to `Model.lean`. A mechanism gets a field in `Config`, a line in
  `Config.Contract`, and a counterexample without it. Repair the invariant, then record the step in the code
  (`observeLocked` in `prober.go`, `trace.record` in `ring.zig`) and check it in `Replay.lean`.
- **A change of `ProbeLifecycle/Model.lean`** also needs `make update-mbt-traces`: the committed executions carry its
  digest. Comments do not count.
- **Another Lean version.** Change `lean-toolchain` and `LEAN_SHA256` in the `Makefile` together.
