# Quint models

Formal models of five parts of R-Pingmesh in [Quint](https://quint-lang.org/). TLC, and Apalache for a few
checks, look at every reachable state of small instances. Two more models, of the life cycle of a probe and of the event ring, have moved to
Lean, where their properties are proved for any size; the others are to follow.
[docs/verification.md](../docs/verification.md) has the overview, the order of the move, and what all this does and does not show.

| File | Contents |
|------|----------|
| `cq_polling.qnt`, [CQ_POLLING.md](CQ_POLLING.md) | How completions reach Go: arming, draining and sleeping on the CQ, the fallback to busy polling, the shutdown |
| `responder_ack.qnt`, [RESPONDER_ACK.md](RESPONDER_ACK.md) | How the responder sends the two ACKs of a probe, and [how this and the models of the prober and of CQ polling fit together](RESPONDER_ACK.md#how-the-three-models-fit-together) |
| `registration.qnt`, `pinglist.qnt`, [CONTROLLER.md](CONTROLLER.md) | The registration of agents in the database, and the pinglists made from it |
| `rate_limiter.qnt`, [RATE_LIMITER.md](RATE_LIMITER.md) | When the prober sends: its rate limiters, the passes over the targets, and changes of the lists, the caps and the watchdog's multiplier |
| `checks.json` | Every model-checking run with its expected outcome |
| `package.json`, `package-lock.json` | The pinned Quint version |
| `../scripts/quint/check.py` | Runs `checks.json` |
| `../internal/mbttest/` | What the model-based tests share, also the one of the Lean model |

## Running

None of this needs RDMA hardware. The first run downloads Quint and Apalache
into `specs/node_modules/` and `.cache/`.

```sh
make test-quint          # all model checks (Node.js 20, Java 21)
make test-quint QUINT_ONLY=EventualAnswer         # checks whose label has this text
make test-quint QUINT_ONLY=cq_polling             # checks of one model
make test-mbt            # 1000 new random executions of each replayed instance (Node.js 20, Lean)
make test-mbt MBT_TRACES=5000 MBT_STEPS=60
QUINT_SEED=<seed> make test-mbt                   # repeat one run of Quint (200 executions); the test logs its seed
make update-mbt-traces   # choose the committed executions anew
```

`make test-race`, and so `make check`, replays the committed executions of the models
without Quint. `make test-quint` and `make test-mbt` are not part of it, and
pull requests do not run them. CI runs both every week on `main`, and when the
Tests workflow is started by hand (`quint` and `mbt` in
`.github/workflows/test.yml`). The log of a failed `quint` job has the whole
counterexample. The log of a failed `mbt` job has the seed: repeat the run on
the same commit with `QUINT_SEED=<seed> make test-mbt`.

The model-based tests use [quint-connect-go](https://github.com/senna-lang/quint-connect-go) to run Quint
and to read its traces.

## Changing the code or a model

- **A test finds a mismatch.** The message names the trace, the step and the
  field. Decide first which side is wrong. If it is the code, fix it; do not
  weaken an invariant to make a check pass.
- **A model changes.** Run `make test-quint`, then
  `make update-mbt-traces` and `make test-mbt`.
- **A new mechanism.** Add a constant that turns it off, an instance without
  it, and a check in `checks.json` that expects the violation.
- **A new model.** Write it in Lean ([lean/README.md](../lean/README.md)).
- **The Quint version.** Change `package.json`, the lock file and
  `quintVersion` in `internal/mbttest` together. `APALACHE_VERSION` and its digest are
  in the `Makefile`.
