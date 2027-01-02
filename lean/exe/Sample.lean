import Lean.Data.Json
import Verification.ProbeLifecycle.Instances

/-!
`lake exe sample probe_lifecycle <instance> <traces> <steps> <seed> <directory>`: write random
executions of the model for the tests that make a real `Prober` take the same steps
(internal/agent/prober_mbt_test.go). The format is the one of quint-connect-go, the
ITF of Apalache and Quint, in the terms of the driver: probes count from 1, and
an entry is shown as the result it would make now.
-/

open Lean (Json)
open Verification.ProbeLifecycle

def int (n : Nat) : Json := .mkObj [("#bigint", .str (toString n))]
def set (xs : List Json) : Json := .mkObj [("#set", .arr xs.toArray)]
def map (xs : List (Json × Json)) : Json :=
  .mkObj [("#map", .arr (xs.map fun (k, v) => .arr #[k, v]).toArray)]
def variant (tag : String) (value : Json := .mkObj [("#tup", .arr #[])]) : Json :=
  .mkObj [("tag", .str tag), ("value", value)]

def Timestamps.json (t : Timestamps) : Json := .mkObj
  [("t1", int t.t1), ("t2", int t.t2), ("t3", int t.t3), ("t4", int t.t4), ("t5", int t.t5), ("t6", int t.t6)]

def Result.json (r : Result) : Json := .mkObj
  [("outcome", variant <| match r.outcome with
    | .success => "Success" | .timeout => "Timeout" | .sendError => "SendError"),
   ("ts", Timestamps.json r.ts)]

def State.json {n : Nat} (s : State n) : Json :=
  let ps := List.finRange n
  let key := fun (p : Fin n) => int (p + 1)
  .mkObj
    [("sending", set <| (ps.filter fun p => (s.get p).sending).map key),
     ("pending", set <| (ps.filter fun p => (s.get p).pending).map key),
     ("stamps", map <| ps.map fun p => (key p, Timestamps.json (s.get p).entry.reported)),
     ("results", map <| ps.map fun p => (key p, .arr ((s.get p).results.map Result.json).toArray))]

def ackName : Ack → Json | .first => variant "FirstAck" | .second => variant "SecondAck"
def defectName : Defect → Json
  | .wrongGid => variant "WrongGid" | .wrongQpn => variant "WrongQpn"
  | .badStatus => variant "BadStatus" | .unknownAckType => variant "UnknownAckType"
  | .notAnAck => variant "NotAnAck" | .oldEpoch => variant "OldEpoch"

/-- The name of an action and the choices in it. -/
def describe {n : Nat} : Action n → String × List (String × Json)
  | .startProbe p => ("startProbe", [("p", int (p + 1))])
  | .rejectTarget => ("rejectTarget", [])
  | .sendOk p => ("sendOk", [("p", int (p + 1))])
  | .sendFail p => ("sendFail", [("p", int (p + 1))])
  | .ackArrives p pair ack _ => ("ackArrives", [("p", int (p + 1)), ("pair", int pair), ("ack", ackName ack)])
  | .strayEvent p ack defect _ =>
    ("strayEvent", [("p", int (p + 1)), ("ack", ackName ack), ("defect", defectName defect)])
  | .tick _ => ("tick", [])
  | .sweep => ("sweep", [])
  | .emit p => ("emit", [("p", int (p + 1))])
  | .recycle p => ("recycle", [("p", int (p + 1))])

def kinds : List String :=
  ["startProbe", "rejectTarget", "sendOk", "sendFail", "ackArrives", "strayEvent", "tick", "sweep"]

/-- Send completions, ACKs and ticks are drawn more often, so that more probes
succeed and more time out. -/
def weighted : List String := kinds ++ kinds ++
  (List.replicate 8 ["sendOk", "ackArrives", "tick"]).flatten

def pick {α : Type} (xs : List α) (default : α) : StateM StdGen α := do
  let (i, g) := randNat (← get) 0 (xs.length - 1)
  set g
  return xs.getD i default

/-- The next step: of a random kind, with random choices, among those that are
enabled. A tick that changes nothing is no step. `fuel` ends the search. -/
def draw (i : Instance) (s : State i.n) : (fuel : Nat) → StateM StdGen (Option (Action i.n × State i.n))
  | 0 => return none
  | fuel + 1 => do
    let kind ← pick weighted ""
    let some first := (i.actions.filter fun a => (describe a).1 == kind).head? | draw i s fuel
    let a ← pick (i.actions.filter fun a => (describe a).1 == kind) first
    match next i.config i.env s a with
    | some t => if kind == "tick" && t == s then draw i s fuel else return some (a, t)
    | none => draw i s fuel

def stateJson (i : Instance) (index : Nat) (action : String) (choices : List (String × Json))
    (s : State i.n) : Json :=
  let picks := ["p", "pair", "ack", "defect"].map fun name =>
    (name, match choices.lookup name with | some v => variant "Some" v | none => variant "None")
  .mkObj [("#meta", .mkObj [("index", index)]), ("mbt::actionTaken", .str action),
    ("mbt::nondetPicks", .mkObj picks), (s!"{i.name}::probe_lifecycle::s", State.json s)]

def sample (i : Instance) (steps seed : Nat) : Json := Id.run do
  let mut g := mkStdGen seed
  let mut s := initial i.n
  let mut states := #[stateJson i 0 "init" [] s]
  for k in [0:steps] do
    let (drawn, g') := (draw i s 1000).run g
    g := g'
    let some (a, t) := drawn | break
    s := t
    let (name, choices) := describe a
    states := states.push (stateJson i (k + 1) name choices s)
  return .mkObj
    [("#meta", .mkObj [("format", "ITF"), ("source", "lean/Verification/ProbeLifecycle/Model.lean")]),
     ("vars", .arr #["mbt::actionTaken", "mbt::nondetPicks", .str s!"{i.name}::probe_lifecycle::s"]),
     ("states", .arr states)]

def main (args : List String) : IO UInt32 := do
  let [model, name, traces, steps, seed, dir] := args
    | IO.eprintln "usage: sample <model> <instance> <traces> <steps> <seed> <directory>"; return 2
  let some i := if model == "probe_lifecycle" then [contract, twoAckPairs].find? (·.name == name) else none
    | IO.eprintln s!"no instance to sample: {model} {name}"; return 2
  let some traces := traces.toNat? | IO.eprintln "the number of traces is no number"; return 2
  let some steps := steps.toNat? | IO.eprintln "the number of steps is no number"; return 2
  let some seed := seed.toNat? | IO.eprintln "the seed is no number"; return 2
  for k in [0:traces] do
    -- Seeds of different executions are far apart.
    let json := sample i steps (seed * 1000003 + k * 7919 + 1)
    IO.FS.writeFile s!"{dir}/trace_{k}.itf.json" (json.compress ++ "\n")
  return 0
