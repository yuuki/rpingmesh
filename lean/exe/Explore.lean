import Verification.ProbeLifecycle.Instances
import Verification.EventRing.Instances

/-!
`lake exe explore [text]`: explore every finite instance whose name contains the text, and
compare the outcome of each claim with what is expected.
-/

open Verification

def report {σ α : Type} [Repr α] (name : String) (claims : List (Claim σ)) (r : Exploration σ α) :
    IO Nat := do
  let mut wrong := 0
  for c in claims do
    let path := r.violated.lookup c.name
    if r.truncated || path.isSome != (c.expect == .fails) then
      wrong := wrong + 1
      IO.println s!"FAIL {name}: {c.name}: want {repr c.expect}, got {repr path}"
  let held := claims.filter (·.expect == .holds) |>.length
  IO.println <| s!"{if wrong == 0 then "ok  " else "FAIL"} {name}: {if r.partly then "at least " else ""}" ++
    s!"{r.states} states, {r.edges} edges, depth {r.depth}; {held} properties hold, " ++
    s!"{claims.length - held} claims are refuted"
  (← IO.getStdout).flush
  return wrong

def main (args : List String) : IO UInt32 := do
  let only := args.headD ""
  let selected := fun (name : String) => only == "" || (name.splitOn only).length > 1
  let mut wrong := 0
  let mut ran := 0
  for ⟨i, claims⟩ in ProbeLifecycle.checks do
    let name := s!"probe_lifecycle {i.name}"
    if selected name then
      let r ← explore [ProbeLifecycle.initial i.n] i.actions (ProbeLifecycle.next i.config i.env) claims
      wrong := wrong + (← report name claims r)
      ran := ran + 1
  for ⟨i, claims⟩ in EventRing.checks do
    let name := s!"event_ring {i.name}"
    if selected name then
      let r ← explore i.init i.actions i.next claims
      wrong := wrong + (← report name claims r)
      ran := ran + 1
  if ran == 0 then IO.eprintln s!"no instance matches {only}"; return 1
  return if wrong == 0 then 0 else 1
