import Std.Data.HashMap
import Std.Data.HashSet

/-!
# Exploration of finite instances

A breadth-first search of every reachable state, which evaluates claims in each
one. It proves nothing about other instances; the theorems do. It serves three
purposes: to compare a model with its predecessor in another tool, to find a
shortest counterexample, and to notice that an edit of a model changed what it
can do.
-/

namespace Verification

/-- What a claim about an instance is expected to be. -/
inductive Expect where
  /-- It holds in every reachable state. -/
  | holds
  /-- Some reachable state violates it. -/
  | fails
  deriving Repr, DecidableEq

structure Claim (σ : Type) where
  name : String
  expect : Expect
  test : σ → Bool

structure Exploration (σ α : Type) where
  /-- Reachable states. -/
  states : Nat := 0
  /-- Pairs of a state and another one that one step leads to. -/
  edges : Nat := 0
  /-- Steps on the longest shortest path from an initial state. -/
  depth : Nat := 0
  /-- For each violated claim, the actions of a shortest execution to a violation. -/
  violated : List (String × List α) := []
  /-- The search stopped early, because every claim was violated, so the numbers are
  too small. An instance without a mechanism can have infinitely many states. -/
  partly : Bool := false
  /-- The search stopped at its limit. -/
  truncated : Bool := false

/-- Search from `init`. `visit` sees every state with its successors. -/
def explore {σ α : Type} [BEq σ] [Hashable σ] (init : List σ) (actions : List α)
    (next : σ → α → Option σ) (claims : List (Claim σ)) (limit : Nat := 5000000)
    (visit : σ → List σ → IO Unit := fun _ _ => pure ()) : IO (Exploration σ α) := do
  let mut parent : Std.HashMap σ (Option (σ × α)) := {}
  let mut level := []
  for s in init do
    unless parent.contains s do
      parent := parent.insert s none
      level := s :: level
  let mut out : Exploration σ α := {}
  let mut open_ := claims
  while !level.isEmpty do
    let mut below := []
    for s in level do
      out := { out with states := out.states + 1 }
      let (fine, broken) := open_.partition (·.test s)
      unless broken.isEmpty do
        open_ := fine
        let mut path := []
        let mut at_ := s
        while true do
          match parent[at_]? with
          | some (some (before, a)) => path := a :: path; at_ := before
          | _ => break
        out := { out with violated := out.violated ++ broken.map fun c => (c.name, path) }
        if open_.isEmpty then return { out with partly := true }
      let mut targets : Std.HashSet σ := {}
      for a in actions do
        if let some t := next s a then
          if t != s then
            targets := targets.insert t
            unless parent.contains t do
              parent := parent.insert t (some (s, a))
              below := t :: below
      out := { out with edges := out.edges + targets.size }
      visit s targets.toList
      if out.states ≥ limit then return { out with truncated := true }
    level := below
    unless level.isEmpty do out := { out with depth := out.depth + 1 }
  return out

end Verification
