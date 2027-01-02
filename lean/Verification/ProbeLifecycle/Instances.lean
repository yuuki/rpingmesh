import Verification.Explore
import Verification.ProbeLifecycle.Properties

/-!
# Finite instances of the probe life cycle

The instances that the Quint model had, with the same names, sizes and
timestamps, and the claims that were checked for each. An instance is the
contract, perhaps without one mechanism (`Config`) or assumption (`Env`).
`lake exe explore` runs them; `Counterexamples.lean` proves the violations.
-/

namespace Verification.ProbeLifecycle

/-! ## The properties can be evaluated -/

instance (t : Timestamps) : Decidable t.allPresent := by unfold Timestamps.allPresent; infer_instance
instance (x : Probe) : Decidable x.allArrived := by unfold Probe.allArrived; infer_instance
instance (x : Probe) : Decidable x.pairArrived := by unfold Probe.pairArrived; infer_instance
instance (x : Probe) (q : Nat) : Decidable (x.answered q) := by unfold Probe.answered; infer_instance
instance (x : Probe) (o : Outcome) : Decidable (x.hasOutcome o) := by
  unfold Probe.hasOutcome; infer_instance

section
variable (c : Config) (env : Env) (p : Nat) (x : Probe) (t : Timestamps)
instance : Decidable (exact c env p x t) := by unfold exact; infer_instance
instance : Decidable (x.holdsAll c env p) := by unfold Probe.holdsAll; infer_instance
instance : Decidable (AtMostOnceResult x) := by unfold AtMostOnceResult; infer_instance
instance : Decidable (CompleteBeforeSuccess x) := by unfold CompleteBeforeSuccess; infer_instance
instance : Decidable (NoConflictingResults x) := by unfold NoConflictingResults; infer_instance
instance : Decidable (NoPendingAfterFinalization x) := by
  unfold NoPendingAfterFinalization; infer_instance
instance : Decidable (SinglePairSuccess c env p x) := by unfold SinglePairSuccess; infer_instance
instance : Decidable (AckOrderIndependence c env p x) := by
  unfold AckOrderIndependence; infer_instance
instance : Decidable (CompletePairSucceeds x) := by unfold CompletePairSucceeds; infer_instance
instance : Decidable (NoLostProbe x) := by unfold NoLostProbe; infer_instance
instance : Decidable (SendErrorJustified x) := by unfold SendErrorJustified; infer_instance
instance : Decidable (FailuresAreJustified c x) := by unfold FailuresAreJustified; infer_instance
instance : Decidable (FailuresLackAPair c x) := by unfold FailuresLackAPair; infer_instance
instance : Decidable (ExactTimestamps c env p x) := by unfold ExactTimestamps; infer_instance
instance : Decidable (SendingIsPending x) := by unfold SendingIsPending; infer_instance
end

/-! ## Timestamps

A timestamp is a tag that says where the value came from: the probe (from 1), the ACK
pair and the number of the timestamp. -/

def tag (p pair k : Nat) : Nat := 1000 * (p + 1) + 100 * pair + k

/-- The environment of the contract. -/
def tags : Env where
  t1 p := tag p 0 1
  t2 p := tag p 0 2
  ack p q
    | .first => ⟨tag p q 3, 0, tag p q 5⟩
    | .second => ⟨tag p q 3, tag p q 4, tag p q 6⟩

/-- Every second ACK has T4 = 0. -/
def tagsWithoutT4 : Env :=
  { tags with ack := fun p q a => { tags.ack p q a with t4 := 0 } }

/-- The two ACKs of a pair carry different T3. -/
def tagsSplitT3 : Env where
  t1 := tags.t1
  t2 := tags.t2
  ack p q
    | .first => tags.ack p q .first
    | .second => { tags.ack p q .second with t3 := tag p q 33 }

/-- All pairs of a probe carry the same T3. -/
def tagsEqualT3 : Env :=
  { tags with ack := fun p q a => { tags.ack p q a with t3 := tag p 0 3 } }

/-- What an event carries that is no ACK of the probe. -/
def forged : AckData := ⟨999999, 999999, 999999⟩

/-! ## Instances -/

structure Instance where
  name : String
  n : Nat
  config : Config
  env : Env := tags

/-- Every action, with one choice of its data. A copy of an ACK arrives 50 later. -/
def Instance.actions (i : Instance) : List (Action i.n) :=
  let ps := List.finRange i.n
  let acks := [Ack.first, Ack.second]
  let defects := [Defect.wrongGid, .wrongQpn, .badStatus, .unknownAckType, .notAnAck, .oldEpoch]
  [.rejectTarget, .tick 1, .sweep]
    ++ ps.flatMap (fun p => [.startProbe p, .sendOk p, .sendFail p, .emit p, .recycle p])
    ++ ps.flatMap (fun p => (List.range i.config.pairs).flatMap fun q =>
        acks.map fun a => .ackArrives p q a ((i.env.ack p q a).received + 50))
    ++ ps.flatMap (fun p => acks.flatMap fun a => defects.map fun d => .strayEvent p a d forged)

instance {n : Nat} : BEq (State n) := ⟨fun s t => s.probes == t.probes⟩
instance {n : Nat} : Hashable (State n) := ⟨fun s => hash s.probes.toArray⟩

def one : Config := { timeout := 1, pairs := 1 }
def two : Config := { timeout := 1, pairs := 2 }

abbrev contract : Instance := { name := "contract", n := 3, config := one }
abbrev prober : Instance := { name := "prober", n := 3, config := { one with serialLoop := true } }
abbrev contractEndless : Instance :=
  { name := "contract_endless", n := 3, config := { one with recycle := true } }
abbrev proberEndless : Instance :=
  { name := "prober_endless", n := 3, config := { one with serialLoop := true, recycle := true } }
abbrev separateEmit : Instance :=
  { name := "separate_emit", n := 2, config := { one with atomicEmit := false } }
abbrev contractOneProbe : Instance :=
  { name := "contract_one_probe", n := 1, config := { one with keptPairs := 1 } }
abbrev twoAckPairs : Instance := { name := "two_ack_pairs", n := 2, config := two }
/-- As the code runs: one loop, a duplicated probe, and a result that is emitted
after the lock has been released. New; the Quint model did not combine them. -/
abbrev proberAsRun : Instance :=
  { name := "prober_as_run", n := 2, config := { two with serialLoop := true, atomicEmit := false } }
abbrev threeAckPairs : Instance :=
  { name := "three_ack_pairs", n := 1, config := { timeout := 1, pairs := 3 } }
abbrev splitT3 : Instance := { name := "split_t3", n := 2, config := one, env := tagsSplitT3 }
abbrev equalT3 : Instance := { name := "equal_t3", n := 2, config := two, env := tagsEqualT3 }
abbrev zeroT4 : Instance := { name := "zero_t4", n := 2, config := one, env := tagsWithoutT4 }
abbrev lateRegistration : Instance :=
  { name := "late_registration", n := 2, config := { one with registerBeforeSend := false } }
abbrev acksSuffice : Instance :=
  { name := "acks_suffice", n := 2, config := { one with requireSend := false } }
abbrev anySource : Instance := { name := "any_source", n := 2, config := { one with checkSource := false } }
abbrev anyEvent : Instance := { name := "any_event", n := 2, config := { one with checkEvent := false } }
abbrev anyPair : Instance := { name := "any_pair", n := 2, config := { two with matchPairs := false } }
abbrev onePairKept : Instance := { name := "one_pair_kept", n := 2, config := { two with keptPairs := 1 } }
abbrev lastCopyWins : Instance :=
  { name := "last_copy_wins", n := 2, config := { one with firstCopyWins := false } }
abbrev entryKept : Instance :=
  { name := "entry_kept", n := 2, config := { one with removeOnFinalize := false } }
abbrev uncheckedSendError : Instance :=
  { name := "unchecked_send_error", n := 2, config := { one with sendErrorNeedsEntry := false } }

/-! ## Claims -/

/-- A claim about every probe. -/
def Instance.each (i : Instance) (name : String) (expect : Expect) (P : Nat → Probe → Bool) :
    Claim (State i.n) :=
  { name, expect, test := fun s => (List.finRange i.n).all fun p => P p (s.get p) }

/-- The safety properties by name. -/
def Instance.property (i : Instance) (name : String) : Nat → Probe → Bool := fun p x =>
  let c := i.config
  match name with
  | "AtMostOnceResult" => decide (AtMostOnceResult x)
  | "CompleteBeforeSuccess" => decide (CompleteBeforeSuccess x)
  | "NoConflictingResults" => decide (NoConflictingResults x)
  | "NoPendingAfterFinalization" => decide (NoPendingAfterFinalization x)
  | "AckOrderIndependence" => decide (AckOrderIndependence c i.env p x)
  | "NoLostProbe" => decide (NoLostProbe x)
  | "FailuresAreJustified" => decide (FailuresAreJustified c x)
  | "ExactTimestamps" => decide (ExactTimestamps c i.env p x)
  | "SinglePairSuccess" => decide (SinglePairSuccess c i.env p x)
  | "CompletePairSucceeds" => decide (CompletePairSucceeds x)
  | "FailuresLackAPair" => decide (FailuresLackAPair c x)
  | "SendingIsPending" => decide (SendingIsPending x)
  | _ => false

def common : List String :=
  ["AtMostOnceResult", "CompleteBeforeSuccess", "NoConflictingResults", "NoPendingAfterFinalization",
   "NoLostProbe", "SinglePairSuccess"]
def withRoom : List String :=
  common ++ ["ExactTimestamps", "CompletePairSucceeds", "FailuresLackAPair"]
def withOnePair : List String := withRoom ++ ["AckOrderIndependence", "FailuresAreJustified"]

def Instance.claims (i : Instance) (holds : List String) (fails : List String := []) :
    List (Claim (State i.n)) :=
  holds.map (fun p => i.each p .holds (i.property p)) ++
    fails.map (fun p => i.each p .fails (i.property p))

/-- An instance with its claims. -/
structure Check where
  instance_ : Instance
  claims : List (Claim (State instance_.n))

/-- Situations that the model must reach: each claim says that it never does. -/
def contractReaches : List (Claim (State contract.n)) :=
  let never := fun name P => contract.each name .fails fun _ x => !P x
  let every := fun (s : State contract.n) (o : Outcome) =>
    (List.finRange contract.n).all fun p => decide ((s.get p).hasOutcome o)
  let some_ := fun (s : State contract.n) (o : Outcome) =>
    (List.finRange contract.n).any fun p => decide ((s.get p).hasOutcome o)
  [never "NeverSuccessBeforeSendReturns" fun x =>
      x.sending && x.pending && !x.sendArrived && !x.firstArrived.isEmpty && !x.secondArrived.isEmpty,
   never "NeverSecondAckFirst" fun x =>
      x.pending && x.sendArrived && x.firstArrived.isEmpty && !x.secondArrived.isEmpty,
   { name := "NeverAllSucceed", expect := .fails, test := fun s => !every s .success },
   never "NeverPartialTimeout" fun x =>
      x.allResults.any fun r => r.outcome = .timeout && r.ts.t1 != 0 && r.ts.t4 != 0,
   never "NeverSendErrorAfterAcks" fun x =>
      decide (x.hasOutcome .sendError) && !x.firstArrived.isEmpty && !x.secondArrived.isEmpty,
   { name := "NeverEveryOutcome", expect := .fails,
     test := fun s => !(some_ s .success && some_ s .timeout && some_ s .sendError) }]

def twoAckPairsReaches : List (Claim (State twoAckPairs.n)) :=
  let never := fun name P => twoAckPairs.each name .fails fun _ x => !P x
  [never "NeverSuccessBesideHalfPair" fun x =>
      decide (x.hasOutcome .success) && x.firstArrived != x.secondArrived,
   never "NeverTwoCompletePairs" fun x =>
      x.pending && x.firstArrived == [0, 1] && x.secondArrived == [0, 1]]

def checks : List Check := [
  ⟨contract, contract.claims withOnePair ["SendingIsPending"] ++ contractReaches⟩,
  ⟨prober, prober.claims (withOnePair ++ ["SendingIsPending"])⟩,
  ⟨contractEndless, contractEndless.claims withOnePair⟩,
  ⟨proberEndless, proberEndless.claims (withOnePair ++ ["SendingIsPending"])⟩,
  ⟨separateEmit, separateEmit.claims withOnePair⟩,
  ⟨contractOneProbe, contractOneProbe.claims withOnePair⟩,
  ⟨twoAckPairs, twoAckPairs.claims withRoom ["AckOrderIndependence", "FailuresAreJustified"] ++
    twoAckPairsReaches⟩,
  ⟨proberAsRun, proberAsRun.claims (withRoom ++ ["SendingIsPending"])⟩,
  ⟨threeAckPairs, threeAckPairs.claims common ["CompletePairSucceeds"]⟩,
  ⟨lateRegistration, lateRegistration.claims []
    ["AckOrderIndependence", "NoLostProbe", "FailuresAreJustified"]⟩,
  ⟨acksSuffice, acksSuffice.claims [] ["CompleteBeforeSuccess"]⟩,
  ⟨anySource, anySource.claims [] ["ExactTimestamps", "AckOrderIndependence"]⟩,
  ⟨anyEvent, anyEvent.claims [] ["ExactTimestamps"]⟩,
  ⟨lastCopyWins, lastCopyWins.claims [] ["AckOrderIndependence"]⟩,
  ⟨entryKept, entryKept.claims []
    ["NoPendingAfterFinalization", "AtMostOnceResult", "NoConflictingResults"]⟩,
  ⟨uncheckedSendError, uncheckedSendError.claims [] ["AtMostOnceResult"]⟩,
  ⟨zeroT4, zeroT4.claims [] ["CompleteBeforeSuccess"]⟩,
  ⟨splitT3, splitT3.claims [] ["CompletePairSucceeds"]⟩,
  ⟨equalT3, equalT3.claims [] ["SinglePairSuccess"]⟩,
  ⟨anyPair, anyPair.claims [] ["SinglePairSuccess"]⟩,
  ⟨onePairKept, onePairKept.claims [] ["CompletePairSucceeds"]⟩]

end Verification.ProbeLifecycle
