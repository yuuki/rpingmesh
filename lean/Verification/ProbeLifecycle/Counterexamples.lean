import Verification.ProbeLifecycle.Instances

/-!
# Why each mechanism and each assumption is there

For every mechanism of `Config.Contract`, and every assumption about the
environment, an execution without it that breaks a safety property. The theorems of
`Theorems.lean` are therefore not true for some trivial reason, and they say
nothing that a weaker prober would satisfy too. The executions are shortest
ones, found by `lake exe explore`. Three of them were bugs of the code; see
docs/verification.md.
-/

namespace Verification.ProbeLifecycle

/-- Some reachable state has a probe for which `P` holds. -/
def Instance.Reaches (i : Instance) (P : Nat → Probe → Prop) : Prop :=
  ∃ s : State i.n, (model i.n i.config i.env).Reachable s ∧ ∃ p : Fin i.n, P p (s.get p)

/-- Some reachable state has a probe that violates `P`. -/
def Instance.Breaks (i : Instance) (P : Nat → Probe → Prop) : Prop := i.Reaches fun p x => ¬ P p x

/-- Running the actions shows it. -/
theorem Instance.reaches {i : Instance} {P : Nat → Probe → Prop} [∀ p x, Decidable (P p x)]
    (actions : List (Action i.n))
    (h : ((model i.n i.config i.env).run (initial i.n) actions).any
      (fun s => decide (∃ p : Fin i.n, P p (State.get (n := i.n) s p))) = true) : i.Reaches P := by
  rw [Option.any_eq_true] at h
  obtain ⟨s, hs, h⟩ := h
  exact ⟨s, .run actions (.init rfl) hs, of_decide_eq_true h⟩

/-! ## Mechanisms -/

/-- Without the registration before the send, a probe on the wire is unknown... -/
theorem late_registration_loses_probe : lateRegistration.Breaks fun _ => NoLostProbe :=
  Instance.reaches [.startProbe 1] (by decide +kernel)

/-- ...so an ACK that overtakes the send call is lost, and with it the success, -/
theorem late_registration_depends_on_order :
    lateRegistration.Breaks (AckOrderIndependence one tags) :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 1056, .sendOk 0,
    .ackArrives 0 0 .first 1055] (by decide +kernel)

/-- and the probe times out although everything arrived. -/
theorem late_registration_times_out : lateRegistration.Breaks fun _ => FailuresAreJustified one :=
  Instance.reaches [.startProbe 1, .ackArrives 1 0 .first 2055, .sendOk 1, .tick 1, .tick 1,
    .ackArrives 1 0 .second 2056, .sweep] (by decide +kernel)

/-- If two ACKs are enough, a success can lack T1 and T2. -/
theorem acks_suffice_incomplete : acksSuffice.Breaks fun _ => CompleteBeforeSuccess :=
  Instance.reaches [.startProbe 1, .ackArrives 1 0 .second 2056, .ackArrives 1 0 .first 2055]
    (by decide +kernel)

/-- If the source is not checked, another responder writes the timestamps, -/
theorem any_source_forges : anySource.Breaks (ExactTimestamps anySource.config tags) :=
  Instance.reaches [.startProbe 0, .strayEvent 0 .second .wrongGid forged] (by decide +kernel)

/-- and even completes the probe. -/
theorem any_source_succeeds : anySource.Breaks (AckOrderIndependence anySource.config tags) :=
  Instance.reaches [.startProbe 0, .strayEvent 0 .first .wrongGid forged, .sendOk 0,
    .strayEvent 0 .second .wrongGid forged] (by decide +kernel)

/-- So does a failed receive, if the event is not checked. -/
theorem any_event_forges : anyEvent.Breaks (ExactTimestamps anyEvent.config tags) :=
  Instance.reaches [.startProbe 0, .strayEvent 0 .second .badStatus forged] (by decide +kernel)

/-- If the last copy of an ACK wins, the measurement depends on the order of arrival.
This was a bug of the code. -/
theorem last_copy_depends_on_order : lastCopyWins.Breaks (AckOrderIndependence lastCopyWins.config tags) :=
  Instance.reaches [.startProbe 1, .ackArrives 1 0 .first 2055, .ackArrives 1 0 .first 2055,
    .ackArrives 1 0 .second 2056, .sendOk 1] (by decide +kernel)

/-- If a result leaves the entry in the table, the probe is still pending, -/
theorem entry_kept_pending : entryKept.Breaks fun _ => NoPendingAfterFinalization :=
  Instance.reaches [.startProbe 0, .sendFail 0] (by decide +kernel)

/-- it gets a second result, -/
theorem entry_kept_twice : entryKept.Breaks fun _ => AtMostOnceResult :=
  Instance.reaches [.startProbe 1, .tick 1, .tick 1, .sweep, .sendFail 1] (by decide +kernel)

/-- and even a contradicting one. -/
theorem entry_kept_conflicts : entryKept.Breaks fun _ => NoConflictingResults :=
  Instance.reaches [.startProbe 1, .tick 1, .tick 1, .sweep, .ackArrives 1 0 .first 2055,
    .sendOk 1, .ackArrives 1 0 .second 2056] (by decide +kernel)

/-- If a failed send reports a probe that is not pending, a probe that the sweep
has reported gets a second result. This was a bug of the code. -/
theorem unchecked_send_error_twice : uncheckedSendError.Breaks fun _ => AtMostOnceResult :=
  Instance.reaches [.startProbe 1, .tick 1, .tick 1, .sweep, .sendFail 1] (by decide +kernel)

/-- If ACKs are combined whatever their T3, a duplicated probe yields a success
with timestamps of two ACK pairs. This was a bug of the code. -/
theorem any_pair_mixes : anyPair.Breaks (SinglePairSuccess anyPair.config tags) :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 1056, .sendOk 0,
    .ackArrives 0 1 .first 1155] (by decide +kernel)

/-- With room for one pair, half a pair can keep a complete one out. So can two half
pairs with room for two (`three_ack_pairs_out`). -/
theorem one_pair_kept_out : onePairKept.Breaks fun _ => CompletePairSucceeds :=
  Instance.reaches [.startProbe 1, .ackArrives 1 0 .first 2055, .ackArrives 1 1 .first 2155,
    .sendOk 1, .ackArrives 1 1 .second 2156] (by decide +kernel)

/-! ## Assumptions about the environment -/

/-- `SharesT3`: a responder that answers with two T3 never completes a probe. -/
theorem split_t3_never_completes : splitT3.Breaks fun _ => CompletePairSucceeds :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 1056, .ackArrives 0 0 .first 1055,
    .sendOk 0] (by decide +kernel)

/-- `DistinctT3`: two pairs with one T3 cannot be told apart. -/
theorem equal_t3_mixes : equalT3.Breaks (SinglePairSuccess equalT3.config tagsEqualT3) :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .second 1056, .sendOk 0,
    .ackArrives 0 1 .first 1155] (by decide +kernel)

/-- `NonZero`: a responder that sends T4 = 0 makes a success that lacks T4. -/
theorem zero_t4_incomplete : zeroT4.Breaks fun _ => CompleteBeforeSuccess :=
  Instance.reaches [.startProbe 0, .ackArrives 0 0 .first 1055, .sendOk 0,
    .ackArrives 0 0 .second 1056] (by decide +kernel)

/-- `c.pairs ≤ c.keptPairs`: two half pairs keep a third, complete pair out. The
network has to deliver a probe three times for that. -/
theorem three_ack_pairs_out : threeAckPairs.Breaks fun _ => CompletePairSucceeds :=
  Instance.reaches [.startProbe 0, .ackArrives 0 2 .second 1256, .ackArrives 0 0 .first 1055,
    .ackArrives 0 1 .first 1155, .sendOk 0, .ackArrives 0 1 .second 1156] (by decide +kernel)

/-- `c.pairs = 1`: with two pairs the result depends on which ACKs arrive first, -/
theorem two_ack_pairs_depend_on_order : twoAckPairs.Breaks (AckOrderIndependence two tags) :=
  Instance.reaches [.startProbe 0, .ackArrives 0 1 .second 1156, .ackArrives 0 0 .first 1055,
    .sendOk 0] (by decide +kernel)

/-- and one ACK of each pair is no measurement. -/
theorem two_ack_pairs_time_out : twoAckPairs.Breaks fun _ => FailuresAreJustified two :=
  Instance.reaches [.startProbe 1, .sendOk 1, .tick 1, .ackArrives 1 0 .first 2055, .tick 1,
    .ackArrives 1 1 .second 2156, .sweep] (by decide +kernel)

/-- `c.serialLoop`: a sweep during a send removes the probe that is being sent. -/
theorem sweep_during_send : contract.Breaks fun _ => SendingIsPending :=
  Instance.reaches [.startProbe 0, .tick 1, .tick 1, .sweep] (by decide +kernel)

end Verification.ProbeLifecycle
