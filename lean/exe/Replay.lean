import Lean.Data.Json
import Verification.ProbeLifecycle.Replay
import Verification.EventRing.Replay

/-!
`lake exe replay <file or directory>...`: replay recorded executions with the model.
A trace is a file of JSON lines. Its header names the model; with a field `reject`,
the replay must refuse the trace with a message that contains that text.
-/

open Lean (Json)
open Verification

/-- A field that is missing has the zero value, as Go leaves it out. -/
def num (j : Json) (key : String) : Except String Nat :=
  match j.getObjVal? key with
  | .ok v => v.getNat?
  | .error _ => .ok 0
def flag (j : Json) (key : String) : Bool := (j.getObjValAs? Bool key).toOption.getD false
def text (j : Json) (key : String) : String := (j.getObjValAs? String key).toOption.getD ""

/-! ## The life cycle of a probe -/

namespace ProbeLifecycle
open Verification.ProbeLifecycle

def ackPair (j : Json) : Except String AckPair :=
  return { t3 := ← num j "t3", t4 := ← num j "t4", t5 := ← num j "t5", t6 := ← num j "t6",
           first := flag j "first", second := flag j "second" }

def entry (j : Json) : Except String (Option Entry) := do
  match ← j.getObjVal? "entry" with
  | .null => return none
  | e =>
    let pairs ← (← (← e.getObjVal? "pairs").getArr?).toList.mapM ackPair
    return some { t1 := ← num e "t1", t2 := ← num e "t2", sent := flag e "sent", pairs }

def outcome : String → Except String Outcome
  | "success" => .ok .success
  | "timeout" => .ok .timeout
  | "senderror" => .ok .sendError
  | other => .error s!"no outcome of a probe: {other}"

def step (j : Json) : Except String Replay.Step := do
  let seq ← num j "seq"
  match text j "step" with
  | "register" => return .register seq (← num j "at") (text j "gid") (← num j "qpn") (← entry j)
  | "send_ok" => return .sendOk seq (← num j "t1") (← num j "t2") (← entry j)
  | "send_failed" => return .sendFailed seq (← entry j)
  | "event" =>
    let status := (j.getObjValAs? Int "status").toOption.getD 0
    let e : Replay.Completion :=
      { seq, isSend := flag j "is_send", isAck := flag j "is_ack", status, ackType := ← num j "ack_type",
        gid := text j "gid", qpn := ← num j "qpn", t3 := ← num j "t3", t4 := ← num j "t4",
        received := ← num j "received" }
    return .completion e (← entry j)
  | "sweep" =>
    let expired := (j.getObjValAs? (List Nat) "expired").toOption.getD []
    return .sweep (← num j "at") expired (← num j "pending")
  | "emit" =>
    let o ← outcome (text j "outcome")
    match ← j.getObjValAs? (List Nat) "timestamps" with
    | [t1, t2, t3, t4, t5, t6] => return .emit seq ⟨o, { t1, t2, t3, t4, t5, t6 }⟩
    | _ => throw "a result needs six timestamps"
  | other => throw s!"unknown step \"{other}\""

def summary (steps : Nat) (e : Replay.Explained) : String :=
  let results := (List.finRange e.n).flatMap fun p => (e.run.state.get p).results
  let count := fun (o : Outcome) => results.countP (·.outcome = o)
  s!"{steps} steps, {e.n} probes: {count .success} succeeded, {count .timeout} timed out, " ++
    s!"{count .sendError} failed to send"

def verdict (lines : List String) : Except String String := do
  let steps ← lines.toArray.mapIdxM fun i line => Replay.atLine i (Json.parse line >>= step)
  if steps.isEmpty then throw "the trace is empty"
  return summary steps.size (← Replay.check steps)

end ProbeLifecycle

/-! ## The event ring -/

namespace EventRing
open Verification.EventRing

def step (j : Json) : Except String Replay.Step :=
  return ⟨text j "step", ← num j "value", ← num j "seq"⟩

/-- The configuration of the code: its sizes and memory orders come from the header, and what
the order of the steps does not show is taken from the contract. -/
def verdict (header : Json) (lines : List String) : Except String String := do
  let steps ← lines.toArray.mapIdxM fun i line =>
    (Json.parse line >>= step).mapError (s!"line {i + 2}: {·}")
  let t : Replay.Trace := {
    config := {
      capacity := ← num header "capacity", counterMod := 2 ^ 64
      consumerBatch := ← num header "consumer_batch", pollBatch := ← num header "poll_batch"
      eventfdMax := 2 ^ 64 - 2
      headRelease := text header "head_store" == "release"
      headAcquire := text header "head_load" == "acquire"
      tailRelease := text header "tail_store" == "release"
      tailAcquire := text header "tail_load" == "acquire" }
    onEventfd := flag header "on_eventfd"
    producer := steps.filter (!·.isConsumer), consumer := steps.filter (·.isConsumer)
    drops := ← num header "drops" }
  if steps.isEmpty then throw "the trace is empty"
  let s := (← Replay.check t).run.state
  return s!"{steps.size} steps, {s.offered} events: {s.delivered.length} handled, {s.dropCount} dropped"

end EventRing

/-- Replay one file; true if the outcome is the expected one. -/
def replay (path : System.FilePath) : IO Bool := do
  let lines := (← IO.FS.readFile path).splitOn "\n" |>.filter (· ≠ "")
  let header := (Json.parse (lines.headD "")).toOption.getD .null
  let want := text header "reject"
  let verdict : Except String String := do
    unless (← num header "version") == 1 do throw "line 1: not a trace of version 1"
    match text header "trace" with
    | "probe_lifecycle" => ProbeLifecycle.verdict (lines.drop 1)
    | "event_ring" => EventRing.verdict header (lines.drop 1)
    | other => throw s!"line 1: no model \"{other}\""
  match verdict with
  | .ok report =>
    if want == "" then IO.println s!"ok   {path}: {report}"; return true
    else IO.println s!"FAIL {path}: accepted, want a rejection with \"{want}\""; return false
  | .error message =>
    if want != "" && (message.splitOn want).length > 1 then
      IO.println s!"ok   {path}: rejected, {message}"; return true
    else IO.println s!"FAIL {path}: {message}"; return false

def main (args : List String) : IO UInt32 := do
  let mut files := #[]
  for arg in args do
    let path : System.FilePath := arg
    if ← path.isDir then
      let found := (← path.readDir).map (·.path) |>.filter (·.extension == some "jsonl")
      files := files ++ found.qsort (·.toString < ·.toString)
    else files := files.push path
  if files.isEmpty then IO.eprintln "usage: replay <trace.jsonl or directory>..."; return 2
  let mut failed := 0
  for file in files do
    unless ← replay file do failed := failed + 1
  IO.println s!"{files.size - failed} of {files.size} traces ended as expected"
  return if failed == 0 then 0 else 1
