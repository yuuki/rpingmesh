package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	quintconnect "github.com/senna-lang/quint-connect-go"
	"github.com/senna-lang/quint-connect-go/mbt"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Model-based test of the probe life cycle: executions of the Quint model
// specs/probe_lifecycle.qnt are replayed against the Prober, and its state is
// compared with the model's after every step. See specs/README.md.
//
// The test runs the prober's own sendProbe, handleACKEvent and
// cleanupStalePending. Only the RDMA send is replaced (Prober.transmit), and
// the clock is the fake clock of testing/synctest.

const (
	// mbtInstance is the instance of the model that describes the Prober.
	mbtInstance     = "prober"
	mbtModel        = "../../specs/probe_lifecycle.qnt"
	mbtTraceDir     = "testdata/probe_lifecycle"
	mbtQuintVersion = "0.35.0" // as in specs/package.json
	mbtProbes       = 3        // PROBES of the instance
)

// mbtFields are the parts of the model's state that the Prober has too. The
// others are history and the model's own bookkeeping.
var mbtFields = []string{"sending", "pending", "stamps", "results"}

// TestProbeLifecycleTraces replays the committed executions of the model.
// Together they must reach every situation of mbtSituations.
func TestProbeLifecycleTraces(t *testing.T) {
	requireSituations(t, replayModel(t, mbt.Options{FixtureOnly: true, Fixtures: itfFiles(t, mbtTraceDir)}, resultChanSize, mbtFields))
}

// TestProbeLifecycleTracesStalledConsumer replays them with a consumer that
// never reads a result: the prober drops the results, and the life cycle of
// the probes stays the same.
func TestProbeLifecycleTracesStalledConsumer(t *testing.T) {
	replayModel(t, mbt.Options{FixtureOnly: true, Fixtures: itfFiles(t, mbtTraceDir)}, 0, []string{"sending", "pending", "stamps"})
}

// TestProbeLifecycleModel samples fresh executions of the model and replays
// them. It needs Quint: `make test-mbt` installs it and sets
// RPINGMESH_MBT_TRACES, the number of executions. QUINT_SEED repeats a run.
func TestProbeLifecycleModel(t *testing.T) {
	traces, err := strconv.Atoi(os.Getenv("RPINGMESH_MBT_TRACES"))
	if err != nil || traces <= 0 {
		t.Skip("set RPINGMESH_MBT_TRACES, or run make test-mbt")
	}
	steps, err := strconv.Atoi(os.Getenv("RPINGMESH_MBT_STEPS"))
	if err != nil || steps <= 0 {
		steps = 40
	}
	requireSituations(t, replayModel(t, mbt.Options{
		Model: mbtModel, Main: mbtInstance, Step: "sampleStep", QuintVersion: mbtQuintVersion,
		MaxSamples: traces, Traces: traces, MaxSteps: steps,
	}, resultChanSize, mbtFields))
}

// TestUpdateProbeLifecycleTraces writes a small choice of the executions in
// RPINGMESH_MBT_UPDATE that reaches every situation over the committed ones.
// Run `make update-mbt-traces` after a change of the model.
func TestUpdateProbeLifecycleTraces(t *testing.T) {
	dir := os.Getenv("RPINGMESH_MBT_UPDATE")
	if dir == "" {
		t.Skip("run make update-mbt-traces")
	}
	files := itfFiles(t, dir)
	reached := map[string]map[string]int{}
	for _, file := range files {
		reached[file] = replayModel(t, mbt.Options{FixtureOnly: true, Fixtures: []string{file}}, resultChanSize, mbtFields)
	}
	var written []string
	for missing := mbtSituations(); len(missing) > 0; {
		// The execution that reaches the most of what is missing.
		reaches := func(file string) int {
			n := 0
			for _, situation := range missing {
				n += min(reached[file][situation], 1)
			}
			return n
		}
		best := slices.MaxFunc(files, func(a, b string) int { return reaches(a) - reaches(b) })
		if reaches(best) == 0 {
			t.Fatalf("no execution reached: %v", missing)
		}
		missing = slices.DeleteFunc(missing, func(situation string) bool { return reached[best][situation] > 0 })
		raw, err := os.ReadFile(best)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(mbtTraceDir, fmt.Sprintf("trace_%d.itf.json", len(written)))
		if err := os.WriteFile(name, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		written = append(written, name)
	}
	for _, file := range itfFiles(t, mbtTraceDir) {
		if !slices.Contains(written, file) {
			t.Errorf("%s is left from an earlier choice: remove it", file)
		}
	}
}

func itfFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.itf.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no trace of the probe life cycle in %s: %v", dir, err)
	}
	return files
}

// replayModel replays the executions opts names, each with a new Prober whose
// result channel holds resultBuf results. It returns how often the executions
// reached each situation.
func replayModel(t *testing.T, opts mbt.Options, resultBuf int, fields []string) map[string]int {
	t.Helper()
	opts.Replay = quintconnect.Config{
		StatePath: []string{mbtInstance + "::probe_lifecycle::s"},
		Observe:   fields,
	}
	seen := map[string]int{}
	synctest.Test(t, func(t *testing.T) {
		var last *lifecycleDriver
		// Release the send calls that are still blocked at the end of a trace.
		defer func() {
			if last != nil {
				last.close()
			}
		}()
		mbt.Run(t, func() quintconnect.Driver {
			if last != nil {
				last.close()
			}
			last = newLifecycleDriver(resultBuf, seen)
			return last
		}, opts)
	})
	return seen
}

// requireSituations fails the test when the executions missed a situation:
// otherwise a pass could mean that nothing interesting happened.
func requireSituations(t *testing.T, seen map[string]int) {
	t.Helper()
	for _, situation := range mbtSituations() {
		if seen[situation] == 0 {
			t.Errorf("no execution reached: %s", situation)
		}
		t.Logf("%6d  %s", seen[situation], situation)
	}
}

func mbtSituations() []string {
	out := []string{
		"target rejected", "ACK repeated while pending",
		"sweep keeps a probe of age 0", "sweep keeps a probe at the timeout", "sweep expires several probes",
	}
	for _, order := range []string{
		"SendDone FirstAck SecondAck", "SendDone SecondAck FirstAck", "FirstAck SendDone SecondAck",
		"SecondAck SendDone FirstAck", "FirstAck SecondAck SendDone", "SecondAck FirstAck SendDone",
	} {
		out = append(out, "Success after "+order)
	}
	for _, inputs := range []string{"SendDone", "FirstAck SendDone", "SecondAck SendDone"} {
		out = append(out, "Timeout with "+inputs)
	}
	for _, inputs := range []string{"nothing", "FirstAck", "SecondAck", "FirstAck SecondAck"} {
		out = append(out, "SendError with "+inputs)
	}
	for _, outcome := range []string{"Success", "Timeout", "SendError"} {
		out = append(out, "ACK after "+outcome)
	}
	for _, defect := range []string{"WrongGid", "WrongQpn", "BadStatus", "UnknownAckType", "SendEvent", "OldEpoch"} {
		out = append(out, "stray event while pending: "+defect)
	}
	return out
}

// lifecycleDriver makes a Prober take the steps of one execution.
type lifecycleDriver struct {
	prober  *Prober
	entered chan *sendCall      // calls of transmit
	sends   map[int64]*sendCall // by probe, until sendProbe has returned
	seqs    map[int64]uint64    // sequence number, by probe
	probes  map[uint64]int64    // probe, by sequence number
	// t6 holds, by probe, the intervals in which its second ACKs were
	// processed. T6 is the prober's own reading of CLOCK_MONOTONIC, which the
	// fake clock does not replace.
	t6      map[int64][][2]uint64
	results map[int64][]quintconnect.Value

	// For the situations only.
	seen      map[string]int
	inputs    map[int64][]string // in order of arrival, before the result
	outcomes  map[int64]string
	createdAt map[int64]time.Time
}

// sendCall is one blocked call of Prober.transmit.
type sendCall struct {
	gid       [16]byte
	qpn       uint32
	seq       uint64
	flowLabel uint32
	result    chan rdmabridge.SendResult
	returned  <-chan struct{} // closed when sendProbe has returned
}

func newLifecycleDriver(resultBuf int, seen map[string]int) *lifecycleDriver {
	d := &lifecycleDriver{
		prober:    fakeProber(resultBuf),
		entered:   make(chan *sendCall),
		sends:     map[int64]*sendCall{},
		seqs:      map[int64]uint64{},
		probes:    map[uint64]int64{},
		t6:        map[int64][][2]uint64{},
		results:   map[int64][]quintconnect.Value{},
		seen:      seen,
		inputs:    map[int64][]string{},
		outcomes:  map[int64]string{},
		createdAt: map[int64]time.Time{},
	}
	d.prober.transmit = func(gid [16]byte, qpn uint32, seq uint64, flowLabel uint32, _ uint32) rdmabridge.SendResult {
		call := &sendCall{gid: gid, qpn: qpn, seq: seq, flowLabel: flowLabel, result: make(chan rdmabridge.SendResult)}
		d.entered <- call
		return <-call.result
	}
	return d
}

func (d *lifecycleDriver) close() {
	for _, call := range d.sends {
		call.result <- rdmabridge.SendResult{Error: errors.New("end of trace")}
		<-call.returned
	}
	d.sends = nil
}

// Step implements quintconnect.Driver.
func (d *lifecycleDriver) Step(action string, picks map[string]quintconnect.Value) error {
	var p int64
	if v, ok := picks["p"]; ok {
		var err error
		if p, err = v.AsInt64(); err != nil {
			return err
		}
	}
	ack, defect := variant(picks["ack"]), variant(picks["defect"])
	switch action {
	case "init":
		return nil
	case "startProbe":
		return d.startProbe(p)
	case "rejectTarget":
		d.seen["target rejected"]++
		if d.send(&controller_agent.PingTarget{TargetGid: "not a GID"}) != nil {
			return errors.New("the prober sent a probe to a malformed GID")
		}
		return nil
	case "sendOk":
		return d.returnSend(p, "SendDone", rdmabridge.SendResult{T1NS: stamp(p, 1), T2NS: stamp(p, 2)})
	case "sendFail":
		// As the bridge does: T1 is set, T2 is not.
		return d.returnSend(p, "", rdmabridge.SendResult{T1NS: stamp(p, 1), Error: errors.New("send completion timeout")})
	case "ackArrives":
		return d.ackArrives(p, ack)
	case "strayEvent":
		return d.strayEvent(p, ack, defect)
	case "tick":
		time.Sleep(stalePendingTimeout)
		return nil
	case "sweep":
		d.sweep()
		return nil
	}
	return fmt.Errorf("the model has a step %q that the driver lacks", action)
}

// send runs sendProbe on a goroutine of its own, as the probe loop does. It
// returns the call of transmit, or nil when sendProbe returned without one.
func (d *lifecycleDriver) send(target *controller_agent.PingTarget) *sendCall {
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		d.prober.sendProbe(target, 0, nil)
	}()
	select {
	case call := <-d.entered:
		call.returned = returned
		return call
	case <-returned:
		return nil
	}
}

func (d *lifecycleDriver) startProbe(p int64) error {
	d.createdAt[p] = time.Now()
	target := lifecycleTarget(p)
	call := d.send(target)
	if call == nil {
		return fmt.Errorf("probe %d was not sent", p)
	}
	d.sends[p] = call
	if call.gid != lifecycleGID(p) || call.qpn != target.TargetQpn || call.flowLabel != target.FlowLabel {
		return fmt.Errorf("probe %d went to %+v", p, call)
	}
	if other, used := d.probes[call.seq]; used {
		return fmt.Errorf("probes %d and %d have the same sequence number", p, other)
	}
	d.seqs[p], d.probes[call.seq] = call.seq, p
	return nil
}

func (d *lifecycleDriver) returnSend(p int64, input string, result rdmabridge.SendResult) error {
	call, ok := d.sends[p]
	if !ok {
		return fmt.Errorf("probe %d is not being sent", p)
	}
	if input != "" {
		d.noteInput(p, input)
	}
	call.result <- result
	<-call.returned
	delete(d.sends, p)
	return nil
}

func (d *lifecycleDriver) ackArrives(p int64, ack string) error {
	event, err := d.ackEvent(p, ack)
	if err != nil {
		return err
	}
	d.noteInput(p, ack)
	from := nowMonotonicNS()
	d.prober.handleACKEvent(event)
	if ack == "SecondAck" {
		d.t6[p] = append(d.t6[p], [2]uint64{from, nowMonotonicNS()})
	}
	return nil
}

// ackEvent is the completion event of a genuine ACK of p.
func (d *lifecycleDriver) ackEvent(p int64, ack string) (*rdmabridge.CompletionEvent, error) {
	event := &rdmabridge.CompletionEvent{
		SequenceNum: d.seqs[p],
		IsAck:       true,
		SourceGID:   lifecycleGID(p),
		SourceQPN:   lifecycleTarget(p).TargetQpn,
	}
	switch ack {
	case "FirstAck":
		event.AckType, event.T3, event.TimestampNS = rdmabridge.AckTypeFirst, stamp(p, 3), stamp(p, 5)
	case "SecondAck":
		// The receive completion time is not T6 and must not be used.
		event.AckType, event.T3, event.T4, event.TimestampNS = rdmabridge.AckTypeSecond, stamp(p, 33), stamp(p, 4), stamp(p, 99)
	default:
		return nil, fmt.Errorf("unknown ACK %q", ack)
	}
	return event, nil
}

func (d *lifecycleDriver) strayEvent(p int64, ack, defect string) error {
	event, err := d.ackEvent(p, ack)
	if err != nil {
		return err
	}
	event.T3, event.T4, event.TimestampNS = stamp(p, 97), stamp(p, 98), stamp(p, 99)
	switch defect {
	case "WrongGid":
		event.SourceGID = lifecycleGID(p%mbtProbes + 1) // a responder of another probe
	case "WrongQpn":
		event.SourceQPN++
	case "BadStatus":
		event.Status = 1
	case "UnknownAckType":
		event.AckType = rdmabridge.AckTypeSecond + 1
	case "SendEvent":
		event.IsSend = true
	case "OldEpoch":
		event.SequenceNum ^= 1 << 32
	default:
		return fmt.Errorf("unknown defect %q", defect)
	}
	if d.outcomes[p] == "" {
		d.seen["stray event while pending: "+defect]++
	}
	d.prober.handleACKEvent(event)
	return nil
}

func (d *lifecycleDriver) sweep() {
	expired := 0
	for p, at := range d.createdAt {
		switch age := time.Since(at); {
		case d.outcomes[p] != "":
		case age == 0:
			d.seen["sweep keeps a probe of age 0"]++
		case age == stalePendingTimeout:
			d.seen["sweep keeps a probe at the timeout"]++
		default:
			expired++
		}
	}
	if expired > 1 {
		d.seen["sweep expires several probes"]++
	}
	d.prober.cleanupStalePending()
}

// noteInput records for the situations that input reached the prober.
func (d *lifecycleDriver) noteInput(p int64, input string) {
	switch {
	case d.outcomes[p] != "":
		d.seen["ACK after "+d.outcomes[p]]++
	case slices.Contains(d.inputs[p], input):
		d.seen["ACK repeated while pending"]++
	default:
		d.inputs[p] = append(d.inputs[p], input)
	}
}

// Observe implements quintconnect.Driver: the prober's state in the terms of
// the model.
func (d *lifecycleDriver) Observe() (map[string]quintconnect.Value, error) {
	if err := d.takeResults(); err != nil {
		return nil, err
	}
	var sending, pending []quintconnect.Value
	for p := range d.sends {
		sending = append(sending, quintconnect.Int64(p))
	}
	stamps := map[int64]quintconnect.Value{}
	d.prober.pendingMu.Lock()
	defer d.prober.pendingMu.Unlock()
	for seq, pp := range d.prober.pending {
		p, ok := d.probes[seq]
		if !ok {
			return nil, fmt.Errorf("pending entry for the unknown sequence number %d", seq)
		}
		pending = append(pending, quintconnect.Int64(p))
		partial := pp.meas.Result()
		stamps[p] = d.timestamps(p, &partial)
	}
	var stampPairs, resultPairs []quintconnect.Value
	for p := int64(1); p <= mbtProbes; p++ {
		if _, ok := stamps[p]; !ok {
			stamps[p] = d.timestamps(p, &probe.ProbeResult{})
		}
		stampPairs = append(stampPairs, quintconnect.Int64(p), stamps[p])
		resultPairs = append(resultPairs, quintconnect.Int64(p), quintconnect.List(d.results[p]...))
	}
	stampMap, err := quintconnect.Map(stampPairs...)
	if err != nil {
		return nil, err
	}
	resultMap, err := quintconnect.Map(resultPairs...)
	if err != nil {
		return nil, err
	}
	return map[string]quintconnect.Value{
		"sending": quintconnect.Set(sending...),
		"pending": quintconnect.Set(pending...),
		"stamps":  stampMap,
		"results": resultMap,
	}, nil
}

// takeResults moves the results that the prober has emitted to d.results.
func (d *lifecycleDriver) takeResults() error {
	for {
		select {
		case r := <-d.prober.resultChan:
			p, ok := d.probes[r.SequenceNum]
			if !ok {
				return fmt.Errorf("result for the unknown sequence number %d", r.SequenceNum)
			}
			target := lifecycleTarget(p)
			if r.TargetGID != lifecycleGID(p) || r.TargetQPN != target.TargetQpn || r.FlowLabel != target.FlowLabel {
				return fmt.Errorf("the result of probe %d names another target: %+v", p, r)
			}
			outcome := outcomeOf(r)
			d.results[p] = append(d.results[p], quintconnect.Record(map[string]quintconnect.Value{
				"outcome": quintconnect.Record(map[string]quintconnect.Value{"tag": quintconnect.String(outcome), "value": quintconnect.Tuple()}),
				"ts":      d.timestamps(p, r),
			}))
			d.noteOutcome(p, outcome)
		default:
			return nil
		}
	}
}

// noteOutcome records for the situations how p ended.
func (d *lifecycleDriver) noteOutcome(p int64, outcome string) {
	d.outcomes[p] = outcome
	inputs := slices.Clone(d.inputs[p])
	if outcome == "Success" {
		d.seen["Success after "+strings.Join(inputs, " ")]++
		return
	}
	slices.Sort(inputs)
	if len(inputs) == 0 {
		inputs = []string{"nothing"}
	}
	d.seen[outcome+" with "+strings.Join(inputs, " ")]++
}

// outcomeOf names the result as the model does. A result that is neither a
// clean success nor a clean failure matches no outcome of the model.
func outcomeOf(r *probe.ProbeResult) string {
	switch {
	case r.Success && r.FailureReason == "" && r.ErrorMessage == "":
		return "Success"
	case !r.Success && r.FailureReason == probe.FailureTimeout:
		return "Timeout"
	case !r.Success && r.FailureReason == probe.FailureSendError:
		return "SendError"
	}
	return fmt.Sprintf("contradictory (success=%t, reason=%q, error=%q)", r.Success, r.FailureReason, r.ErrorMessage)
}

// timestamps gives the timestamps of r as the model's tags.
func (d *lifecycleDriver) timestamps(p int64, r *probe.ProbeResult) quintconnect.Value {
	t6 := r.T6
	if t6 != 0 {
		// A reading outside every second ACK of p matches no tag.
		if slices.ContainsFunc(d.t6[p], func(at [2]uint64) bool { return at[0] <= t6 && t6 <= at[1] }) {
			t6 = stamp(p, 6)
		}
	}
	fields := map[string]quintconnect.Value{}
	for i, ts := range []uint64{r.T1, r.T2, r.T3, r.T4, r.T5, t6} {
		fields[fmt.Sprintf("t%d", i+1)] = quintconnect.Int64(int64(ts))
	}
	return quintconnect.Record(fields)
}

// stamp is the model's tag(p, 0, k).
func stamp(p int64, k int) uint64 { return uint64(1000*p) + uint64(k) }

// lifecycleTarget is the target of probe p; every probe has its own.
func lifecycleTarget(p int64) *controller_agent.PingTarget {
	return &controller_agent.PingTarget{
		TargetGid: fmt.Sprintf("fe80::%d", p),
		TargetQpn: uint32(100 * p),
		FlowLabel: uint32(10 * p),
	}
}

func lifecycleGID(p int64) [16]byte {
	gid, err := probe.ParseGID(lifecycleTarget(p).TargetGid)
	if err != nil {
		panic(err)
	}
	return gid
}

// variant returns the constructor of a value of a Quint sum type, or "" for
// a choice that the step did not make.
func variant(v quintconnect.Value) string {
	tag, _ := v.Field("tag")
	name, _ := tag.AsString()
	return name
}
