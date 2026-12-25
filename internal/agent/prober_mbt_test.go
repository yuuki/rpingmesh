package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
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
// the clock is the fake clock of testing/synctest. The steps run one after
// another; TestProbeLifecycleConcurrent runs the same functions in parallel.

const (
	// mbtInstance is the design contract: also what the probe loop of today
	// rules out, such as a sweep during a send, is replayed.
	mbtInstance     = "contract"
	mbtModel        = "../../specs/probe_lifecycle.qnt"
	mbtTraceDir     = "testdata/probe_lifecycle"
	mbtQuintVersion = "0.35.0" // as in specs/package.json
	mbtProbes       = 3        // PROBES of the instance
	mbtDigest       = mbtTraceDir + "/model.sha256"
	// mbtTimeout is the documented time after which a pending probe is stale.
	// Not the prober's constant, which could be wrong.
	mbtTimeout = 30 * time.Second
)

// mbtFields are the parts of the model's state that are compared. The others
// (inputs applied, ages, history) show in these when they go wrong.
var mbtFields = []string{"sending", "pending", "stamps", "results"}

// TestProbeLifecycleTraces replays the committed executions of the model.
// Together they must reach every situation of mbtSituations.
func TestProbeLifecycleTraces(t *testing.T) {
	if want, err := os.ReadFile(mbtDigest); err != nil || string(want) != modelDigest(t) {
		t.Errorf("the committed executions are not of the current model: run make update-mbt-traces (%v)", err)
	}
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
	if err := os.WriteFile(mbtDigest, []byte(modelDigest(t)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range itfFiles(t, mbtTraceDir) {
		if !slices.Contains(written, file) {
			t.Errorf("%s is left from an earlier choice: remove it", file)
		}
	}
}

// modelDigest identifies the model without its comments and layout.
func modelDigest(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(mbtModel)
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`//[^\n]*`).ReplaceAllString(string(raw), "")
	return fmt.Sprintf("%x\n", sha256.Sum256([]byte(strings.Join(strings.Fields(code), " "))))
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
		"target rejected", "Success while an older probe is pending",
		"FirstAck repeated without SecondAck", "SecondAck repeated without FirstAck",
		"sweep keeps a probe of age 0", "sweep keeps a probe at the timeout",
		"sweep expires a probe just after the timeout", "sweep expires several probes",
	}
	for _, order := range []string{
		"SendDone FirstAck SecondAck", "SendDone SecondAck FirstAck", "FirstAck SendDone SecondAck",
		"SecondAck SendDone FirstAck", "FirstAck SecondAck SendDone", "SecondAck FirstAck SendDone",
	} {
		out = append(out, "Success after "+order)
	}
	for _, inputs := range []string{
		"SendDone", "FirstAck SendDone", "SecondAck SendDone",
		"nothing", "FirstAck", "SecondAck", "FirstAck SecondAck", // during the send
	} {
		out = append(out, "Timeout with "+inputs)
	}
	for _, inputs := range []string{"nothing", "FirstAck", "SecondAck", "FirstAck SecondAck"} {
		out = append(out, "SendError with "+inputs)
	}
	for _, outcome := range []string{"Success", "Timeout", "SendError"} {
		out = append(out, "ACK after "+outcome)
	}
	out = append(out, "SendDone after Timeout", "failed send after Timeout")
	for _, defect := range []string{"WrongGid", "WrongQpn", "BadStatus", "UnknownAckType", "NotAnAck", "OldEpoch"} {
		out = append(out, "stray event in place of a missing ACK: "+defect)
	}
	return out
}

// lifecycleDriver makes a Prober take the steps of one execution.
type lifecycleDriver struct {
	prober  *Prober
	entered chan *sendCall      // calls of transmit
	sends   map[int64]*sendCall // by probe
	seqs    map[int64]uint64    // sequence number, by probe
	probes  map[uint64]int64    // probe, by sequence number
	labels  map[int64]uint32    // flow label sent, by probe
	ticks   int
	// t6 holds, by probe, the interval in which the first copy of its second
	// ACK was processed. T6 is the prober's own reading of CLOCK_MONOTONIC,
	// which the fake clock does not replace.
	t6      map[int64][2]uint64
	results map[int64][]*probe.ProbeResult // as emitted, read again at every step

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
	timeoutMS uint32
	result    chan rdmabridge.SendResult
	answered  bool            // result was sent
	returned  <-chan struct{} // closed when sendProbe has returned
}

func newLifecycleDriver(resultBuf int, seen map[string]int) *lifecycleDriver {
	d := &lifecycleDriver{
		prober:    fakeProber(resultBuf),
		entered:   make(chan *sendCall),
		sends:     map[int64]*sendCall{},
		seqs:      map[int64]uint64{},
		probes:    map[uint64]int64{},
		labels:    map[int64]uint32{},
		t6:        map[int64][2]uint64{},
		results:   map[int64][]*probe.ProbeResult{},
		seen:      seen,
		inputs:    map[int64][]string{},
		outcomes:  map[int64]string{},
		createdAt: map[int64]time.Time{},
	}
	d.prober.sourceGID, d.prober.sourceTorLabel = [16]byte{15: 0xff}, "tor-src"
	d.prober.sourceRdmaDevice, d.prober.sourceNetdev = "mlx5_src", "ens_src"
	d.prober.transmit = func(gid [16]byte, qpn uint32, seq uint64, flowLabel uint32, timeoutMS uint32) rdmabridge.SendResult {
		call := &sendCall{gid: gid, qpn: qpn, seq: seq, flowLabel: flowLabel, timeoutMS: timeoutMS, result: make(chan rdmabridge.SendResult)}
		d.entered <- call
		return <-call.result
	}
	return d
}

func (d *lifecycleDriver) close() {
	for _, call := range d.sends {
		if !call.answered {
			call.result <- rdmabridge.SendResult{Error: errors.New("end of trace")}
		}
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
		if d.outcomes[p] != "" {
			d.seen["failed send after "+d.outcomes[p]]++
		}
		return d.returnSend(p, "", rdmabridge.SendResult{T1NS: stamp(p, 1), Error: errors.New("send completion timeout")})
	case "ackArrives":
		return d.ackArrives(p, ack)
	case "strayEvent":
		return d.strayEvent(p, ack, defect)
	case "tick":
		// Ticks of the timeout and of 1 ms take turns: a probe is at most as
		// old as the timeout after one tick, and older after two.
		d.ticks++
		if d.ticks%2 == 1 {
			time.Sleep(mbtTimeout)
		} else {
			time.Sleep(time.Millisecond)
		}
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
		d.prober.sendProbe(target, 0, lifecycleServices(target))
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
	if call.gid != lifecycleGID(p) || call.qpn != target.TargetQpn || call.timeoutMS != probeSendTimeoutMS ||
		!slices.Contains(labelsForTarget(target, 0), call.flowLabel) {
		return fmt.Errorf("probe %d went to %+v", p, call)
	}
	if uint32(call.seq>>32) != d.prober.agentEpoch {
		return fmt.Errorf("the sequence number %#x of probe %d lacks the epoch of the process", call.seq, p)
	}
	if other, used := d.probes[call.seq]; used {
		return fmt.Errorf("probes %d and %d have the same sequence number", p, other)
	}
	d.seqs[p], d.probes[call.seq], d.labels[p] = call.seq, p, call.flowLabel
	return nil
}

func (d *lifecycleDriver) returnSend(p int64, input string, result rdmabridge.SendResult) error {
	call, ok := d.sends[p]
	if !ok || call.answered {
		return fmt.Errorf("probe %d is not being sent", p)
	}
	if input != "" {
		d.noteInput(p, input)
	}
	call.answered = true
	call.result <- result
	return nil // Observe sees whether sendProbe returns
}

func (d *lifecycleDriver) ackArrives(p int64, ack string) error {
	event, err := d.ackEvent(p, ack)
	if err != nil {
		return err
	}
	if slices.Contains(d.inputs[p], ack) && ack == "FirstAck" {
		event.TimestampNS = stamp(p, 55) // a copy is received later
	}
	d.noteInput(p, ack)
	from := nowMonotonicNS()
	for nowMonotonicNS() == from {
	}
	d.prober.handleACKEvent(event)
	if _, copied := d.t6[p]; ack == "SecondAck" && !copied {
		d.t6[p] = [2]uint64{from + 1, nowMonotonicNS()}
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

// strayEvent sends every variant of the defect that must have no effect.
func (d *lifecycleDriver) strayEvent(p int64, ack, defect string) error {
	var variants []func(*rdmabridge.CompletionEvent)
	add := func(change func(*rdmabridge.CompletionEvent)) { variants = append(variants, change) }
	switch defect {
	case "WrongGid":
		add(func(e *rdmabridge.CompletionEvent) { e.SourceGID = lifecycleGID(p%mbtProbes + 1) }) // the responder of another probe
		for i := range 16 {
			add(func(e *rdmabridge.CompletionEvent) { e.SourceGID[i] ^= 0x10 })
		}
	case "WrongQpn":
		for bit := range 24 {
			add(func(e *rdmabridge.CompletionEvent) { e.SourceQPN ^= 1 << bit })
		}
	case "BadStatus":
		for _, status := range []int32{1, 5, 12, -1} {
			add(func(e *rdmabridge.CompletionEvent) { e.Status = status })
		}
	case "UnknownAckType":
		for _, ackType := range []uint8{rdmabridge.AckTypeNone, rdmabridge.AckTypeSecond + 1, 255} {
			add(func(e *rdmabridge.CompletionEvent) { e.AckType = ackType })
		}
	case "NotAnAck":
		add(func(e *rdmabridge.CompletionEvent) { e.IsSend = true })
		add(func(e *rdmabridge.CompletionEvent) { e.IsAck = false })
	case "OldEpoch":
		for bit := 32; bit < 64; bit++ {
			add(func(e *rdmabridge.CompletionEvent) { e.SequenceNum ^= 1 << bit })
		}
	default:
		return fmt.Errorf("unknown defect %q", defect)
	}
	if d.outcomes[p] == "" && !slices.Contains(d.inputs[p], ack) {
		d.seen["stray event in place of a missing ACK: "+defect]++
	}
	for _, change := range variants {
		event, err := d.ackEvent(p, ack)
		if err != nil {
			return err
		}
		event.T3, event.T4, event.TimestampNS = stamp(p, 97), stamp(p, 98), stamp(p, 99)
		change(event)
		d.prober.handleACKEvent(event)
	}
	return nil
}

func (d *lifecycleDriver) sweep() {
	expired := 0
	for p, at := range d.createdAt {
		switch age := time.Since(at); {
		case d.outcomes[p] != "":
		case age == 0:
			d.seen["sweep keeps a probe of age 0"]++
		case age == mbtTimeout:
			d.seen["sweep keeps a probe at the timeout"]++
		case age > mbtTimeout:
			expired++
			if age == mbtTimeout+time.Millisecond {
				d.seen["sweep expires a probe just after the timeout"]++
			}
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
	case d.outcomes[p] != "" && input == "SendDone":
		d.seen["SendDone after "+d.outcomes[p]]++
	case d.outcomes[p] != "":
		d.seen["ACK after "+d.outcomes[p]]++
	case slices.Contains(d.inputs[p], input):
		other := map[string]string{"FirstAck": "SecondAck", "SecondAck": "FirstAck"}[input]
		if slices.Contains(d.inputs[p], "SendDone") && !slices.Contains(d.inputs[p], other) {
			d.seen[input+" repeated without "+other]++
		}
	default:
		d.inputs[p] = append(d.inputs[p], input)
	}
}

// Observe implements quintconnect.Driver: the prober's state in the terms of
// the model.
func (d *lifecycleDriver) Observe() (map[string]quintconnect.Value, error) {
	synctest.Wait() // until sendProbe has returned or is blocked in the send
	if err := d.takeResults(); err != nil {
		return nil, err
	}
	var sending, pending []quintconnect.Value
	for p, call := range d.sends {
		select {
		case <-call.returned:
		default:
			sending = append(sending, quintconnect.Int64(p))
		}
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
		var results []quintconnect.Value
		for _, result := range d.results[p] {
			value, err := d.resultValue(p, result)
			if err != nil {
				return nil, err
			}
			results = append(results, value)
		}
		resultPairs = append(resultPairs, quintconnect.Int64(p), quintconnect.List(results...))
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
			d.results[p] = append(d.results[p], r)
			d.noteOutcome(p, outcomeOf(r))
		default:
			return nil
		}
	}
}

// resultValue gives a result of p in the terms of the model, and checks what
// the model leaves out.
func (d *lifecycleDriver) resultValue(p int64, r *probe.ProbeResult) (quintconnect.Value, error) {
	if want := d.resultWithMetadata(p, r); !reflect.DeepEqual(r, want) {
		return quintconnect.Value{}, fmt.Errorf("the result of probe %d is %+v, want %+v", p, r, want)
	}
	return quintconnect.Record(map[string]quintconnect.Value{
		"outcome": quintconnect.Record(map[string]quintconnect.Value{"tag": quintconnect.String(outcomeOf(r)), "value": quintconnect.Tuple()}),
		"ts":      d.timestamps(p, r),
	}), nil
}

// resultWithMetadata is what r must be: its own timestamps and outcome, which
// the model decides, and the metadata of probe p.
func (d *lifecycleDriver) resultWithMetadata(p int64, r *probe.ProbeResult) *probe.ProbeResult {
	target := lifecycleTarget(p)
	return &probe.ProbeResult{
		T1: r.T1, T2: r.T2, T3: r.T3, T4: r.T4, T5: r.T5, T6: r.T6,
		Success: r.Success, FailureReason: r.FailureReason, ErrorMessage: r.ErrorMessage,

		SequenceNum: d.seqs[p], FlowLabel: d.labels[p], Services: lifecycleServices(target),
		TargetGID: lifecycleGID(p), TargetQPN: target.TargetQpn, TargetIP: target.TargetIp,
		TargetHostname: target.TargetHostname, TargetTorID: target.TargetTorId,
		TargetRdmaDevice: target.TargetDeviceName, TargetNetdev: target.TargetNetdev,
		TargetSampled: true, PinglistType: probe.PinglistInterTor,
		SourceGID: [16]byte{15: 0xff}, SourceTorID: "tor-src", SourceRdmaDevice: "mlx5_src", SourceNetdev: "ens_src",
	}
}

// noteOutcome records for the situations how p ended.
func (d *lifecycleDriver) noteOutcome(p int64, outcome string) {
	d.outcomes[p] = outcome
	inputs := slices.Clone(d.inputs[p])
	if outcome == "Success" {
		d.seen["Success after "+strings.Join(inputs, " ")]++
		for other, seq := range d.seqs {
			if seq < d.seqs[p] && d.outcomes[other] == "" {
				d.seen["Success while an older probe is pending"]++
			}
		}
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
	case !r.Success && r.FailureReason == probe.FailureTimeout && r.ErrorMessage != "":
		return "Timeout"
	case !r.Success && r.FailureReason == probe.FailureSendError && r.ErrorMessage != "":
		return "SendError"
	}
	return fmt.Sprintf("contradictory (success=%t, reason=%q, error=%q)", r.Success, r.FailureReason, r.ErrorMessage)
}

// timestamps gives the timestamps of r as the model's tags.
func (d *lifecycleDriver) timestamps(p int64, r *probe.ProbeResult) quintconnect.Value {
	t6 := r.T6
	// A reading outside the first copy of the second ACK matches no tag.
	if at := d.t6[p]; t6 != 0 && at[0] <= t6 && t6 <= at[1] {
		t6 = stamp(p, 6)
	}
	fields := map[string]quintconnect.Value{}
	for i, ts := range []uint64{r.T1, r.T2, r.T3, r.T4, r.T5, t6} {
		fields[fmt.Sprintf("t%d", i+1)] = quintconnect.Int64(int64(ts))
	}
	return quintconnect.Record(fields)
}

// stamp is the model's tag(p, 0, k).
func stamp(p int64, k int) uint64 { return uint64(1000*p) + uint64(k) }

// lifecycleTarget is the target of probe p; every probe has its own. It has
// several flow labels, so the label sent is not the label of the target.
func lifecycleTarget(p int64) *controller_agent.PingTarget {
	return &controller_agent.PingTarget{
		TargetGid:        fmt.Sprintf("fe80:%d::1", p),
		TargetQpn:        uint32(100 * p),
		TargetIp:         fmt.Sprintf("192.0.2.%d", p),
		TargetHostname:   fmt.Sprintf("host-%d", p),
		TargetTorId:      fmt.Sprintf("tor-%d", p),
		TargetDeviceName: fmt.Sprintf("mlx5_%d", p),
		TargetNetdev:     fmt.Sprintf("ens%d", p),
		PinglistType:     controller_agent.PinglistType_INTER_TOR,
		FlowLabel:        uint32(10 * p),
		FlowLabelCount:   4,
		FlowLabelSeed:    uint32(p),
	}
}

func lifecycleServices(target *controller_agent.PingTarget) []string {
	return []string{"service-of-" + target.TargetHostname}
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
