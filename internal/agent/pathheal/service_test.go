//go:build linux

package pathheal

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/yuuki/rpingmesh/internal/probe"
)

// fakeProber plays the agent's prober for the end-to-end test: it probes a
// flow and the candidate labels the engine hands it, numbers the probes in
// send order and offers every result to the service.
type fakeProber struct {
	svc  *Service
	fate func(label uint32) bool // true: the probe is lost

	mu         sync.Mutex
	candidates []Candidate
	seq        uint32
}

func (f *fakeProber) setCandidates(_ [16]byte, c []Candidate) {
	f.mu.Lock()
	f.candidates = c
	f.mu.Unlock()
}

func (f *fakeProber) probe(dst [16]byte, label uint32, candidate bool) {
	f.seq++
	r := &probe.ProbeResult{
		SequenceNum: uint64(f.seq), SourceGID: srcA, TargetGID: dst, FlowLabel: label,
		SourceRdmaDevice: "mlx5_0", SourceTorID: "tor-a", TargetTorID: "tor-b", TargetHostname: "node-b001",
		PinglistType: probe.PinglistServiceTracing, HealingCandidate: candidate, SentAt: time.Now(),
	}
	if f.fate(label) {
		r.FailureReason = probe.FailureTimeout
	} else {
		r.Success = true
		r.T1, r.T2, r.T3, r.T4, r.T5, r.T6 = 1000, 2000, 10_000, 10_500, 10_500, 11_500
	}
	f.svc.Offer(r)
}

func (f *fakeProber) run(done <-chan struct{}, flow uint32) {
	ticker := time.NewTicker(3 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		}
		f.probe(dst1, flow, false)
		f.mu.Lock()
		candidates := f.candidates
		f.mu.Unlock()
		for _, c := range candidates {
			f.probe(c.TargetGID, c.FlowLabel, true)
		}
	}
}

// TestService_EndToEnd runs the whole chain with real time and a real
// consumer on the real socket: probe results go in, the engine asks for
// candidate labels, the prober probes them, and the consumer reads the
// advisory to steer.
func TestService_EndToEnd(t *testing.T) {
	cfg := Config{
		Window: 50 * time.Millisecond, Settle: 100 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour,
		CandidateLabels: 3, MaxCandidatePaths: 3, MaxPaths: 64,
	}
	engine, err := New(cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pub, path := startPublisher(t)
	const flow = 0x12345
	prober := &fakeProber{fate: func(label uint32) bool { return label == flow }}
	svc := NewService(engine, pub, prober.setCandidates)
	prober.svc = svc
	svc.SetAdvanceInterval(5 * time.Millisecond)

	consumer := dial(t, path)
	consumer.hello()

	svc.Start(context.Background())
	defer svc.Stop()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); prober.run(done, flow) }()
	defer func() { close(done); wg.Wait() }()

	msg := consumer.next(60 * time.Second)
	a := msg.Advisory
	if msg.Type != TypeAdvisory || a.Advice != AdviceSteer || a.Flow.FlowLabel != flow {
		t.Fatalf("consumer got %+v, want an advisory to steer flow %#x", msg, flow)
	}
	if len(a.Alternates) < 2 {
		t.Fatalf("alternates = %+v, want at least two", a.Alternates)
	}
	for _, alt := range a.Alternates {
		if alt.Origin != OriginCandidate || alt.FlowLabel == flow {
			t.Errorf("alternate %+v, want a candidate label", alt)
		}
	}
	waitFor(t, "the statistics", func() bool {
		st := svc.Stats()
		return st.Advisories[AdvisoryKey{Device: "mlx5_0", SourceTor: "tor-a", TargetTor: "tor-b", Outcome: AdviceSteer}] == 1
	})
	// The writer counts a delivery after its write returns, which can be
	// after the consumer has read the line.
	waitFor(t, "the delivery to be counted", func() bool { return pub.Stats().Delivered >= 1 })
}

// Offer never blocks: a service whose engine goroutine is not running (or
// is stalled) drops what its queue cannot hold and counts it.
func TestService_OfferNeverBlocks(t *testing.T) {
	engine, err := New(testConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	r := &probe.ProbeResult{SourceGID: srcA, SentAt: time.Now()}
	start := time.Now()
	accepted := 0
	for i := 0; i < inputQueueLen+1000; i++ {
		if svc.Offer(r) {
			accepted++
		}
	}
	if accepted != inputQueueLen || svc.InputDropped() != 1000 {
		t.Errorf("accepted %d, dropped %d; want %d and 1000", accepted, svc.InputDropped(), inputQueueLen)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("offering to a stalled service took %v", d)
	}
	svc.Stop() // without Start
	svc.Stop()
	if !svc.Offer(r) && svc.InputDropped() != 1001 {
		t.Error("Offer after Stop neither queued nor counted the result")
	}
}

// A service without a sink or candidate sink still runs the engine.
func TestService_StartStop(t *testing.T) {
	engine, err := New(testConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	svc.SetAdvanceInterval(time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	svc.Start(ctx)
	svc.Start(ctx) // idempotent
	svc.Offer(&probe.ProbeResult{SourceGID: srcA, TargetGID: dst1, FlowLabel: 5, PinglistType: probe.PinglistServiceTracing, SentAt: time.Now()})
	time.Sleep(20 * time.Millisecond)
	cancel()
	svc.Stop()
	if st := svc.Stats(); st.Devices == nil {
		t.Errorf("stats = %+v", st)
	}
}

// captureLog routes the package's log output into a buffer for one test.
// The package's tests run with logging off (TestMain); a test that reads
// the log must not run in parallel with another one.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	saved, savedLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(out)
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	t.Cleanup(func() {
		log.Logger = saved
		zerolog.SetGlobalLevel(savedLevel)
	})
	return out
}

func (w *lockedBuffer) count(text string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Count(w.b.Bytes(), []byte(text))
}

// Windows without a verdict are reported in the log, but one window is not
// worth a line and a lasting condition gets one line per minute and RNIC.
func TestService_WarnsAboutIncompleteWindows(t *testing.T) {
	out := captureLog(t)
	engine, err := New(testConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	const line = "no verdict for windows of this RNIC"
	start := time.Unix(1_700_000_000, 0)
	stats := func(incomplete, evaluated uint64) *Stats {
		return &Stats{Devices: map[string]*DeviceStats{
			"mlx5_0": {WindowsIncomplete: incomplete, WindowsEvaluated: evaluated},
			"mlx5_1": {WindowsEvaluated: evaluated + incomplete},
		}}
	}
	for _, step := range []struct {
		after                 time.Duration
		incomplete, evaluated uint64
		lines                 int
		what                  string
	}{
		{0, 1, 0, 0, "the first window after the start"},
		{10 * time.Second, 2, 0, 0, "two windows"},
		{20 * time.Second, 3, 0, 1, "three windows"},
		{30 * time.Second, 9, 0, 1, "more of them within the minute"},
		{79 * time.Second, 9, 3, 1, "just before the minute is over"},
		{80 * time.Second, 9, 3, 2, "a minute after the first line"},
		{200 * time.Second, 11, 20, 2, "two windows since the last line"},
		{300 * time.Second, 12, 30, 3, "three windows since the last line"},
	} {
		svc.warnIncomplete(start.Add(step.after), stats(step.incomplete, step.evaluated))
		if got := out.count(line); got != step.lines {
			t.Fatalf("%s: %d warning lines, want %d", step.what, got, step.lines)
		}
	}
	if out.count(`"source_rdma_device":"mlx5_1"`) != 0 {
		t.Error("an RNIC whose windows are complete was reported")
	}
	// The second line counts what came since the first.
	if out.count(`"windows_incomplete":6,"windows_evaluated":3`) != 1 {
		t.Errorf("the second line does not report 6 incomplete and 3 evaluated windows: %s", out.b.String())
	}
}

// Destinations that stay without a verdict are reported in the log: one
// line per ten minutes and RNIC while there are any.
func TestService_WarnsAboutDestinationsWithoutAVerdict(t *testing.T) {
	out := captureLog(t)
	engine, err := New(testConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	const line = "no verdict for destinations of this RNIC"
	start := time.Unix(1_700_000_000, 0)
	for _, step := range []struct {
		after    time.Duration
		unjudged int
		lines    int
		what     string
	}{
		{0, 0, 0, "no such destination"},
		{time.Minute, 2, 1, "two destinations"},
		{2 * time.Minute, 3, 1, "one more within the period"},
		{11*time.Minute - time.Second, 3, 1, "just before the period is over"},
		{11 * time.Minute, 3, 2, "ten minutes after the first line"},
		{12 * time.Minute, 0, 2, "the condition ended"},
		{30 * time.Minute, 1, 3, "it is back"},
	} {
		svc.warnUnjudged(start.Add(step.after), &Stats{Devices: map[string]*DeviceStats{
			"mlx5_0": {DestinationsUnjudged: step.unjudged},
			"mlx5_1": {},
		}})
		if got := out.count(line); got != step.lines {
			t.Fatalf("%s: %d warning lines, want %d", step.what, got, step.lines)
		}
	}
	if out.count(`"source_rdma_device":"mlx5_1"`) != 0 {
		t.Error("an RNIC without such a destination was reported")
	}
	if out.count(`"destinations":2`) != 1 || out.count(`"destinations":3`) != 1 {
		t.Errorf("the lines do not carry the number of destinations: %s", out.b.String())
	}
}

// The warning comes from the running service when the probes toward a
// destination keep going to two responder queue pairs: here service tracing
// has one that does not answer and the pinglist has the one that does. The
// test shortens the five minutes to three windows.
func TestService_DestinationWithoutAVerdictEndToEnd(t *testing.T) {
	out := captureLog(t)
	cfg := Config{
		Window: 50 * time.Millisecond, Settle: 100 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour, MaxPaths: 64,
	}
	engine, err := New(cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	engine.unjudgedWins = 3
	svc := NewService(engine, nil, nil)
	svc.SetAdvanceInterval(10 * time.Millisecond)
	svc.Start(context.Background())
	defer svc.Stop()

	deadline := time.Now().Add(20 * time.Second)
	for seq := uint64(1); ; seq += 2 {
		now := time.Now()
		svc.Offer(&probe.ProbeResult{
			SequenceNum: seq, SourceGID: srcA, TargetGID: dst1, TargetQPN: 100, FlowLabel: 0x12345, SourceRdmaDevice: "mlx5_0",
			PinglistType: probe.PinglistServiceTracing, SentAt: now, FailureReason: probe.FailureTimeout,
		})
		svc.Offer(&probe.ProbeResult{
			SequenceNum: seq + 1, SourceGID: srcA, TargetGID: dst1, TargetQPN: 200, FlowLabel: 0x777, SourceRdmaDevice: "mlx5_0",
			PinglistType: probe.PinglistTorMesh, SentAt: now, Success: true,
		})
		if d := svc.Stats().Devices["mlx5_0"]; d != nil && d.DestinationsUnjudged == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats = %+v", svc.Stats().Devices["mlx5_0"])
		}
		time.Sleep(2 * time.Millisecond)
	}
	// The line is written in the engine step that publishes the count.
	if got := out.count("no verdict for destinations of this RNIC"); got != 1 {
		t.Errorf("%d warning lines for a destination that stays without a verdict, want 1: %s", got, out.b.String())
	}
}

// The warning comes from the running service when results are missing: here
// every second probe result is dropped before the engine, as a burst of
// timeouts that overflows the prober's result queue would do.
func TestService_IncompleteWindowsEndToEnd(t *testing.T) {
	out := captureLog(t)
	cfg := Config{
		Window: 50 * time.Millisecond, Settle: 100 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour, MaxPaths: 64,
	}
	engine, err := New(cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	svc.SetAdvanceInterval(10 * time.Millisecond)
	svc.Start(context.Background())
	defer svc.Stop()

	deadline := time.Now().Add(20 * time.Second)
	for seq := uint64(1); ; seq += 2 { // the even sequence numbers never arrive
		svc.Offer(&probe.ProbeResult{
			SequenceNum: seq, SourceGID: srcA, TargetGID: dst1, FlowLabel: 0x12345, SourceRdmaDevice: "mlx5_0",
			PinglistType: probe.PinglistServiceTracing, SentAt: time.Now(), FailureReason: probe.FailureTimeout,
		})
		if d := svc.Stats().Devices["mlx5_0"]; d != nil && d.WindowsIncomplete >= 2*incompleteLogWindows {
			if d.WindowsEvaluated != 0 {
				t.Errorf("%d windows were judged although every second result was missing", d.WindowsEvaluated)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats = %+v", svc.Stats().Devices["mlx5_0"])
		}
		time.Sleep(2 * time.Millisecond)
	}
	if got := out.count("no verdict for windows of this RNIC"); got != 1 {
		t.Errorf("%d warning lines for windows that stay incomplete, want 1 within the first minute: %s", got, out.b.String())
	}
}

// The engine is advanced once per second unless a test says otherwise. The
// interval must stay below the shortest window the agent's configuration
// accepts (5 s): a window that is evaluated late gets no verdict.
func TestService_DefaultAdvanceInterval(t *testing.T) {
	engine, err := New(testConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if svc := NewService(engine, nil, nil); svc.interval != time.Second || advanceInterval != time.Second {
		t.Errorf("advance interval %v (default %v), want 1s", svc.interval, advanceInterval)
	}
}

// fastConfig is an engine configuration with windows short enough for a
// test that runs in real time.
func fastConfig() Config {
	return Config{
		Window: 50 * time.Millisecond, Settle: 100 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour,
		CandidateLabels: 3, MaxCandidatePaths: 3, MaxPaths: 64,
	}
}

// offerLostProbes offers the results of lost probes along one flow until
// stop is closed.
func offerLostProbes(svc *Service, stop <-chan struct{}) {
	ticker := time.NewTicker(3 * time.Millisecond)
	defer ticker.Stop()
	for seq := uint64(1); ; seq++ {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		svc.Offer(&probe.ProbeResult{
			SequenceNum: seq, SourceGID: srcA, TargetGID: dst1, TargetQPN: 7, FlowLabel: 0x12345,
			SourceRdmaDevice: "mlx5_0", PinglistType: probe.PinglistServiceTracing,
			SentAt: time.Now(), FailureReason: probe.FailureTimeout,
		})
	}
}

// The engine's requests to resolve a destination again reach the sink the
// agent set: here the destination of a flow whose probes are all lost.
func TestService_ForwardsResolveRequests(t *testing.T) {
	engine, err := New(fastConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engine, nil, nil)
	got := make(chan ResolveRequest, 16)
	svc.SetResolveSink(func(requests []ResolveRequest) {
		for _, r := range requests {
			select {
			case got <- r:
			default:
			}
		}
	})
	svc.SetAdvanceInterval(10 * time.Millisecond)
	svc.Start(context.Background())
	defer svc.Stop()
	stop := make(chan struct{})
	defer close(stop)
	go offerLostProbes(svc, stop)

	select {
	case r := <-got:
		if r.SourceGID != srcA || r.TargetGID != dst1 {
			t.Errorf("request %+v, want the flow's local and remote RNIC", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no request to resolve a destination that answers nothing")
	}
}

// Stop returns only when the engine goroutine has ended. The agent closes
// the socket and destroys the probers right after it, and a callback of the
// engine that still ran would use them.
func TestService_StopWaitsForTheEngine(t *testing.T) {
	engine, err := New(fastConfig(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	// The engine hands over candidate labels when the flow is degraded;
	// this receiver holds the engine goroutine until it is released.
	svc := NewService(engine, nil, func([16]byte, []Candidate) {
		once.Do(func() {
			close(entered)
			<-release
		})
	})
	svc.SetAdvanceInterval(10 * time.Millisecond)
	svc.Start(context.Background())
	stop := make(chan struct{})
	go offerLostProbes(svc, stop)
	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the engine never handed over candidates")
	}
	close(stop)

	stopped := make(chan struct{})
	go func() {
		svc.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while the engine goroutine was in a callback")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return after the engine goroutine ended")
	}
}
