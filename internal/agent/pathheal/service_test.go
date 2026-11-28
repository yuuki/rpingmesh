//go:build linux

package pathheal

import (
	"context"
	"sync"
	"testing"
	"time"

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
