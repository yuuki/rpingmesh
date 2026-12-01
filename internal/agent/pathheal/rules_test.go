package pathheal

// Deterministic tests of single rules of the engine. Each feeds the engine
// the results of whole windows by hand, so that one rule decides the
// outcome and a change of that rule fails a test with a readable message.

import (
	"fmt"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// feeder hands an engine the results of one local RNIC, window by window.
// It numbers the probes in send order, as the prober does, and delivers the
// answered probes of a window before the lost ones, as they arrive in the
// agent.
type feeder struct {
	t     *testing.T
	e     *Engine
	cfg   Config
	start time.Time
	seq   uint32
	// window is the window being filled; pending are its results.
	window  int64
	pending []*probe.ProbeResult
	// skip names sequence numbers whose result is dropped on the way.
	skip map[uint32]bool
	// qpn is the responder queue pair the service and pinglist probes go
	// to; a candidate probe goes to the one the engine named.
	qpn  uint32
	advs []Advisory
	// at is the window after whose evaluation each advisory came.
	at []int64
	// cands is the candidate set the engine last asked for, and candSets
	// the number of times it asked for a set that was not empty.
	cands    []Candidate
	candSets int
	// candHistory holds the labels of every such set, in order.
	candHistory [][]uint32
}

func newFeeder(t *testing.T, cfg Config) *feeder {
	t.Helper()
	start := time.Unix(1_700_000_000, 0)
	e, err := New(cfg, start)
	if err != nil {
		t.Fatal(err)
	}
	return &feeder{t: t, e: e, cfg: cfg, start: start, skip: map[uint32]bool{}, qpn: 4242}
}

// probes sends n probes with one label in the current window: lost of them
// time out, the others are answered after rtt.
func (f *feeder) probes(dst [16]byte, label uint32, kind probeKind, n, lost int, rtt time.Duration) {
	f.probesTo(f.qpn, dst, label, kind, n, lost, rtt)
}

// probesTo is probes with the responder queue pair the probes go to.
func (f *feeder) probesTo(qpn uint32, dst [16]byte, label uint32, kind probeKind, n, lost int, rtt time.Duration) {
	for i := 0; i < n; i++ {
		f.seq++
		r := &probe.ProbeResult{
			SequenceNum: uint64(f.seq), SourceGID: srcA, TargetGID: dst, TargetQPN: qpn, FlowLabel: label,
			SourceRdmaDevice: "mlx5_0", SourceTorID: "tor-a", TargetTorID: "tor-b",
			SentAt:       f.start.Add(time.Duration(f.window)*f.cfg.Window + time.Duration(len(f.pending)+1)*time.Millisecond),
			PinglistType: probe.PinglistTorMesh,
		}
		switch kind {
		case kindService:
			r.PinglistType = probe.PinglistServiceTracing
		case kindCandidate:
			r.PinglistType, r.HealingCandidate = probe.PinglistServiceTracing, true
		}
		if i < lost {
			r.FailureReason = probe.FailureTimeout
		} else {
			r.Success = true
			r.T1, r.T2, r.T3, r.T4 = 1000, 2000, 10_000, 10_500
			r.T5 = r.T2 + uint64(rtt) + (r.T4 - r.T3) // the network RTT is rtt
			r.T6 = r.T5 + 1000
		}
		f.pending = append(f.pending, r)
	}
}

// service sends ten probes along a traced flow: lost of them time out.
func (f *feeder) service(dst [16]byte, label uint32, lost int) {
	f.probes(dst, label, kindService, 10, lost, 20*time.Microsecond)
}

// next delivers the current window's results, the answered ones first,
// evaluates every window that has settled by the end of it, and begins the
// following window.
func (f *feeder) next() {
	for _, pass := range []bool{true, false} {
		for _, r := range f.pending {
			if r.Success == pass && !f.skip[uint32(r.SequenceNum)] {
				f.e.Observe(r)
			}
		}
	}
	f.pending = nil
	f.window++
	out := f.e.Advance(f.start.Add(time.Duration(f.window) * f.cfg.Window))
	for i := range out.Advisories {
		f.advs = append(f.advs, out.Advisories[i])
		f.at = append(f.at, f.e.nextEval-1)
	}
	if list, ok := out.Candidates[srcA]; ok {
		f.cands = list
		if len(list) > 0 {
			f.candSets++
			labels := make([]uint32, len(list))
			for i, c := range list {
				labels[i] = c.FlowLabel
			}
			f.candHistory = append(f.candHistory, labels)
		}
	}
}

// candidates sends ten probes to every candidate label the engine asked
// for: lost of them time out.
func (f *feeder) candidates(lost int) {
	for _, c := range f.cands {
		f.probesTo(c.TargetQPN, c.TargetGID, c.FlowLabel, kindCandidate, 10, lost, 20*time.Microsecond)
	}
}

// run fills n windows with fill and delivers each.
func (f *feeder) run(n int, fill func(window int64)) {
	for i := 0; i < n; i++ {
		fill(f.window)
		f.next()
	}
}

func (f *feeder) outcomes() []string {
	out := make([]string, len(f.advs))
	for i, a := range f.advs {
		out[i] = fmt.Sprintf("%s/%s after window %d", a.Advice, a.Reason, f.at[i])
	}
	return out
}

// noCandidates is the default configuration without candidate probing, so
// that the alternates are exactly the labels a test probes.
func noCandidates() Config {
	cfg := testConfig()
	cfg.CandidateLabels, cfg.MaxCandidatePaths = 0, 0
	return cfg
}

// The verdict of one window: unknown without enough probes or without all
// results; degraded by a pattern of loss (two probes and the configured
// share) or of delay (half of the probes); healthy only without any blemish.
func TestVerdict(t *testing.T) {
	cfg := testConfig() // 5 probes, 10 % loss, 500 us degraded, 250 us healthy
	quarter := cfg
	quarter.LossRatio = 0.25
	noRTT := cfg
	noRTT.DegradedRTT, noRTT.HealthyRTT = 0, 0
	for _, tc := range []struct {
		name     string
		cfg      Config
		w        *winStats
		complete bool
		want     verdict
	}{
		{"no window", cfg, nil, true, vUnknown},
		{"fewer probes than the minimum", cfg, &winStats{sent: 4, valid: 4}, true, vUnknown},
		{"results incomplete", cfg, &winStats{sent: 10, valid: 10}, false, vUnknown},
		{"no blemish", cfg, &winStats{sent: 10, valid: 10}, true, vHealthy},
		{"exactly the minimum of probes", cfg, &winStats{sent: 5, valid: 5}, true, vHealthy},
		// Loss needs two lost probes and the configured share.
		{"2 of 100 lost: below the share", cfg, &winStats{sent: 100, lost: 2, valid: 98}, true, vMixed},
		{"9 of 100 lost: below the share", cfg, &winStats{sent: 100, lost: 9, valid: 91}, true, vMixed},
		{"10 of 100 lost: the share", cfg, &winStats{sent: 100, lost: 10, valid: 90}, true, vDegraded},
		{"1 of 5 lost: the share, but one probe", cfg, &winStats{sent: 5, lost: 1, valid: 4}, true, vMixed},
		{"2 of 5 lost", cfg, &winStats{sent: 5, lost: 2, valid: 3}, true, vDegraded},
		{"all lost", cfg, &winStats{sent: 10, lost: 10}, true, vDegraded},
		{"share of 25%: 2 of 10 lost", quarter, &winStats{sent: 10, lost: 2, valid: 8}, true, vMixed},
		{"share of 25%: 3 of 10 lost", quarter, &winStats{sent: 10, lost: 3, valid: 7}, true, vDegraded},
		// Delay needs half of at least the minimum of valid probes.
		{"half of the probes slow", cfg, &winStats{sent: 10, valid: 10, slow: 5, notFast: 5}, true, vDegraded},
		{"fewer than half slow", cfg, &winStats{sent: 10, valid: 10, slow: 4, notFast: 4}, true, vMixed},
		{"all slow, but fewer valid probes than the minimum", cfg, &winStats{sent: 6, lost: 1, invalid: 1, valid: 4, slow: 4, notFast: 4}, true, vMixed},
		{"the RTT criterion off", noRTT, &winStats{sent: 10, valid: 10, slow: 10}, true, vHealthy},
		// Healthy is strict.
		{"one probe above the healthy RTT", cfg, &winStats{sent: 10, valid: 10, notFast: 1}, true, vMixed},
		{"one lost probe", cfg, &winStats{sent: 10, lost: 1, valid: 9}, true, vMixed},
		{"one send error", cfg, &winStats{sent: 10, valid: 10, sendErr: 1}, true, vMixed},
		{"one rejected RTT", cfg, &winStats{sent: 10, valid: 9, invalid: 1}, true, vMixed},
	} {
		e, err := New(tc.cfg, time.Unix(1_700_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got := e.verdict(tc.w, tc.complete); got != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The runs of consecutive windows: an unknown window breaks every run, so a
// label is never called healthy, or degraded, over a stretch that has a
// window nobody could judge in it.
func TestJudge_Runs(t *testing.T) {
	healthy := winStats{sent: 10, valid: 10}
	degraded := winStats{sent: 10, lost: 10}
	mixed := winStats{sent: 10, lost: 1, valid: 9}
	unknown := winStats{sent: 1, valid: 1}
	type runs struct{ healthy, degraded, definite int }
	for _, tc := range []struct {
		name    string
		windows []winStats
		want    runs
		lastDeg int64
	}{
		{"healthy windows", []winStats{healthy, healthy, healthy}, runs{3, 0, 3}, -1},
		{"degraded windows", []winStats{degraded, degraded}, runs{0, 2, 2}, 1},
		{"unknown after healthy", []winStats{healthy, healthy, unknown}, runs{0, 0, 0}, -1},
		{"unknown after degraded", []winStats{degraded, degraded, unknown}, runs{0, 0, 0}, 1},
		{"healthy, unknown, healthy", []winStats{healthy, healthy, unknown, healthy}, runs{1, 0, 1}, -1},
		{"degraded, unknown, degraded", []winStats{degraded, unknown, degraded}, runs{0, 1, 1}, 2},
		{"mixed after healthy", []winStats{healthy, healthy, mixed}, runs{0, 0, 3}, -1},
		{"mixed after degraded", []winStats{degraded, mixed}, runs{0, 0, 2}, 0},
		{"healthy after degraded", []winStats{degraded, degraded, healthy}, runs{1, 0, 3}, 1},
		{"degraded after healthy", []winStats{healthy, healthy, degraded}, runs{0, 1, 3}, 2},
	} {
		e, err := New(testConfig(), time.Unix(1_700_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		rn := &rnicState{pairs: make(map[[16]byte]*pairState)}
		p := e.newPath(e.newPair(rn, dst1), 0x12345, 0)
		for idx, w := range tc.windows {
			w.idx = int64(idx)
			*p.slotForWrite(int64(idx)) = w
			e.judge(p, int64(idx), true)
		}
		if got := (runs{p.healthyStreak, p.degradedStreak, p.definiteStreak}); got != tc.want || p.lastDegraded != tc.lastDeg {
			t.Errorf("%s: runs %+v, last degraded window %d; want %+v and %d", tc.name, got, p.lastDegraded, tc.want, tc.lastDeg)
		}
	}
}

// Rule 3: when, over all destinations of the RNIC, more paths have scattered
// loss than are healthy, the loss is on something every path shares (the
// host's own link, its ToR), and no flow is advised to steer.
func TestRule3_ScatteredLossOverTheRNIC(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mixed  int // paths to other destinations that lose one probe per window
		advice string
		reason string
	}{
		{"as many scattered as healthy paths", 2, AdviceSteer, ReasonHealthyAlternates},
		{"more scattered than healthy paths", 3, AdviceNone, ReasonNotPathSpecific},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeeder(t, noCandidates())
			// A window is judged five windows after it; a "none" comes
			// after two evidence periods of four windows each.
			f.run(24, func(int64) {
				f.service(dst1, 0x111, 10) // the flow: every probe lost
				f.service(dst1, 0x222, 0)  // two healthy flows to the same destination
				f.service(dst1, 0x333, 0)
				for i := 0; i < tc.mixed; i++ { // other destinations: one probe in ten lost
					d := dst2
					d[13] = byte(i + 1)
					f.service(d, uint32(0x500+i), 1)
				}
			})
			if len(f.advs) == 0 {
				t.Fatal("no advisory")
			}
			if a := f.advs[0]; a.Advice != tc.advice || a.Reason != tc.reason || a.Flow.FlowLabel != 0x111 {
				t.Errorf("advisories: %v; want %s/%s for the flow first", f.outcomes(), tc.advice, tc.reason)
			}
		})
	}
}

// A result that is missing exactly between two windows could belong to
// either: the last probe of the one or the first of the other. Both windows
// are then unknown. Here the missing result is the timeout of a probe on an
// alternate, so judging either window would call that alternate healthy
// over a window in which it lost a probe.
func TestCompleteness_ResultMissingBetweenTwoWindows(t *testing.T) {
	for _, tc := range []struct {
		name string
		// The dropped result is the last one of window 3 or the first one
		// of window 4.
		lastOfWindow3 bool
	}{
		{"the last result of a window", true},
		{"the first result of a window", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeeder(t, noCandidates())
			f.run(16, func(w int64) {
				if w == 4 && !tc.lastOfWindow3 {
					f.skip[f.seq+1] = true
					f.probes(dst1, 0x222, kindService, 1, 1, 0) // lost, and its result is dropped
				}
				f.service(dst1, 0x111, 10)
				f.service(dst1, 0x333, 0)
				f.service(dst1, 0x222, 0)
				if w == 3 && tc.lastOfWindow3 {
					f.skip[f.seq+1] = true
					f.probes(dst1, 0x222, kindService, 1, 1, 0)
				}
			})
			st := f.e.Stats().Devices["mlx5_0"]
			// Window 0 has no window before it; windows 3 and 4 have the
			// gap between them.
			if st.WindowsIncomplete != 3 {
				t.Errorf("%d incomplete windows, want 3 (the first one and the two around the gap)", st.WindowsIncomplete)
			}
			// Without the gap the flow is advised after windows 1 to 3. With
			// it, the next three windows in a row that can be judged are 5
			// to 7.
			if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 7 {
				t.Errorf("advisories: %v; want one steer after window 7", f.outcomes())
			}
		})
	}
}

// The probe counter is 32 bits wide and wraps after months. The engine
// compares sequence numbers modulo 2^32, also when the results of a window
// arrive out of order, as they do: lost probes report half a minute late.
func TestCompleteness_SequenceWrapWithinAWindow(t *testing.T) {
	f := newFeeder(t, noCandidates())
	// Window 2 holds the wrap: its first probes are numbered just below
	// 2^32 and are the lost ones, so they are delivered after the others.
	f.seq = 1<<32 - 1 - 2*30 - 5
	f.run(12, func(int64) {
		f.service(dst1, 0x111, 10)
		f.service(dst1, 0x222, 0)
		f.service(dst1, 0x333, 0)
	})
	if f.seq > 1000 {
		t.Fatalf("the sequence counter did not wrap: %d", f.seq)
	}
	if st := f.e.Stats().Devices["mlx5_0"]; st.WindowsIncomplete != 1 {
		t.Errorf("%d incomplete windows, want only the first one", st.WindowsIncomplete)
	}
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 3 {
		t.Errorf("advisories: %v; want one steer after window 3", f.outcomes())
	}
}

// One window gives at most 128 advisories; the others follow with the next
// window. The sequence numbers start at 1 and increase by one.
func TestAdvisoryBudgetAndSequence(t *testing.T) {
	const destinations = 200
	f := newFeeder(t, noCandidates())
	f.run(14, func(int64) {
		for d := 0; d < destinations; d++ {
			dst := dst2
			dst[12], dst[13] = byte(d>>8), byte(d)
			f.probes(dst, 0x111, kindService, 5, 5, 0)
			f.probes(dst, 0x222, kindService, 5, 0, 20*time.Microsecond)
			f.probes(dst, 0x333, kindService, 5, 0, 20*time.Microsecond)
		}
	})
	if len(f.advs) != destinations {
		t.Fatalf("%d advisories, want one per destination (%d)", len(f.advs), destinations)
	}
	perWindow := map[int64]int{}
	seen := map[string]bool{}
	for i, a := range f.advs {
		perWindow[f.at[i]]++
		if a.Seq != uint64(i+1) {
			t.Fatalf("advisory %d has seq %d, want %d", i, a.Seq, i+1)
		}
		if a.Advice != AdviceSteer || seen[a.Destination.GID] {
			t.Fatalf("advisory %d: %s for %s (seen before: %v)", i, a.Advice, a.Destination.GID, seen[a.Destination.GID])
		}
		seen[a.Destination.GID] = true
	}
	if perWindow[3] != 128 || perWindow[4] != destinations-128 {
		t.Errorf("advisories per window: %v; want 128 after window 3 and %d after window 4", perWindow, destinations-128)
	}
}

// The healthy labels are listed lowest mean RTT first, the lower label
// first among equals, and a flow is offered up to four of them from a
// place in that list that depends on its label, going round.
func TestAlternateOrder(t *testing.T) {
	f := newFeeder(t, noCandidates())
	// Six healthy labels with these mean RTTs, and the degraded flow.
	rtts := map[uint32]time.Duration{
		0x600: 60 * time.Microsecond, 0x100: 10 * time.Microsecond, 0x300: 30 * time.Microsecond,
		0x200: 30 * time.Microsecond, 0x500: 50 * time.Microsecond, 0x400: 40 * time.Microsecond,
	}
	flows := []uint32{0x9001, 0x9002, 0x9003, 0x9004, 0x9005, 0x9006, 0x9007, 0x9008}
	f.run(10, func(int64) {
		for _, label := range flows {
			f.service(dst1, label, 10)
		}
		for _, label := range []uint32{0x600, 0x100, 0x300, 0x200, 0x500, 0x400} {
			f.probes(dst1, label, kindService, 10, 0, rtts[label])
		}
	})
	sorted := []uint32{0x100, 0x200, 0x300, 0x400, 0x500, 0x600} // by RTT, then by label
	if len(f.advs) != len(flows) {
		t.Fatalf("advisories: %v; want one steer per flow", f.outcomes())
	}
	firsts := map[uint32]bool{}
	for _, a := range f.advs {
		if len(a.Alternates) != MaxAlternates {
			t.Fatalf("flow %#x: %d alternates, want %d", a.Flow.FlowLabel, len(a.Alternates), MaxAlternates)
		}
		start := -1
		for i, label := range sorted {
			if label == a.Alternates[0].FlowLabel {
				start = i
			}
		}
		if want := int((a.Flow.FlowLabel * 2654435761) >> 12 % 6); start != want {
			t.Errorf("flow %#x: first alternate %#x is place %d of the list, want place %d", a.Flow.FlowLabel, a.Alternates[0].FlowLabel, start, want)
		}
		for i, alt := range a.Alternates {
			if want := sorted[(start+i)%len(sorted)]; alt.FlowLabel != want {
				t.Errorf("flow %#x: alternate %d is %#x, want %#x (the list in order, going round)", a.Flow.FlowLabel, i, alt.FlowLabel, want)
			}
			if got, want := time.Duration(alt.RTTMeanNs), rtts[alt.FlowLabel]; got != want {
				t.Errorf("alternate %#x: mean RTT %v, want %v", alt.FlowLabel, got, want)
			}
		}
		firsts[a.Alternates[0].FlowLabel] = true
	}
	if len(firsts) < 3 {
		t.Errorf("the %d flows got %d different first alternates, want at least 3", len(flows), len(firsts))
	}
}

// A result names a path only with a local RNIC and a flow label of 20 bits
// that is not zero. A result without a source is ignored, and the bits
// above the label are not part of it.
func TestObserve_WhatNamesAPath(t *testing.T) {
	f := newFeeder(t, noCandidates())
	f.run(10, func(int64) {
		f.service(dst1, 0x111, 10)
		// The same label with bits set above the 20 the flow label has.
		f.probes(dst1, 0x222|0x7<<20, kindService, 5, 0, 20*time.Microsecond)
		f.probes(dst1, 0x222, kindService, 5, 0, 20*time.Microsecond)
		f.service(dst1, 0x333, 0)
		// A result without a source RNIC. It is none of this RNIC's
		// probes, so it has no place in its sequence.
		f.pending = append(f.pending, &probe.ProbeResult{
			SequenceNum: 7, TargetGID: dst2, FlowLabel: 0x444, Success: true,
			PinglistType: probe.PinglistServiceTracing,
			SentAt:       f.start.Add(time.Duration(f.window)*f.cfg.Window + time.Second),
		})
	})
	if n := len(f.e.rnics); n != 1 {
		t.Errorf("%d local RNICs, want 1: a result without a source GID was taken", n)
	}
	if d := f.e.Stats().Devices["mlx5_0"]; d == nil || d.Paths != 3 {
		t.Errorf("paths = %+v, want 3: labels that differ only above bit 19 are one path", d)
	}
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer {
		t.Fatalf("advisories: %v; want one steer", f.outcomes())
	}
	for _, alt := range f.advs[0].Alternates {
		if alt.FlowLabel > flowLabelMask || (alt.FlowLabel == 0x222 && alt.Probes != 30) {
			t.Errorf("alternate %+v: want a 20-bit label, and 30 probes in three windows for 0x222", alt)
		}
	}
}

// A result marked as a candidate probe never starts a path: a candidate's
// path exists from the moment the engine asks for the label. A candidate
// result without a path belongs to a label that was withdrawn and whose
// path was dropped, and of such a label the late results are the timeouts.
func TestCandidateResultCannotStartAPath(t *testing.T) {
	f := newFeeder(t, noCandidates()) // the engine asks for no candidate at all
	f.run(30, func(int64) {
		f.service(dst1, 0x111, 10)
		f.probes(dst1, 0x222, kindCandidate, 10, 0, 20*time.Microsecond)
		f.probes(dst1, 0x333, kindCandidate, 10, 0, 20*time.Microsecond)
	})
	if d := f.e.Stats().Devices["mlx5_0"]; d.Paths != 1 {
		t.Errorf("%d paths, want only the flow's", d.Paths)
	}
	if len(f.advs) == 0 {
		t.Fatal("no advisory")
	}
	for i, a := range f.advs {
		if a.Advice != AdviceNone || a.Reason != ReasonNoAlternateEvidence {
			t.Errorf("advisory %d: %s/%s with alternates %+v; want none/%s", i, a.Advice, a.Reason, a.Alternates, ReasonNoAlternateEvidence)
		}
	}
}

// The two RTT thresholds, at their exact values: a probe at the degraded
// RTT is slow, and a probe at the healthy RTT is still fast.
func TestAccount_RTTThresholds(t *testing.T) {
	cfg := testConfig()
	e, err := New(cfg, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rtt           time.Duration
		slow, notFast uint32
	}{
		{cfg.HealthyRTT - time.Nanosecond, 0, 0},
		{cfg.HealthyRTT, 0, 0},
		{cfg.HealthyRTT + time.Nanosecond, 0, 1},
		{cfg.DegradedRTT - time.Nanosecond, 0, 1},
		{cfg.DegradedRTT, 1, 1},
		{cfg.DegradedRTT + time.Nanosecond, 1, 1},
	} {
		var w winStats
		r := &probe.ProbeResult{Success: true, T1: 1000, T2: 2000, T3: 10_000, T4: 10_500}
		r.T5 = r.T2 + uint64(tc.rtt) + (r.T4 - r.T3)
		r.T6 = r.T5 + 1000
		e.account(&w, r)
		if w.valid != 1 || w.slow != tc.slow || w.notFast != tc.notFast || time.Duration(w.rttSum) != tc.rtt {
			t.Errorf("RTT %v: %+v; want slow %d, not fast %d", tc.rtt, w, tc.slow, tc.notFast)
		}
	}
}

// A label counts only when it has a verdict in each of the evaluated
// windows. A label that was probed in the last of them only is neither an
// alternate nor a sign of scattered loss: nothing is known about it in the
// other windows.
func TestMeasuredNeedsEveryWindow(t *testing.T) {
	f := newFeeder(t, noCandidates())
	f.run(10, func(w int64) {
		f.service(dst1, 0x111, 10)
		f.service(dst1, 0x222, 0)
		f.service(dst1, 0x333, 0)
		// A label that appears in window 2. Its statistics begin with the
		// window after that, so it has a verdict for window 3 only.
		if w == 2 || w == 3 {
			f.service(dst1, 0x444, 0)
		}
	})
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 3 {
		t.Fatalf("advisories: %v; want one steer after window 3", f.outcomes())
	}
	a := f.advs[0]
	if a.Evidence.MeasuredLabels != 2 || a.Evidence.HealthyLabels != 2 || a.Evidence.MixedLabels != 0 || len(a.Alternates) != 2 {
		t.Errorf("evidence %+v with %d alternates; want the two labels that were probed in every window", a.Evidence, len(a.Alternates))
	}
	var w3 *winStats
	for _, rn := range f.e.rnics {
		w3 = rn.pairs[dst1].paths[0x444].slot(3)
	}
	if w3 == nil || w3.sent != 10 {
		t.Fatalf("label 0x444 in window 3: %+v; the test needs it to have a verdict there", w3)
	}
}

// A destination keeps its turn at candidate probing through one window in
// which no flow needs it, for example a window in which the flow has too
// few probes for a verdict. The evidence of the turn stays, the steer comes
// with the next three windows, and the engine does not ask the prober for
// a second set of labels.
func TestTurnSurvivesOneWindowWithoutAVerdict(t *testing.T) {
	f := newFeeder(t, testConfig())
	f.run(20, func(w int64) {
		if w == 8 {
			f.probes(dst1, 0x111, kindService, 2, 2, 0) // too few probes: no verdict
		} else {
			f.service(dst1, 0x111, 10)
		}
		f.candidates(0)
	})
	// The flow is degraded from window 1; the candidates are asked for
	// when that window is judged and count from window 8. Window 8 gives
	// the flow no verdict, so its three degraded windows in a row are 9 to
	// 11, in which the candidates are healthy.
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 11 {
		t.Fatalf("advisories: %v; want one steer after window 11", f.outcomes())
	}
	for _, alt := range f.advs[0].Alternates {
		if alt.Origin != OriginCandidate || alt.Probes != 30 {
			t.Errorf("alternate %+v, want a candidate with 30 probes", alt)
		}
	}
	if f.candSets != 1 {
		t.Errorf("the engine asked for %d candidate sets, want 1: the window without a verdict must not start a new turn", f.candSets)
	}
}

// A second window without a verdict later in the same turn does not end
// the turn either: the windows without a need are counted in a row, and a
// window with a need in between starts the count again.
func TestTurnSurvivesWindowsWithoutAVerdictThatAreApart(t *testing.T) {
	f := newFeeder(t, testConfig())
	f.run(20, func(w int64) {
		if w == 3 || w == 5 {
			f.probes(dst1, 0x111, kindService, 2, 2, 0)
		} else {
			f.service(dst1, 0x111, 10)
		}
		f.candidates(0)
	})
	// The candidates count from window 8; the flow is degraded in 8 to 10.
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 10 {
		t.Fatalf("advisories: %v; want one steer after window 10", f.outcomes())
	}
	if f.candSets != 1 {
		t.Errorf("the engine asked for %d candidate sets, want 1", f.candSets)
	}
}

// When the flow has its answer or is healthy again, the candidate labels go:
// the prober is told to stop, and their paths leave the table once the
// rings have turned over.
func TestCandidatesAreWithdrawnAfterTheEpisode(t *testing.T) {
	f := newFeeder(t, testConfig())
	f.run(80, func(w int64) {
		lost := 0
		if w < 14 {
			lost = 10 // the flow's path fails for the first windows only
		}
		f.service(dst1, 0x111, lost)
		f.candidates(0)
	})
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer {
		t.Fatalf("advisories: %v; want one steer", f.outcomes())
	}
	if len(f.cands) != 0 {
		t.Errorf("the prober still has %d candidate labels", len(f.cands))
	}
	if d := f.e.Stats().Devices["mlx5_0"]; d.Paths != 1 || d.CandidatePaths != 0 {
		t.Errorf("%d paths and %d candidate labels remain, want the flow's path alone", d.Paths, d.CandidatePaths)
	}
}

// "none" comes when two turns of candidates ended without a steer, not
// earlier, and again one cool-down later. A destination that waits for its
// turn waits with it.
func TestNoneComesAfterTwoTurns(t *testing.T) {
	t.Run("one destination that answers nothing", func(t *testing.T) {
		f := newFeeder(t, testConfig())
		f.run(60, func(int64) {
			f.service(dst1, 0x111, 10)
			f.candidates(10)
		})
		// The flow is degraded from window 1. The first turn begins when
		// that window is judged (window 7 is running then), its windows 8
		// to 11 are judged ten windows later, and the second turn's
		// windows end with window 21. The cool-down is 30 windows.
		want := []string{"none/no_healthy_alternate after window 21", "none/no_healthy_alternate after window 51"}
		if got := f.outcomes(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Errorf("advisories: %v; want %v", got, want)
		}
		if a := f.advs[0]; a.Evidence.MeasuredLabels != 4 || a.Evidence.DegradedLabels != 4 || a.Evidence.HealthyLabels != 0 {
			t.Errorf("evidence of the first none: %+v; want the four candidates of the second turn, all degraded", a.Evidence)
		}
	})

	// More destinations than the candidate rate pays for at once: the ones
	// that wait for a turn get no "none" for lack of evidence in between.
	t.Run("more destinations than turns at once", func(t *testing.T) {
		cfg := testConfig()
		cfg.MaxCandidatePaths = 8 // the candidates of two destinations
		f := newFeeder(t, cfg)
		const destinations = 5
		f.run(120, func(int64) {
			for d := 0; d < destinations; d++ {
				dst := dst2
				dst[13] = byte(d + 1)
				f.service(dst, 0x111, 10)
			}
			f.candidates(10)
		})
		seen := map[string]bool{}
		for i, a := range f.advs {
			if a.Advice != AdviceNone || a.Reason != ReasonNoHealthyAlternate {
				t.Errorf("advisory %d for %s: %s/%s after window %d, want none/%s", i, a.Destination.GID, a.Advice, a.Reason, f.at[i], ReasonNoHealthyAlternate)
			}
			seen[a.Destination.GID] = true
		}
		if len(seen) != destinations {
			t.Errorf("%d of %d destinations got an advisory in 120 windows", len(seen), destinations)
		}
	})
}

// A label with the UDP source port of the flow is the flow's own path on a
// fabric that hashes the 5-tuple. It is no alternate, however healthy its
// probes look, and it does not count toward the least number of alternates.
func TestAlternateNeverHasTheFlowsPort(t *testing.T) {
	const flow = 0x111
	twin := uint32(0)
	for l := uint32(1); l <= flowLabelMask; l++ {
		if l != flow && UDPSourcePort(l) == UDPSourcePort(flow) {
			twin = l
			break
		}
	}
	if twin == 0 {
		t.Fatal("no second label with the flow's UDP source port")
	}
	for _, tc := range []struct {
		name   string
		others []uint32 // healthy labels on other ports
		advice string
		reason string
	}{
		{"with two labels on other ports", []uint32{0x222, 0x333}, AdviceSteer, ReasonHealthyAlternates},
		{"with one label on another port", []uint32{0x222}, AdviceNone, ReasonTooFewHealthyAlternates},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeeder(t, noCandidates())
			f.run(24, func(int64) {
				f.service(dst1, flow, 10)
				f.service(dst1, twin, 0)
				for _, l := range tc.others {
					f.service(dst1, l, 0)
				}
			})
			if len(f.advs) == 0 {
				t.Fatal("no advisory")
			}
			a := f.advs[0]
			if a.Advice != tc.advice || a.Reason != tc.reason {
				t.Fatalf("advisories: %v; want %s/%s", f.outcomes(), tc.advice, tc.reason)
			}
			for _, alt := range a.Alternates {
				if alt.FlowLabel == twin || alt.UDPSport == a.Flow.UDPSport {
					t.Errorf("alternate %+v has the flow's UDP source port", alt)
				}
			}
			if _, err := EncodeAdvisory(a); err != nil {
				t.Errorf("the advisory cannot be encoded: %v", err)
			}
		})
	}
}

// The cause of an advisory says what degraded the flow in the evaluated
// windows: loss, delay, or both.
func TestAdvisoryCause(t *testing.T) {
	const slow = 900 * time.Microsecond
	for _, tc := range []struct {
		name string
		fill func(f *feeder)
		want string
	}{
		{"loss", func(f *feeder) { f.service(dst1, 0x111, 10) }, CauseLoss},
		{"delay", func(f *feeder) { f.probes(dst1, 0x111, kindService, 10, 0, slow) }, CauseRTT},
		{"both in one window", func(f *feeder) { f.probes(dst1, 0x111, kindService, 10, 3, slow) }, CauseLossAndRTT},
		{"loss in one window, delay in the others", func(f *feeder) {
			if f.window == 2 {
				f.service(dst1, 0x111, 10)
			} else {
				f.probes(dst1, 0x111, kindService, 10, 0, slow)
			}
		}, CauseLossAndRTT},
	} {
		f := newFeeder(t, noCandidates())
		f.run(10, func(int64) {
			tc.fill(f)
			f.service(dst1, 0x222, 0)
			f.service(dst1, 0x333, 0)
		})
		if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 3 {
			t.Fatalf("%s: advisories: %v; want one steer after window 3", tc.name, f.outcomes())
		}
		if got := f.advs[0].Flow.Cause; got != tc.want {
			t.Errorf("%s: cause %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A label that was degraded is not offered as an alternate within the
// cool-down, also when it was not probed for a while in between: its path,
// and with it the memory of the degraded windows, is kept that long.
func TestDegradedLabelIsRememberedThroughTheCooldown(t *testing.T) {
	f := newFeeder(t, noCandidates())
	fill := func(w int64) {
		// Label 0x999 is degraded in window 2 (window 1 only starts its
		// path), too little for an advisory of its own. Then it is silent
		// for longer than the rings hold, and comes back healthy.
		switch {
		case w == 1 || w == 2:
			f.service(dst1, 0x999, 10)
		case w >= 19:
			f.service(dst1, 0x999, 0)
		}
		// The flow fails when the label is back.
		lost := 0
		if w >= 19 {
			lost = 10
		}
		f.service(dst1, 0x111, lost)
		f.service(dst1, 0x222, 0)
	}
	// 37 windows: the last one that is judged is window 32, the last of
	// the label's cool-down of 30 windows. Two labels are healthy over the
	// flow's degraded windows, but one of them may not be offered yet, and
	// a steer needs two.
	f.run(37, fill)
	if len(f.advs) != 0 {
		t.Fatalf("advisories within the label's cool-down: %v; want none", f.outcomes())
	}
	// With window 33 the cool-down is over and the label is offered.
	f.run(3, fill)
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || f.at[0] != 33 || len(f.advs[0].Alternates) != 2 {
		t.Fatalf("advisories: %v; want one steer with two alternates after window 33", f.outcomes())
	}
}

// The candidate labels of a destination are chosen anew for every episode,
// so a set that fell on bad paths once is not the first choice again.
func TestCandidatesDifferBetweenEpisodes(t *testing.T) {
	f := newFeeder(t, testConfig())
	f.run(120, func(w int64) {
		lost := 0
		if w < 12 || (w >= 70 && w < 82) { // two episodes, far apart
			lost = 10
		}
		f.service(dst1, 0x111, lost)
		f.candidates(0)
	})
	if len(f.candHistory) != 2 {
		t.Fatalf("the engine asked for %d candidate sets (%v), want one per episode", len(f.candHistory), f.candHistory)
	}
	first := map[uint32]bool{}
	for _, l := range f.candHistory[0] {
		first[l] = true
	}
	same := 0
	for _, l := range f.candHistory[1] {
		if first[l] {
			same++
		}
	}
	if same == len(f.candHistory[1]) {
		t.Errorf("both episodes got the candidates %v", f.candHistory[0])
	}
}

// New candidate labels are never zero, never above 20 bits, and never on a
// UDP source port that a tracked label of the destination or another new
// candidate has: such a label would be a path the agent measures already,
// or no path at all.
func TestChooseCandidates(t *testing.T) {
	cfg := testConfig() // four candidate labels
	e, err := New(cfg, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	rn := &rnicState{pairs: make(map[[16]byte]*pairState)}
	pair := e.newPair(rn, dst1)
	e.newPath(pair, 0x111, 0)          // the flow
	e.newPath(pair, 0x222, 0)          // a label kept from the last turn
	pair.keep = []uint32{0x222, 0x999} // 0x999 has no path any more

	samePort := func(as uint32) uint32 {
		for l := uint32(1); l <= flowLabelMask; l++ {
			if l != as && UDPSourcePort(l) == UDPSourcePort(as) {
				return l
			}
		}
		t.Fatalf("no second label with the port of %#x", as)
		return 0
	}
	script := []uint32{
		0,                 // names no path
		1 << 20,           // zero in the 20 bits of a label
		samePort(0x111),   // the flow's port
		samePort(0x222),   // the kept label's port
		0x12345 | 0xA<<20, // taken, as 0x12345
		samePort(0x12345), // the port of the label just taken
		0x12345,           // the label just taken
		0x23456,
		0x34567,
		0x45678, // one more than needed
	}
	i := 0
	got := e.chooseCandidates(pair, func() uint32 {
		v := script[i%len(script)]
		i++
		return v
	})
	want := []uint32{0x222, 0x12345, 0x23456, 0x34567}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("candidates %#x, want %#x", got, want)
	}

	// A source that yields nothing usable ends after a bounded number of
	// tries with the kept label alone.
	tries := 0
	got = e.chooseCandidates(pair, func() uint32 { tries++; return 0 })
	if len(got) != 1 || got[0] != 0x222 || tries == 0 || tries > 64*cfg.CandidateLabels {
		t.Errorf("candidates %#x after %d tries, want the kept label after at most %d tries", got, tries, 64*cfg.CandidateLabels)
	}

	// The engine's own source: over many turns, every label is usable.
	for idx := int64(0); idx < 500; idx++ {
		ports := map[uint16]bool{UDPSourcePort(0x111): true}
		for _, l := range e.pickCandidates(rn, pair, idx) {
			if l == 0 || l > flowLabelMask || (l != 0x222 && ports[UDPSourcePort(l)]) {
				t.Fatalf("window %d: candidate %#x is zero, too wide or on a port in use", idx, l)
			}
			ports[UDPSourcePort(l)] = true
		}
	}
}

// The settle time is rounded up to whole windows: a window is not judged
// before every result of it can have arrived.
func TestSettleIsRoundedUpToWindows(t *testing.T) {
	for _, tc := range []struct {
		window, settle time.Duration
		windows, ring  int64
	}{
		{10 * time.Second, 45 * time.Second, 5, 10},
		{10 * time.Second, 40 * time.Second, 4, 9},
		{10 * time.Second, 41 * time.Second, 5, 10},
		{30 * time.Second, 45 * time.Second, 2, 7},
	} {
		cfg := testConfig()
		cfg.Window, cfg.Settle = tc.window, tc.settle
		e, err := New(cfg, time.Unix(1_700_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		if e.settleWindows != tc.windows || e.ringLen != tc.ring {
			t.Errorf("window %v, settle %v: %d settle windows and a ring of %d, want %d and %d",
				tc.window, tc.settle, e.settleWindows, e.ringLen, tc.windows, tc.ring)
		}
	}
}

// The path table holds at most MaxPaths paths, and no destination is
// remembered beyond it: a flood of flows to new destinations must not grow
// the engine.
func TestPathTableIsBounded(t *testing.T) {
	cfg := noCandidates()
	cfg.MaxPaths = 16
	f := newFeeder(t, cfg)
	f.run(3, func(int64) {
		for d := 0; d < 16; d++ { // these fill the table
			dst := dst2
			dst[13] = byte(d + 1)
			f.probes(dst, 0x111, kindService, 5, 0, 20*time.Microsecond)
		}
		for d := 0; d < 500; d++ { // new destinations
			dst := dst2
			dst[11], dst[12], dst[13] = 9, byte(d>>8), byte(d)
			f.probes(dst, 0x222, kindService, 1, 0, 20*time.Microsecond)
		}
		for l := uint32(0); l < 40; l++ { // new labels toward a tracked destination
			dst := dst2
			dst[13] = 1
			f.probes(dst, 0x300+l, kindService, 1, 0, 20*time.Microsecond)
		}
	})
	if f.e.nPaths != 16 {
		t.Errorf("%d paths, want the bound of 16", f.e.nPaths)
	}
	for _, rn := range f.e.rnics {
		if len(rn.pairs) != 16 {
			t.Errorf("%d destinations remembered, want the 16 that have a path", len(rn.pairs))
		}
	}
	if d := f.e.Stats().Devices["mlx5_0"]; d.ResultsUntracked != 3*540 {
		t.Errorf("%d results counted as untracked, want %d", d.ResultsUntracked, 3*540)
	}
}

// The identity of a destination follows the service probe that was sent
// last, not the result that arrived last. After the destination's agent
// restarted, the timeouts of the probes to its old responder arrive after
// the answers of the new one, and they must not bring the old queue pair
// number back to the candidates.
func TestIdentityFollowsTheProbeSentLast(t *testing.T) {
	e, err := New(testConfig(), time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_700_000_000, 0)
	result := func(seq uint64, at time.Duration, qpn uint32, host string, ok bool) *probe.ProbeResult {
		r := &probe.ProbeResult{
			SequenceNum: seq, SourceGID: srcA, TargetGID: dst1, TargetQPN: qpn, FlowLabel: 0x111, TargetHostname: host,
			SourceRdmaDevice: "mlx5_0", PinglistType: probe.PinglistServiceTracing, SentAt: start.Add(at), Success: ok,
		}
		if !ok {
			r.FailureReason = probe.FailureTimeout
		}
		return r
	}
	e.Observe(result(1, 1*time.Second, 100, "old", true)) // creates the path
	e.Advance(start.Add(10 * time.Second))
	// Window 1: a probe to the old responder at 11 s, lost; a probe to
	// the new one at 12 s, answered at once. The timeout arrives later.
	e.Observe(result(3, 12*time.Second, 200, "new", true))
	e.Observe(result(2, 11*time.Second, 100, "old", false))
	pair := e.rnics[srcA].pairs[dst1]
	if pair.qpn != 200 || pair.hostname != "new" {
		t.Errorf("destination: queue pair %d, host %q; want 200 and \"new\", from the probe that was sent last", pair.qpn, pair.hostname)
	}
}

// While its candidates are being probed, a destination is resolved again
// and its responder has another queue pair number. The engine hands the
// prober the candidates again, with the new number.
func TestCandidatesFollowANewResponder(t *testing.T) {
	f := newFeeder(t, testConfig())
	var before, after []Candidate
	f.run(12, func(w int64) {
		if w >= 9 {
			f.qpn = 5000 // the flow's target was resolved again
		}
		switch w {
		case 8:
			before = f.cands
		case 11:
			after = f.cands
		}
		f.service(dst1, 0x111, 10)
		f.candidates(10)
	})
	if len(before) != 4 || len(after) != 4 {
		t.Fatalf("%d candidates in window 8 and %d in window 11, want 4 and 4", len(before), len(after))
	}
	for i := range before {
		if before[i].TargetQPN != 4242 || after[i].TargetQPN != 5000 || before[i].FlowLabel != after[i].FlowLabel {
			t.Errorf("candidate %d: label %#x to queue pair %d, then label %#x to queue pair %d; want the same label, to 4242 and then to 5000",
				i, before[i].FlowLabel, before[i].TargetQPN, after[i].FlowLabel, after[i].TargetQPN)
		}
	}
}

// The prober probes the labels of a turn for N + 1 full windows and then
// gets them taken away, while the turn waits for its late results. That is
// what frees the candidate rate for the next destination.
func TestProbingStopsBeforeTheTurnEnds(t *testing.T) {
	f := newFeeder(t, testConfig())
	var probed []int64
	f.run(30, func(w int64) {
		f.service(dst1, 0x111, 10)
		f.candidates(10)
		if len(f.cands) > 0 {
			probed = append(probed, w)
		}
	})
	// The flow is degraded from window 1, which is judged while window 7
	// runs. A turn is five windows of probing (7 holds few probes and does
	// not count); the next begins ten windows after it.
	want := []int64{7, 8, 9, 10, 11, 17, 18, 19, 20, 21, 27, 28, 29}
	if fmt.Sprint(probed) != fmt.Sprint(want) {
		t.Errorf("windows with candidate probes: %v, want %v", probed, want)
	}
}

// A turn that ends without a steer hands the labels it found healthy on to
// the next, so that healthy alternates add up. Here every turn has exactly
// one healthy new label: with the label of the first turn kept, the second
// turn has the two a steer needs.
func TestHealthyCandidatesAreKeptForTheNextTurn(t *testing.T) {
	f := newFeeder(t, testConfig())
	good := map[uint32]bool{}
	seen := map[uint32]bool{}
	f.run(40, func(int64) {
		f.service(dst1, 0x111, 10)
		fresh := true
		for _, c := range f.cands {
			if !seen[c.FlowLabel] {
				seen[c.FlowLabel] = true
				if fresh {
					good[c.FlowLabel] = true // the first new label of a set is on a good path
				}
				fresh = false
			}
			lost := 10
			if good[c.FlowLabel] {
				lost = 0
			}
			f.probesTo(c.TargetQPN, c.TargetGID, c.FlowLabel, kindCandidate, 10, lost, 20*time.Microsecond)
		}
	})
	if len(f.candHistory) < 2 {
		t.Fatalf("candidate sets: %#x; want a second turn", f.candHistory)
	}
	kept := f.candHistory[0][0]
	if f.candHistory[1][0] != kept {
		t.Errorf("the second turn %#x does not begin with %#x, the healthy label of the first", f.candHistory[1], kept)
	}
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer || len(f.advs[0].Alternates) != 2 {
		t.Fatalf("advisories: %v; want one steer with two alternates", f.outcomes())
	}
	found := false
	for _, alt := range f.advs[0].Alternates {
		found = found || alt.FlowLabel == kept
	}
	if !found {
		t.Errorf("the steer's alternates %+v lack %#x, the label kept from the first turn", f.advs[0].Alternates, kept)
	}
}

// A steer ends the flow's round of evidence. With a cool-down that is not
// longer than a window (the configuration allows a window of up to 300 s
// and a cool-down from 60 s), the flow is decided again in the next window;
// when it cannot be steered then, its "none" comes after a new round, not
// with the count of the round that ended in the steer.
func TestSteerEndsTheRoundOfEvidence(t *testing.T) {
	cfg := noCandidates()
	cfg.Cooldown = cfg.Window
	f := newFeeder(t, cfg)
	f.run(24, func(w int64) { // the last window that is judged is window 18
		lost := 0
		if w >= 1 {
			lost = 10
		}
		f.service(dst1, 0x111, lost)
		if w <= 3 {
			// Two other flows of the application, which end after the
			// windows that justify the steer.
			f.service(dst1, 0x222, 0)
			f.service(dst1, 0x333, 0)
		}
	})
	// The flow is degraded in windows 1 to 3, which are judged while window
	// 9 runs: the steer. Window 4 is judged while window 10 runs, without
	// alternates; twice N + 1 windows later, window 18 is the first one
	// after which the "none" is due.
	want := []string{"steer/healthy_alternates after window 3", "none/no_alternate_evidence after window 18"}
	if got := f.outcomes(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("advisories: %v; want %v", got, want)
	}
}

// A destination whose probes keep going to two responder queue pairs has no
// verdict, and after five minutes the engine counts it, so that the service
// can say so. Here service tracing has a queue pair that does not answer,
// and the pinglist has the one that does.
func TestDestinationWithoutAVerdictIsCounted(t *testing.T) {
	f := newFeeder(t, noCandidates())
	agree := false
	fill := func(int64) {
		f.service(dst2, 0x222, 0) // another destination is judged as usual
		if agree {
			f.probesTo(200, dst1, 0x111, kindService, 10, 0, 20*time.Microsecond)
		} else {
			f.probesTo(100, dst1, 0x111, kindService, 10, 10, 20*time.Microsecond)
		}
		f.probesTo(200, dst1, 0x777, kindPinglist, 10, 0, 20*time.Microsecond)
	}
	unjudged := func() int { return f.e.Stats().Devices["mlx5_0"].DestinationsUnjudged }

	// Window 0 is incomplete (it has no window before it). 35 windows
	// judge the windows up to 29: one less than the 30 of five minutes.
	f.run(35, fill)
	if n := unjudged(); n != 0 {
		t.Fatalf("%d destinations counted as unjudged after 29 windows without a verdict, want none before five minutes", n)
	}
	f.run(1, fill)
	if n := unjudged(); n != 1 {
		t.Fatalf("%d destinations counted as unjudged after five minutes without a verdict, want 1", n)
	}
	if len(f.advs) != 0 {
		t.Errorf("advisories for a destination without a verdict: %v", f.outcomes())
	}
	// Service tracing gets the queue pair that answers: the next window
	// that is judged has a verdict, and the count ends.
	agree = true
	f.run(7, fill)
	if n := unjudged(); n != 0 {
		t.Errorf("%d destinations counted as unjudged after their probes agreed again", n)
	}
}

// What keeps a path in the table, and what drops it. The table is the
// engine's memory bound, so every rule here has a test that fails when the
// rule keeps more or less than it says.

// The turns of a destination that cannot be steered replace their labels.
// The labels of a turn that ended leave the table when the rings have
// turned over, although a flow of the destination still awaits a decision:
// keeping them for that long once filled the table (four labels per turn).
func TestOldTurnsLeaveThePathTable(t *testing.T) {
	f := newFeeder(t, testConfig())
	most := 0
	f.run(600, func(int64) { // 100 minutes: 256 labels piled up in that time
		f.service(dst1, 0x111, 10)
		f.candidates(10)
		most = max(most, f.e.nPaths)
	})
	// The flow, the running turn's labels, and the labels of the turn
	// before it, whose results the rings still hold.
	if most > 1+2*4 {
		t.Errorf("%d paths tracked at most, want the flow and the labels of two turns", most)
	}
	if f.candSets < 58 {
		t.Errorf("%d candidate sets in 600 windows, want a turn every 10 windows for the whole time", f.candSets)
	}
	if len(f.advs) < 19 {
		t.Errorf("%d advisories in 600 windows, want one per cool-down of 30 windows", len(f.advs))
	}
	for i, a := range f.advs {
		if a.Advice != AdviceNone || a.Reason != ReasonNoHealthyAlternate {
			t.Fatalf("advisory %d after window %d: %s/%s, want none/%s for the whole time", i, f.at[i], a.Advice, a.Reason, ReasonNoHealthyAlternate)
		}
	}
}

// A label that only cluster-monitoring probes use is tracked while a flow of
// its destination awaits a decision and the probes go on: without a break,
// so that its verdicts add up. It is dropped when the probes stop, and when
// no flow awaits a decision any more, although the probes go on.
func TestClusterMonitoringLabelIsTrackedWhileAFlowAwaitsADecision(t *testing.T) {
	cfg := noCandidates()
	cfg.MinHealthyAlternates = 3 // the labels below never justify a steer
	f := newFeeder(t, cfg)
	const flow, steady, rotated = 0x111, 0x777, 0x888
	fill := func(w int64) {
		lost := 0
		if w >= 1 && w < 60 {
			lost = 10
		}
		f.service(dst1, flow, lost)
		f.probes(dst1, steady, kindPinglist, 10, 0, 20*time.Microsecond)
		if w < 20 {
			// The pinglist names another label for a while.
			f.probes(dst1, rotated, kindPinglist, 10, 0, 20*time.Microsecond)
		}
	}
	pair := func() *pairState { return f.e.rnics[srcA].pairs[dst1] }

	f.run(19, fill)
	first := pair().paths[steady]
	if first == nil || pair().paths[rotated] == nil {
		t.Fatalf("after 19 windows: paths %v; want both pinglist labels tracked", labelsOf(pair()))
	}
	f.run(41, fill) // up to window 59: the flow awaits its decision for 59 windows
	p := pair().paths[steady]
	if p != first {
		t.Fatalf("the path of the steady label was dropped and made again while a flow awaited a decision")
	}
	if p.healthyStreak < 40 {
		t.Errorf("the steady label has %d healthy windows in a row, want every window since it was tracked", p.healthyStreak)
	}
	if pair().paths[rotated] != nil {
		t.Errorf("the label the pinglist left 40 windows ago is still tracked")
	}

	// The flow is healthy from window 60. That window is judged while
	// window 65 runs; the rings have turned over ten windows later.
	f.run(14, fill)
	if pair().paths[steady] == nil {
		t.Fatalf("the steady label was dropped before the rings had turned over")
	}
	f.run(6, fill)
	if got := labelsOf(pair()); len(got) != 1 || got[0] != flow {
		t.Errorf("20 windows after the flow recovered: paths %#x; want the flow alone, although the pinglist still probes label %#x", got, steady)
	}
}

// Paths that nothing probes are remembered for what the engine knows about
// them, at most 32 per destination: the ones that were degraded last.
func TestMemoryOfADestinationIsBounded(t *testing.T) {
	f := newFeeder(t, noCandidates())
	const flows = 60
	fill := func(w int64) {
		f.service(dst1, 0x111, 0) // a flow that stays
		for l := uint32(0); l < flows; l++ {
			// Sixty flows fail and their application leaves: the first
			// thirty after window 3, the others after window 5.
			if w >= 1 && (w <= 3 || (w <= 5 && l >= flows/2)) {
				f.service(dst1, 0x200+l, 10)
			}
		}
	}
	// Window 5 is judged while window 10 runs, and the rings hold ten
	// windows: after window 22 the sixty paths are kept as memory alone.
	f.run(22, fill)
	pair := f.e.rnics[srcA].pairs[dst1]
	if n := len(pair.paths); n != 1+maxRememberedPerDestination {
		t.Fatalf("%d paths after the flows left, want the flow that stays and %d remembered", n, maxRememberedPerDestination)
	}
	for l := uint32(0); l < flows; l++ {
		// The thirty that were degraded last, and of the others the two
		// with the lowest labels.
		want := l >= flows/2 || l < 2
		if got := pair.paths[0x200+l] != nil; got != want {
			t.Errorf("label %#x remembered: %v, want %v", 0x200+l, got, want)
		}
	}
	// The memory ends with the cool-down of 30 windows.
	f.run(30, fill)
	if n := len(pair.paths); n != 1 {
		t.Errorf("%d paths after the cool-down, want the flow that stays alone", n)
	}
}

// A candidate label is not remembered for having been degraded, but a label
// that a flow moved to is a flow's label from then on: when its path fails
// and the flow leaves, the engine remembers it for the cool-down like any
// other, also after the cool-down of the steer that named it.
func TestCandidateLabelAFlowMovedToIsRemembered(t *testing.T) {
	f := newFeeder(t, testConfig())
	var moved uint32 // the alternate the application moved to
	var since int64  // the first window of the flow on it
	fill := func(w int64) {
		f.service(dst1, 0x222, 0) // a flow that stays
		switch {
		case moved == 0:
			lost := 0
			if w >= 1 {
				lost = 10
			}
			f.service(dst1, 0x111, lost)
		case w < since+12:
			f.service(dst1, moved, 10) // the new path fails too; then the flow leaves
		}
		f.candidates(0)
	}
	for len(f.advs) == 0 && f.window < 40 {
		f.run(1, fill)
	}
	if len(f.advs) != 1 || f.advs[0].Advice != AdviceSteer {
		t.Fatalf("advisories: %v; want one steer", f.outcomes())
	}
	for _, alt := range f.advs[0].Alternates {
		if alt.Origin == OriginCandidate {
			moved = alt.FlowLabel
			break
		}
	}
	if moved == 0 {
		t.Fatalf("the steer names no candidate label: %+v", f.advs[0].Alternates)
	}
	since = f.window
	pair := f.e.rnics[srcA].pairs[dst1]

	// 36 windows later the cool-down of the steer (30 windows) is over and
	// the label has been silent for longer than the rings hold. Its last
	// degraded window, since+11, is 20 judged windows back.
	f.run(36, fill)
	if pair.paths[moved] == nil {
		t.Fatalf("label %#x, degraded while a flow used it, is forgotten within the cool-down", moved)
	}
	// 30 windows after its last degraded window was judged, it is dropped.
	f.run(12, fill)
	if got := labelsOf(pair); len(got) != 1 || got[0] != 0x222 {
		t.Errorf("after the cool-down: paths %#x; want the flow that stays alone", got)
	}
	if len(f.advs) != 1 {
		t.Errorf("advisories: %v; want the one steer (the label the flow moved to is in its cool-down)", f.outcomes())
	}
}

// A destination at its bound of labels gets no candidates, and its "none"
// says so. Here 253 flows carry too little traffic to be judged.
func TestNoneNamesTheBoundOfTheDestination(t *testing.T) {
	f := newFeeder(t, testConfig())
	f.run(40, func(int64) {
		f.service(dst1, 0x111, 10)
		for l := uint32(0); l < maxPathsPerDestination-3; l++ {
			f.probes(dst1, 0x1000+l, kindService, 1, 0, 20*time.Microsecond)
		}
	})
	if f.candSets != 0 {
		t.Errorf("%d candidate sets for a destination without room for them", f.candSets)
	}
	if len(f.advs) == 0 {
		t.Fatal("no advisory in 40 windows")
	}
	for i, a := range f.advs {
		if a.Advice != AdviceNone || a.Reason != ReasonPathTableFull {
			t.Errorf("advisory %d: %s/%s, want none/%s", i, a.Advice, a.Reason, ReasonPathTableFull)
		}
	}
}

// The reason of a "none" when the path table has no room for the candidate
// labels of the destination. Without candidates, what the flows' own labels
// show is no diagnosis: two flows on one failed ECMP member look like "no
// healthy alternate", which reads as a fault of the destination, and a flow
// next to one healthy flow looks like "too few healthy alternates". The
// reason is the full table in both cases. With room the same evidence keeps
// the reason it has, and with room and candidate probing the flow gets its
// steer. A steer that the flows' own labels justify is given without room
// as well, and scattered loss stays the reason, because no candidate would
// lift it.
func TestReasonWithoutRoomForCandidates(t *testing.T) {
	const bad = 10 // every probe of the window lost
	const (
		steer      = AdviceSteer + "/" + ReasonHealthyAlternates
		tableFull  = AdviceNone + "/" + ReasonPathTableFull
		noEvidence = AdviceNone + "/" + ReasonNoAlternateEvidence
		noHealthy  = AdviceNone + "/" + ReasonNoHealthyAlternate
		tooFew     = AdviceNone + "/" + ReasonTooFewHealthyAlternates
		scattered  = AdviceNone + "/" + ReasonNotPathSpecific
	)
	type flow struct {
		label uint32
		lost  int
	}
	tests := []struct {
		name  string
		flows []flow // toward the destination; the first is the degraded one
		// The first advisory of the first flow: with a full table; with
		// room but without candidate probing (the same evidence); with room
		// and candidate labels that are healthy.
		full, room, probing string
	}{
		{"the only flow", []flow{{0x111, bad}}, tableFull, noEvidence, steer},
		{"two flows on the failed path", []flow{{0x111, bad}, {0x112, bad}}, tableFull, noHealthy, steer},
		{"one flow on the failed path, one healthy", []flow{{0x111, bad}, {0x222, 0}}, tableFull, tooFew, steer},
		{"one flow on the failed path, two healthy", []flow{{0x111, bad}, {0x222, 0}, {0x333, 0}}, steer, steer, steer},
		{"one flow on the failed path, one with scattered loss", []flow{{0x111, bad}, {0x222, 1}}, scattered, scattered, scattered},
	}
	for _, tc := range tests {
		for _, mode := range []string{"table full", "room, no candidate probing", "room and candidate probing"} {
			cfg, want, candidates := testConfig(), tc.full, false
			switch mode {
			case "table full":
				cfg.MaxPaths = 16
			case "room, no candidate probing":
				cfg, want = noCandidates(), tc.room
			default:
				want, candidates = tc.probing, true
			}
			t.Run(tc.name+": "+mode, func(t *testing.T) {
				f := newFeeder(t, cfg)
				// 30 windows: a "none" after two turns of candidates comes
				// with window 21, which is judged while window 27 runs.
				f.run(30, func(w int64) {
					for _, fl := range tc.flows {
						lost := fl.lost
						if w < 1 {
							lost = 0
						}
						f.service(dst1, fl.label, lost)
					}
					// Healthy flows to other destinations: with the flows
					// above, the 16 paths that fill the smallest table.
					for d := len(tc.flows); d < 16; d++ {
						other := dst2
						other[13] = byte(d)
						f.service(other, 0x111, 0)
					}
					f.candidates(0)
				})
				if (f.candSets > 0) != candidates {
					t.Errorf("%d candidate sets requested; want some: %v", f.candSets, candidates)
				}
				got := ""
				for _, a := range f.advs {
					if a.Flow.FlowLabel == tc.flows[0].label && got == "" {
						got = a.Advice + "/" + a.Reason
					}
				}
				if got != want {
					t.Errorf("first advisory of the flow: %q, want %q (all: %v)", got, want, f.outcomes())
				}
			})
		}
	}
}

// The candidates of a destination need room for the whole set, in the table
// and under the destination's bound of labels. A set that fits exactly is
// admitted.
func TestRoomForCandidatesAtTheBorder(t *testing.T) {
	tests := []struct {
		name     string
		maxPaths int
		others   int // healthy flows to other destinations
		sameDst  int // flows to the same destination with too few probes to be judged
		want     bool
	}{
		{"the set fills the table exactly", 16, 11, 0, true}, // 1 + 11 + 4 = 16
		{"one path too many in the table", 16, 12, 0, false},
		{"the set fills the destination's bound exactly", 4096, 0, maxPathsPerDestination - 5, true}, // 1 + 251 + 4 = 256
		{"one label too many toward the destination", 4096, 0, maxPathsPerDestination - 4, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.MaxPaths = tc.maxPaths
			f := newFeeder(t, cfg)
			f.run(22, func(int64) { // the last window that is judged is window 16
				f.service(dst1, 0x111, 10)
				for d := 0; d < tc.others; d++ {
					other := dst2
					other[13] = byte(d + 1)
					f.service(other, 0x111, 0)
				}
				for l := 0; l < tc.sameDst; l++ {
					f.probes(dst1, uint32(0x1000+l), kindService, 1, 0, 20*time.Microsecond)
				}
				f.candidates(0)
			})
			want := AdviceNone + "/" + ReasonPathTableFull
			if tc.want {
				want = AdviceSteer + "/" + ReasonHealthyAlternates
			}
			if (f.candSets > 0) != tc.want || len(f.advs) != 1 || f.advs[0].Advice+"/"+f.advs[0].Reason != want {
				t.Errorf("%d candidate sets, advisories %v; want candidates: %v, and one %s", f.candSets, f.outcomes(), tc.want, want)
			}
		})
	}
}

// A path stays for as many windows as the rings hold after its last probe:
// ten at these settings. A flow that pauses for less (its queue pair is
// closed and opened again with the same label) keeps its path, so its first
// window after the pause counts, and it is an alternate in the three
// windows that justify the steer. After a longer pause the label is a new
// path, whose statistics begin with the window after its first probe, and
// the steer comes one window later.
//
// The flow's last probe before the pause is in window 5. Window 15 is the
// first one after which the path is dropped, and it is judged when window 21
// begins. So the path is still there for a probe in window 20 and gone for
// one in window 21.
func TestPathOfAFlowSurvivesAPause(t *testing.T) {
	for _, tc := range []struct {
		name string
		back int64 // the window in which the paused flow is back and the other fails
		want int64 // the window after which the steer comes
	}{
		{"back in the last window before the path is dropped", 20, 22},
		{"back one window later", 21, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFeeder(t, noCandidates())
			f.run(int(tc.back)+10, func(w int64) {
				lost := 0
				if w >= tc.back {
					lost = 10
				}
				f.service(dst1, 0x111, lost)
				if w <= 5 || w >= tc.back {
					f.service(dst1, 0x222, 0)
				}
				f.service(dst1, 0x333, 0)
			})
			want := fmt.Sprintf("steer/healthy_alternates after window %d", tc.want)
			if got := f.outcomes(); len(got) != 1 || got[0] != want || len(f.advs[0].Alternates) != 2 {
				t.Errorf("advisories: %v; want one, %q, with the flow that paused as one of two alternates", got, want)
			}
		})
	}
}

// Whether a destination has room for candidates is decided for every
// destination that waits for a turn, also for one that the probe budget
// does not reach in this window: its "none" is not held back until the
// budget would have reached it.
func TestRoomIsDecidedForEveryWaitingDestination(t *testing.T) {
	cfg := testConfig()
	cfg.MaxCandidatePaths = 4 // the candidates of one destination
	f := newFeeder(t, cfg)
	const ahead = 5 // destinations with room; the turns go to them first
	full := dst2
	full[13] = ahead + 1
	// 24 windows: the last one that is judged is window 18. The budget
	// pays for one turn at a time, a turn's probes last five windows, and
	// the first destination's "none" would come with window 21 at the
	// earliest. So the budget reaches the destination without room only
	// after the fifth turn has begun, while window 27 runs.
	f.run(24, func(int64) {
		for d := 1; d <= ahead; d++ {
			dst := dst2
			dst[13] = byte(d)
			f.service(dst, 0x111, 10)
		}
		f.service(full, 0x111, 10)
		for l := uint32(0); l < maxPathsPerDestination-3; l++ {
			f.probes(full, 0x1000+l, kindService, 1, 0, 20*time.Microsecond)
		}
		f.candidates(10)
	})
	// The flows are degraded from window 1, found so while window 7 runs,
	// and a destination without candidates waits twice N + 1 windows.
	if got := f.outcomes(); len(got) != 1 || got[0] != "none/path_table_full after window 15" || f.advs[0].Destination.GID != probe.FormatGID(full) {
		t.Errorf("advisories: %v; want one, for the destination without room, after window 15", got)
	}
}

// The count of turns belongs to one episode. A flow that recovers and
// fails again gets its "none" after two turns again, not after one.
func TestTurnCountEndsWithTheEpisode(t *testing.T) {
	f := newFeeder(t, testConfig())
	const second = 100
	f.run(second+40, func(w int64) {
		lost := 0
		if (w >= 1 && w < 30) || w >= second {
			lost = 10
		}
		f.service(dst1, 0x111, lost)
		f.candidates(10)
	})
	// See TestNoneComesAfterTwoTurns: 20 windows after the first degraded one.
	want := []string{"none/no_healthy_alternate after window 21", fmt.Sprintf("none/no_healthy_alternate after window %d", second+20)}
	if got := f.outcomes(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("advisories: %v; want %v", got, want)
	}
}

func labelsOf(pair *pairState) []uint32 {
	if pair == nil {
		return nil
	}
	out := make([]uint32, 0, len(pair.paths))
	for _, p := range pair.sortedPaths() {
		out = append(out, p.label)
	}
	return out
}
