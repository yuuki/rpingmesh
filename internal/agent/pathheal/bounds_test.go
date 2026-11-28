package pathheal_test

// The bounds of the engine: how many paths it tracks, what one Advance costs
// at the bound, and that it asks for no probe whose result it could not
// record.

import (
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
	"github.com/yuuki/rpingmesh/internal/probe"
)

// feedService hands the engine the result of one service-tracing probe.
func feedService(eng *pathheal.Engine, seq *uint64, sentAt time.Time, dst [16]byte, label uint32, lost bool) {
	*seq++
	r := &probe.ProbeResult{
		SequenceNum: *seq, SourceGID: gid(1), TargetGID: dst, TargetQPN: 100, FlowLabel: label,
		SourceRdmaDevice: "mlx5_0", SourceTorID: "tor-a", TargetTorID: "tor-b",
		PinglistType: probe.PinglistServiceTracing, SentAt: sentAt,
	}
	if lost {
		r.FailureReason = probe.FailureTimeout
	} else {
		r.Success = true
		r.T1, r.T2, r.T3, r.T4 = 1_000_000_000, 1_000_001_000, 5_000_000_000, 5_000_002_000
		r.T5 = r.T2 + 22_000
		r.T6 = r.T5 + 3_000
	}
	eng.Observe(r)
}

// The engine tracks at most 256 flow labels toward one destination, so what
// a window costs for one destination is bounded whatever max_paths is. The
// first version compared every flow of a destination with every label of it
// in each window: with 4096 flows on one destination one Advance took 2.3 s,
// with 8192 flows 9.6 s. The time limit here is far above what the engine
// needs (a few milliseconds for one destination, some tens for 8192 of them
// on a loaded four-core machine) and far below that.
func TestAdvanceCostAtThePathBound(t *testing.T) {
	const perDestination = 256
	for _, tc := range []struct {
		name      string
		oneDst    bool
		wantPaths int
	}{
		{"every flow to one destination", true, perDestination},
		{"one flow per destination", false, 8192},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultEngineConfig()
			cfg.MaxPaths = 8192
			start := time.Now()
			eng, err := pathheal.New(cfg, start)
			if err != nil {
				t.Fatal(err)
			}
			const nFlows = 8192 + 500 // 500 flows beyond the bound
			var seq uint64
			var worst time.Duration
			candidates := 0
			// Every flow loses every probe, the worst case for the decision.
			for w := 0; w < 12; w++ {
				for k := 0; k < 5; k++ {
					at := start.Add(time.Duration(w)*cfg.Window + time.Duration(k)*2*time.Second)
					for f := 0; f < nFlows; f++ {
						dst := gid(20)
						if !tc.oneDst {
							dst[12], dst[13], dst[14], dst[15] = 1, byte(f>>16), byte(f>>8), byte(f)
						}
						feedService(eng, &seq, at, dst, uint32(1+f), true)
					}
				}
				for s := 1; s <= 10; s++ {
					t0 := time.Now()
					out := eng.Advance(start.Add(time.Duration(w)*cfg.Window + time.Duration(s)*time.Second))
					worst = max(worst, time.Since(t0))
					for _, c := range out.Candidates {
						candidates += len(c)
					}
				}
			}
			d := eng.Stats().Devices["mlx5_0"]
			t.Logf("%d flows, max_paths %d: %d paths tracked, %d results ignored at the bound, worst Advance %v",
				nFlows, cfg.MaxPaths, d.Paths, d.ResultsUntracked, worst.Round(time.Microsecond))
			if d.Paths != tc.wantPaths {
				t.Errorf("%d paths tracked, want %d", d.Paths, tc.wantPaths)
			}
			if d.ResultsUntracked == 0 {
				t.Error("no result was counted as ignored at the bound")
			}
			if candidates != 0 {
				t.Errorf("%d candidate labels requested with a full path table", candidates)
			}
			if worst > 2*time.Second {
				t.Errorf("one Advance took %v", worst)
			}
		})
	}
}

// A destination whose labels fill its share of the path table still gets
// advice from the labels the engine has: the other flows are alternates. It
// gets no candidate labels, because their results could not be recorded.
func TestDestinationAtItsPathBound(t *testing.T) {
	cfg := defaultEngineConfig()
	start := time.Now()
	eng, err := pathheal.New(cfg, start)
	if err != nil {
		t.Fatal(err)
	}
	const nFlows, nBad = 300, 3
	dst := gid(20)
	var seq uint64
	var advs []pathheal.Advisory
	candidates := 0
	for w := 0; w < 14; w++ {
		for k := 0; k < 5; k++ {
			at := start.Add(time.Duration(w)*cfg.Window + time.Duration(k)*2*time.Second)
			for f := 0; f < nFlows; f++ {
				feedService(eng, &seq, at, dst, uint32(1+f), f < nBad)
			}
		}
		out := eng.Advance(start.Add(time.Duration(w+1) * cfg.Window))
		advs = append(advs, out.Advisories...)
		for _, c := range out.Candidates {
			candidates += len(c)
		}
	}
	if d := eng.Stats().Devices["mlx5_0"]; d.Paths != 256 || d.ResultsUntracked == 0 {
		t.Errorf("%d paths tracked and %d results ignored, want 256 paths and ignored results", d.Paths, d.ResultsUntracked)
	}
	if candidates != 0 {
		t.Errorf("%d candidate labels requested for a destination at its bound", candidates)
	}
	if len(advs) != nBad {
		t.Fatalf("%d advisories, want one per degraded flow (%d): %v", len(advs), nBad, reasons(advs))
	}
	for _, a := range advs {
		if a.Advice != pathheal.AdviceSteer || len(a.Alternates) != pathheal.MaxAlternates {
			t.Errorf("flow %d: %s/%s with %d alternates, want a steer with %d", a.Flow.FlowLabel, a.Advice, a.Reason, len(a.Alternates), pathheal.MaxAlternates)
		}
		for _, alt := range a.Alternates {
			if alt.FlowLabel <= nBad || alt.Origin != pathheal.OriginServiceFlow {
				t.Errorf("flow %d: alternate %+v is not one of the healthy flows", a.Flow.FlowLabel, alt)
			}
		}
	}
}

// With a full path table the candidates of a degraded flow could be probed
// but not recorded. The engine asks for none; the flow gets a "none" that
// names the full table as the reason, repeated once per cool-down. When the
// table has room again, the flow gets its candidates and its steer.
func TestCandidatesThatCannotBeRecordedAreNotProbed(t *testing.T) {
	const m, bad = 8, 3
	const others = 13 * time.Minute // how long the other flows live
	cfg := defaultEngineConfig()
	cfg.MaxPaths = 16 // the smallest value the configuration accepts
	s := newSim(1, cfg)
	dst := gid(20)
	for k := 0; k < 15; k++ { // with the flow below, the table is full
		s.flows = append(s.flows, &simFlow{dst: gid(byte(40 + k)), label: uint32(0x5000 + k), to: others})
	}
	s.flows = append(s.flows, &simFlow{dst: dst, label: labelOnMember(m, bad, 0)})
	s.fabric = func(p simProbe) simFate {
		if p.dst == dst && p.at >= time.Minute && member(p.label, m) == bad {
			return simFate{lost: true}
		}
		return simFate{rttNs: 20_000}
	}
	s.run(others)

	if n := s.sent[kindCandidate]; n != 0 {
		t.Errorf("%d candidate probes sent with a full path table", n)
	}
	if d := s.eng.Stats().Devices["mlx5_0"]; d.Paths > cfg.MaxPaths {
		t.Errorf("%d paths tracked, the bound is %d", d.Paths, cfg.MaxPaths)
	}
	if len(s.advisories) < 2 {
		t.Fatalf("advisories in 12 minutes of a black-holed flow: %v, want a none per cool-down", reasons(s.advisories))
	}
	for i, a := range s.advisories {
		if a.Advice != pathheal.AdviceNone || a.Reason != pathheal.ReasonPathTableFull {
			t.Errorf("advisory %d is %s/%s, want none/%s", i, a.Advice, a.Reason, pathheal.ReasonPathTableFull)
		}
		if i > 0 && s.advisoryAt[i]-s.advisoryAt[i-1] < cfg.Cooldown {
			t.Errorf("advisories %d and %d are %v apart, less than the cool-down", i-1, i, s.advisoryAt[i]-s.advisoryAt[i-1])
		}
	}

	// The other flows are gone. Their paths leave the table when the rings
	// have turned over (100 s), and the flow gets what it lacked. A "none"
	// that was due while the table was still full may come first.
	before := len(s.advisories)
	s.run(6 * time.Minute)
	if s.sent[kindCandidate] == 0 {
		t.Error("no candidate probe within 6 minutes of the other flows' end")
	}
	n := len(s.advisories)
	if n == before || n > before+2 || (n == before+2 && s.advisories[before].Reason != pathheal.ReasonPathTableFull) {
		t.Fatalf("advisories after the other flows' end: %v, want one steer, after at most one none/%s", reasons(s.advisories[before:]), pathheal.ReasonPathTableFull)
	}
	last, at := s.advisories[n-1], s.advisoryAt[n-1]-others
	if last.Advice != pathheal.AdviceSteer || at > 5*time.Minute {
		t.Errorf("the last advisory is %s/%s, %v after the other flows' end, want a steer within 5 minutes", last.Advice, last.Reason, at)
	}
	for _, alt := range last.Alternates {
		if member(alt.FlowLabel, m) == bad {
			t.Errorf("alternate %#x is on the failed member", alt.FlowLabel)
		}
	}
}
