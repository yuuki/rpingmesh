package pathheal

import (
	"math/rand"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// labelOn returns a flow label that hashes to ECMP member k of m, skipping
// the first n such labels.
func labelOn(m, k, n int) uint32 {
	for label := uint32(0x1000); ; label++ {
		if member(label, m) == k {
			if n == 0 {
				return label
			}
			n--
		}
	}
}

// blackhole returns a fabric with m ECMP members toward dst1 whose member
// bad drops every probe from window from on. Other destinations are fine.
func blackhole(m, bad int, from int64) func(probeInfo) outcome {
	return func(p probeInfo) outcome {
		if p.dst == dst1 && p.window >= from && member(p.label, m) == bad {
			return lost
		}
		return ok
	}
}

func reasons(advs []Advisory) []string {
	out := make([]string, len(advs))
	for i, a := range advs {
		out[i] = a.Advice + "/" + a.Reason
	}
	return out
}

func TestSteer_BlackholedMember(t *testing.T) {
	s := newSim(t, testConfig())
	flow := labelOn(4, 1, 0)
	s.paths = append(s.paths, simPath{src: srcA, dst: dst1, label: flow, kind: kindService, perWindow: 10, services: []string{"training"}})
	s.fabric = blackhole(4, 1, 3)
	s.run(30)

	steers := s.steers()
	if len(steers) != 1 || len(s.advisories) != 1 {
		t.Fatalf("advisories = %v, want exactly one steer", reasons(s.advisories))
	}
	a := steers[0]
	s.checkSteer(a)
	if a.Flow.FlowLabel != flow || a.Flow.UDPSport != UDPSourcePort(flow) || a.Flow.Cause != CauseLoss {
		t.Errorf("flow = %+v, want label %#x, cause loss", a.Flow, flow)
	}
	if a.Flow.Probes != 30 || a.Flow.Lost != 30 {
		t.Errorf("flow probes/lost = %d/%d, want 30/30 over three windows", a.Flow.Probes, a.Flow.Lost)
	}
	if len(a.Flow.Services) != 1 || a.Flow.Services[0] != "training" {
		t.Errorf("flow services = %v, want [training]", a.Flow.Services)
	}
	if a.Source.RdmaDevice != "mlx5_0" || a.Source.Tor != "tor-a" || a.Destination.Tor != "tor-b" {
		t.Errorf("endpoints = %+v / %+v", a.Source, a.Destination)
	}
	for _, alt := range a.Alternates {
		if member(alt.FlowLabel, 4) == 1 {
			t.Errorf("alternate %#x is on the black-holed member", alt.FlowLabel)
		}
		if alt.Origin != OriginCandidate {
			t.Errorf("alternate %#x origin = %q, want candidate", alt.FlowLabel, alt.Origin)
		}
	}
	if a.Evidence.MixedLabels != 0 || a.Evidence.HealthyLabels+a.Evidence.DegradedLabels != a.Evidence.MeasuredLabels {
		t.Errorf("evidence = %+v", a.Evidence)
	}
	// Window 3 is the first degraded one. It settles 5 windows later, the
	// candidates then need 3 full windows, and one spare window is allowed.
	if last := s.windowOfAdvisory(a); last < 3+5+3-1 || last > 3+5+3+1 {
		t.Errorf("advisory rests on windows up to %d, want 10..12", last)
	}
	if n := len(s.candidates[srcA]); n != 0 {
		t.Errorf("%d candidate labels still probed after the decision, want 0", n)
	}
}

// A fault of one of only two members degrades half of all labels. That is
// still a path-specific fault and must not be mistaken for a shared one.
func TestSteer_TwoMemberFabric(t *testing.T) {
	cfg := testConfig()
	cfg.CandidateLabels = 8
	s := newSim(t, cfg)
	s.flow(srcA, dst1, labelOn(2, 0, 0))
	s.flow(srcA, dst1, labelOn(2, 1, 0)) // a healthy flow of the same application
	s.fabric = blackhole(2, 0, 2)
	s.run(30)

	steers := s.steers()
	if len(steers) != 1 {
		t.Fatalf("advisories = %v, want one steer", reasons(s.advisories))
	}
	s.checkSteer(steers[0])
	var fromFlow bool
	for _, alt := range steers[0].Alternates {
		fromFlow = fromFlow || alt.Origin == OriginServiceFlow
	}
	if !fromFlow {
		t.Errorf("the healthy service flow is not among the alternates: %+v", steers[0].Alternates)
	}
}

// When every label to the destination is degraded, the fault is not an ECMP
// member (the destination host or its link): no advice to steer, and the
// event says so.
func TestNoSteer_DestinationDown(t *testing.T) {
	s := newSim(t, testConfig())
	s.flow(srcA, dst1, 0x1234)
	s.flow(srcA, dst2, 0x2345) // another destination stays healthy
	s.fabric = func(p probeInfo) outcome {
		if p.dst == dst1 && p.window >= 2 {
			return lost
		}
		return ok
	}
	s.run(40)

	if got := reasons(s.advisories); len(got) != 1 || got[0] != AdviceNone+"/"+ReasonNoHealthyAlternate {
		t.Fatalf("advisories = %v, want one none/no_healthy_alternate", got)
	}
	a := s.advisories[0]
	if len(a.Alternates) != 0 || a.Evidence.HealthyLabels != 0 || a.Evidence.DegradedLabels != a.Evidence.MeasuredLabels || a.Evidence.MeasuredLabels == 0 {
		t.Errorf("advisory = %+v", a)
	}
}

// Loss on a link every path shares (the host's own link) scatters over the
// labels instead of following the ECMP hash. Moving a flow would not help.
func TestNoSteer_SharedRandomLoss(t *testing.T) {
	for _, tc := range []struct {
		name string
		loss float64
		dsts int
	}{
		{"source link 15%", 0.15, 6},
		{"source link 5%", 0.05, 6},
		{"source link 30%", 0.30, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t, testConfig())
			rng := rand.New(rand.NewSource(42))
			for i := 0; i < tc.dsts; i++ {
				s.flow(srcA, gid(0x0b, byte(i+1)), uint32(0x4000+i*0x111))
				s.flow(srcA, gid(0x0b, byte(i+1)), uint32(0x8000+i*0x333))
			}
			s.fabric = func(p probeInfo) outcome {
				if p.src == srcA && rng.Float64() < tc.loss {
					return lost
				}
				return ok
			}
			s.run(120)
			for _, a := range s.steers() {
				s.checkSteer(a)
				t.Errorf("steer advised under shared random loss: seq %d flow %#x alternates %+v", a.Seq, a.Flow.FlowLabel, a.Alternates)
			}
		})
	}
}

// No advice on thin evidence: too few probes per window, a single lost
// probe per window, or a degraded streak shorter than the configured one.
func TestNoAdvisory_ThinEvidence(t *testing.T) {
	type flowFate func(p probeInfo, nth int) outcome
	tests := []struct {
		name      string
		perWindow int
		fate      flowFate
		want      int // advisories
	}{
		{"all probes lost but only 4 per window", 4, func(probeInfo, int) outcome { return lost }, 0},
		{"one probe of ten lost per window", 10, func(_ probeInfo, nth int) outcome {
			if nth%10 == 0 {
				return lost
			}
			return ok
		}, 0},
		{"two degraded windows, then healthy, repeated", 10, func(p probeInfo, _ int) outcome {
			if p.window%3 != 2 {
				return lost
			}
			return ok
		}, 0},
		{"three degraded windows", 10, func(p probeInfo, _ int) outcome {
			if p.window >= 2 {
				return lost
			}
			return ok
		}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t, testConfig())
			flow := uint32(0x5151)
			s.paths = append(s.paths, simPath{src: srcA, dst: dst1, label: flow, kind: kindService, perWindow: tc.perWindow})
			nth := 0
			s.fabric = func(p probeInfo) outcome {
				if p.label != flow {
					return ok
				}
				nth++
				return tc.fate(p, nth)
			}
			s.run(30)
			if len(s.advisories) != tc.want {
				t.Fatalf("advisories = %v, want %d", reasons(s.advisories), tc.want)
			}
			for _, a := range s.steers() {
				s.checkSteer(a)
			}
		})
	}
}

// Unknown is not healthy: an alternate counts only with enough probes in
// the very windows in which the flow is degraded, to the same destination,
// from the same local RNIC.
func TestAlternates_SameWindowsSameEndpoints(t *testing.T) {
	bad, good := labelOn(2, 0, 0), labelOn(2, 1, 0)
	tests := []struct {
		name  string
		setup func(s *sim)
		// later, if set, runs after three windows.
		later func(s *sim)
		want  string
	}{
		{"healthy flow to the same destination from the same RNIC", func(s *sim) {
			s.flow(srcA, dst1, good)
		}, nil, AdviceSteer + "/" + ReasonHealthyAlternates},
		{"healthy flow only to another destination", func(s *sim) {
			s.flow(srcA, dst2, good)
		}, nil, AdviceNone + "/" + ReasonNoAlternateEvidence},
		{"healthy flow only from another local RNIC", func(s *sim) {
			s.flow(srcB, dst1, good)
		}, nil, AdviceNone + "/" + ReasonNoAlternateEvidence},
		{"alternate with too few probes per window", func(s *sim) {
			s.paths = append(s.paths, simPath{src: srcA, dst: dst1, label: good, kind: kindService, perWindow: 4})
		}, nil, AdviceNone + "/" + ReasonNoAlternateEvidence},
		{"alternate whose probes stopped before the flow degraded", func(s *sim) {
			s.flow(srcA, dst1, good)
		}, func(s *sim) {
			s.removeFlow(srcA, dst1, good)
		}, AdviceNone + "/" + ReasonNoAlternateEvidence},
		{"alternate with the flow's UDP source port", func(s *sim) {
			// A second label that folds to the same port is the same path.
			twin := bad ^ (1 << 14) ^ 1
			if UDPSourcePort(twin) != UDPSourcePort(bad) {
				s.t.Fatalf("test labels %#x and %#x do not share a port", bad, twin)
			}
			s.fabric = func(p probeInfo) outcome {
				if p.label == bad && p.window >= 4 {
					return lost
				}
				return ok
			}
			s.flow(srcA, dst1, twin)
		}, nil, AdviceNone + "/" + ReasonTooFewHealthyAlternates},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1 // only what is probed anyway
			s := newSim(t, cfg)
			s.flow(srcA, dst1, bad)
			s.fabric = blackhole(2, 0, 4)
			tc.setup(s)
			s.run(3)
			if tc.later != nil {
				tc.later(s)
			}
			s.run(22)
			if got := reasons(s.advisories); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("advisories = %v, want [%s]", got, tc.want)
			}
			for _, a := range s.steers() {
				s.checkSteer(a)
			}
		})
	}
}

// Two healthy labels that fold to one UDP source port are one path, so they
// are one alternate. An advisory never lists a port twice.
func TestAlternates_SameUDPSourcePortCountsOnce(t *testing.T) {
	bad, good := labelOn(2, 0, 0), labelOn(2, 1, 0)
	twin := good ^ (1 << 14) ^ 1
	if UDPSourcePort(twin) != UDPSourcePort(good) || twin == good {
		t.Fatalf("test labels %#x and %#x do not share a port", good, twin)
	}
	for _, tc := range []struct {
		minHealthy int
		want       string
	}{
		{1, AdviceSteer + "/" + ReasonHealthyAlternates},
		{2, AdviceNone + "/" + ReasonTooFewHealthyAlternates},
	} {
		cfg := testConfig()
		cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, tc.minHealthy
		s := newSim(t, cfg)
		for _, label := range []uint32{bad, good, twin} {
			s.flow(srcA, dst1, label)
		}
		s.fabric = func(p probeInfo) outcome {
			if p.label == bad && p.window >= 3 {
				return lost
			}
			return ok
		}
		s.run(25)
		if got := reasons(s.advisories); len(got) != 1 || got[0] != tc.want {
			t.Fatalf("min %d alternates: advisories = %v, want [%s]", tc.minHealthy, got, tc.want)
		}
		a := s.advisories[0]
		if a.Evidence.HealthyLabels != 2 {
			t.Errorf("healthy labels = %d, want 2 (both labels are healthy)", a.Evidence.HealthyLabels)
		}
		if tc.minHealthy == 1 && len(a.Alternates) != 1 {
			t.Errorf("alternates = %+v, want one for the shared port", a.Alternates)
		}
		if _, err := EncodeAdvisory(a); err != nil {
			t.Errorf("the advisory does not encode: %v", err)
		}
	}
}

// A result that never arrives may be a lost probe. Without every result of a
// window, no path of that RNIC is judged in it, so a path whose loss reports
// were dropped is never offered as healthy.
func TestIncompleteResults_NoVerdict(t *testing.T) {
	bad, alt := labelOn(2, 0, 0), labelOn(2, 1, 0)
	cfg := testConfig()
	cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1

	lossyAlternate := func(s *sim) *rand.Rand {
		rng := rand.New(rand.NewSource(7))
		s.flow(srcA, dst1, bad)
		s.flow(srcA, dst1, alt)
		s.fabric = func(p probeInfo) outcome {
			switch {
			case p.window < 3:
				return ok
			case p.label == bad:
				return lost
			case p.label == alt && rng.Float64() < 0.3:
				return lost // the "alternate" is lossy as well
			}
			return ok
		}
		return rng
	}

	t.Run("loss reports of the alternate dropped", func(t *testing.T) {
		s := newSim(t, cfg)
		lossyAlternate(s)
		s.deliver = func(p probeInfo, o outcome) (time.Duration, bool) {
			return 0, p.label != alt || o.fate != fateLost
		}
		s.run(40)
		if len(s.steers()) != 0 {
			t.Fatalf("advisories = %v: steered to a label whose losses were not reported", reasons(s.advisories))
		}
		if st := s.e.Stats().Devices["mlx5_0"]; st.WindowsIncomplete == 0 {
			t.Errorf("stats = %+v, want incomplete windows counted", st)
		}
	})

	t.Run("loss reports of the alternate two minutes late", func(t *testing.T) {
		s := newSim(t, cfg)
		lossyAlternate(s)
		s.deliver = func(p probeInfo, o outcome) (time.Duration, bool) {
			if p.label == alt && o.fate == fateLost {
				return 2 * time.Minute, true
			}
			return 0, true
		}
		s.run(40)
		if len(s.steers()) != 0 {
			t.Fatalf("advisories = %v: steered before the late loss reports arrived", reasons(s.advisories))
		}
		if s.e.Stats().ResultsLate == 0 {
			t.Error("late results were not counted")
		}
	})

	t.Run("one unrelated result dropped per window", func(t *testing.T) {
		s := newSim(t, cfg)
		s.flow(srcA, dst1, bad)
		s.flow(srcA, dst1, alt)
		s.flow(srcA, dst2, 0x7777)
		s.fabric = blackhole(2, 0, 3)
		seen := map[int64]bool{}
		s.deliver = func(p probeInfo, _ outcome) (time.Duration, bool) {
			if p.dst == dst2 && !seen[p.window] {
				seen[p.window] = true
				return 0, false
			}
			return 0, true
		}
		s.run(40)
		if len(s.advisories) != 0 {
			t.Fatalf("advisories = %v, want none while every window has a hole", reasons(s.advisories))
		}
	})

	t.Run("complete results", func(t *testing.T) {
		s := newSim(t, cfg)
		s.flow(srcA, dst1, bad)
		s.flow(srcA, dst1, alt)
		s.fabric = blackhole(2, 0, 3)
		s.run(40)
		if got := reasons(s.advisories); len(got) != 1 || got[0] != AdviceSteer+"/"+ReasonHealthyAlternates {
			t.Fatalf("advisories = %v, want one steer (the control case)", got)
		}
		s.checkSteer(s.advisories[0])
	})
}

// A failed send says nothing about the network path: it neither degrades a
// flow nor leaves an alternate healthy.
func TestSendErrors(t *testing.T) {
	bad, alt := labelOn(2, 0, 0), labelOn(2, 1, 0)
	cfg := testConfig()
	cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1

	t.Run("flow with send errors only is not degraded", func(t *testing.T) {
		s := newSim(t, cfg)
		s.flow(srcA, dst1, bad)
		s.flow(srcA, dst1, alt)
		s.fabric = func(p probeInfo) outcome {
			if p.label == bad && p.window >= 2 {
				return outcome{fate: fateSendError}
			}
			return ok
		}
		s.run(30)
		if len(s.advisories) != 0 {
			t.Fatalf("advisories = %v, want none", reasons(s.advisories))
		}
	})
	t.Run("alternate with a send error or a rejected RTT is not healthy", func(t *testing.T) {
		for _, f := range []fate{fateSendError, fateInvalid} {
			s := newSim(t, cfg)
			s.flow(srcA, dst1, bad)
			s.flow(srcA, dst1, alt)
			nth := 0
			s.fabric = func(p probeInfo) outcome {
				if p.label == alt {
					if nth++; nth%10 == 0 {
						return outcome{fate: f}
					}
					return ok
				}
				return blackhole(2, 0, 2)(p)
			}
			s.run(30)
			if len(s.steers()) != 0 {
				t.Fatalf("fate %d: advisories = %v, want no steer", f, reasons(s.advisories))
			}
		}
	})
}

func TestSteer_HighRTT(t *testing.T) {
	bad := labelOn(4, 2, 0)
	s := newSim(t, testConfig())
	s.flow(srcA, dst1, bad)
	s.fabric = func(p probeInfo) outcome {
		if p.dst == dst1 && p.window >= 2 && member(p.label, 4) == 2 {
			return slow
		}
		return ok
	}
	s.run(30)
	steers := s.steers()
	if len(steers) != 1 {
		t.Fatalf("advisories = %v, want one steer", reasons(s.advisories))
	}
	s.checkSteer(steers[0])
	if f := steers[0].Flow; f.Cause != CauseRTT || f.Lost != 0 || f.RTTMeanNs != uint64(slow.rtt) {
		t.Errorf("flow = %+v, want cause rtt, no loss, mean RTT %d", f, slow.rtt)
	}

	// An alternate with a single probe above the healthy RTT is not healthy.
	cfg := testConfig()
	cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1
	s = newSim(t, cfg)
	alt := labelOn(4, 0, 0)
	s.flow(srcA, dst1, bad)
	s.flow(srcA, dst1, alt)
	nth := 0
	s.fabric = func(p probeInfo) outcome {
		switch {
		case p.label == bad && p.window >= 2:
			return slow
		case p.label == alt:
			if nth++; nth%10 == 0 {
				return outcome{fate: fateOK, rtt: 300 * time.Microsecond}
			}
		}
		return ok
	}
	s.run(30)
	if got := reasons(s.advisories); len(got) != 1 || got[0] != AdviceNone+"/"+ReasonNotPathSpecific {
		t.Fatalf("advisories = %v, want one none/not_path_specific", got)
	}
}

// One advisory per flow and cool-down, and a label that was degraded is not
// offered again within the cool-down, so a consumer is not sent back and
// forth.
func TestCooldown(t *testing.T) {
	t.Run("one advisory per cool-down", func(t *testing.T) {
		s := newSim(t, testConfig())
		s.flow(srcA, dst1, labelOn(4, 1, 0))
		s.fabric = blackhole(4, 1, 2) // the consumer never moves the flow
		s.run(150)                    // 1500 s
		if n := len(s.advisories); n < 2 || n > 5 {
			t.Fatalf("%d advisories in 1500 s with a 300 s cool-down: %v", n, reasons(s.advisories))
		}
		for i := 1; i < len(s.advisories); i++ {
			gap := time.Duration(s.advisories[i].TimeUnixMs-s.advisories[i-1].TimeUnixMs) * time.Millisecond
			if gap < s.cfg.Cooldown {
				t.Errorf("advisories %d and %d are %v apart, want at least the cool-down %v", i-1, i, gap, s.cfg.Cooldown)
			}
		}
		for _, a := range s.steers() {
			s.checkSteer(a)
		}
	})

	t.Run("a recently degraded label is not offered", func(t *testing.T) {
		cfg := testConfig()
		cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1
		s := newSim(t, cfg)
		a, b, c := labelOn(3, 0, 0), labelOn(3, 1, 0), labelOn(3, 2, 0)
		for _, label := range []uint32{a, b, c} {
			s.flow(srcA, dst1, label)
		}
		// Member 0 fails in windows 2..11 and then recovers; member 1 fails
		// from window 14 on. Flow b was offered to flow a, so it shares a's
		// cool-down and gets its own steer only when that has passed (about
		// window 41). Label a is then still within the cool-down after its
		// last degraded window, and must not be offered.
		s.fabric = func(p probeInfo) outcome {
			switch m := member(p.label, 3); {
			case p.dst != dst1:
			case m == 0 && p.window >= 2 && p.window <= 11:
				return lost
			case m == 1 && p.window >= 14:
				return lost
			}
			return ok
		}
		s.run(46)
		steers := s.steers()
		if len(steers) != 2 || steers[0].Flow.FlowLabel != a || steers[1].Flow.FlowLabel != b {
			t.Fatalf("advisories = %v, want a steer for %#x and then one for %#x", reasons(s.advisories), a, b)
		}
		for _, st := range steers {
			s.checkSteer(st)
		}
		for _, alt := range steers[1].Alternates {
			if alt.FlowLabel == a {
				t.Errorf("label %#x, degraded until window 11, is offered at window %d", a, s.windowOfAdvisory(steers[1]))
			}
		}
		if len(steers[1].Alternates) != 1 || steers[1].Alternates[0].FlowLabel != c {
			t.Errorf("alternates = %+v, want only %#x", steers[1].Alternates, c)
		}
	})
}

// A cluster-monitoring probe toward the destination is evidence too, but
// only while a flow there is degraded: pinglist labels are not tracked
// otherwise.
func TestPinglistEvidence(t *testing.T) {
	cfg := testConfig()
	cfg.CandidateLabels, cfg.MinHealthyAlternates = 0, 1
	s := newSim(t, cfg)
	bad, ping := labelOn(2, 0, 0), labelOn(2, 1, 0)
	s.flow(srcA, dst1, bad)
	s.paths = append(s.paths,
		simPath{src: srcA, dst: dst1, label: ping, kind: kindPinglist, perWindow: 10},
		simPath{src: srcA, dst: dst2, label: ping, kind: kindPinglist, perWindow: 10})
	s.run(8)
	if st := s.e.Stats().Devices["mlx5_0"]; st.Paths != 1 {
		t.Fatalf("%d paths tracked while every flow is healthy, want 1 (the flow)", st.Paths)
	}
	s.fabric = blackhole(2, 0, 8)
	s.run(25)
	steers := s.steers()
	if len(steers) != 1 {
		t.Fatalf("advisories = %v, want one steer", reasons(s.advisories))
	}
	s.checkSteer(steers[0])
	if alts := steers[0].Alternates; len(alts) != 1 || alts[0].FlowLabel != ping || alts[0].Origin != OriginPinglist {
		t.Errorf("alternates = %+v, want the pinglist label", alts)
	}
}

// State is bounded: the tracked paths by MaxPaths, the candidate labels by
// MaxCandidatePaths, and both are released when no longer needed.
func TestBounds(t *testing.T) {
	t.Run("max paths", func(t *testing.T) {
		cfg := testConfig()
		cfg.MaxPaths = 20
		s := newSim(t, cfg)
		for i := 0; i < 50; i++ {
			s.flow(srcA, gid(0x0c, byte(i)), uint32(0x100+i))
		}
		s.run(10)
		st := s.e.Stats().Devices["mlx5_0"]
		if st.Paths != 20 || s.e.nPaths != 20 || st.ResultsUntracked == 0 {
			t.Fatalf("stats = %+v, nPaths = %d; want 20 tracked paths and untracked results", st, s.e.nPaths)
		}
		// When the flows end, their state is released.
		s.paths = nil
		s.run(30)
		if s.e.nPaths != 0 || len(s.e.rnics[srcA].pairs) != 0 {
			t.Fatalf("%d paths and %d destinations left after every flow ended", s.e.nPaths, len(s.e.rnics[srcA].pairs))
		}
	})

	t.Run("candidate budget rotates over the destinations", func(t *testing.T) {
		cfg := testConfig()
		cfg.MaxCandidatePaths = 8 // two destinations at a time
		s := newSim(t, cfg)
		for i := 0; i < 5; i++ {
			s.flow(srcA, gid(0x0b, byte(i+1)), labelOn(4, 1, i))
		}
		s.fabric = func(p probeInfo) outcome {
			if p.window >= 2 && member(p.label, 4) == 1 {
				return lost
			}
			return ok
		}
		decided := map[string]bool{}
		for w := 0; w < 110; w++ {
			s.run(1)
			if n := len(s.candidates[srcA]); n > 8 {
				t.Fatalf("window %d: %d candidate labels probed, bound is 8", w, n)
			}
		}
		for _, a := range s.steers() {
			s.checkSteer(a)
			decided[a.Destination.GID] = true
		}
		if len(decided) != 5 {
			t.Errorf("steer advised for %d of 5 destinations: %v", len(decided), reasons(s.advisories))
		}
	})
}

// The probe sequence number is 32 bits wide and wraps; windows on both
// sides of the wrap are still recognized as complete.
func TestSequenceWrap(t *testing.T) {
	s := newSim(t, testConfig())
	s.seq[srcA] = 1<<32 - 300
	s.flow(srcA, dst1, labelOn(4, 1, 0))
	s.fabric = blackhole(4, 1, 2)
	s.run(30)
	if len(s.steers()) != 1 {
		t.Fatalf("advisories = %v, want one steer across the sequence wrap", reasons(s.advisories))
	}
	s.checkSteer(s.steers()[0])
	if s.seq[srcA] > 1<<31 {
		t.Fatalf("the sequence did not wrap (at %d)", s.seq[srcA])
	}
}

// An engine that is not run for longer than it keeps data skips those
// windows instead of judging them from nothing.
func TestStall(t *testing.T) {
	s := newSim(t, testConfig())
	s.flow(srcA, dst1, labelOn(4, 1, 0))
	s.fabric = blackhole(4, 1, 2)
	s.run(4)
	s.now += 10 * time.Minute // the engine goroutine did not run
	s.queue = nil
	s.run(1)
	if s.e.Stats().WindowsSkipped == 0 {
		t.Error("skipped windows were not counted")
	}
	if len(s.advisories) != 0 {
		t.Fatalf("advisories = %v right after a stall, want none", reasons(s.advisories))
	}
	s.run(30)
	for _, a := range s.steers() {
		s.checkSteer(a)
	}
	if len(s.steers()) != 1 {
		t.Fatalf("advisories = %v, want one steer once evidence is complete again", reasons(s.advisories))
	}
}

// A flow label of zero names no path (the driver derives the port from the
// queue pair numbers), so such a flow is not tracked.
func TestZeroLabelIgnored(t *testing.T) {
	s := newSim(t, testConfig())
	s.flow(srcA, dst1, 0)
	s.fabric = func(probeInfo) outcome { return lost }
	s.run(20)
	if len(s.advisories) != 0 || s.e.nPaths != 0 {
		t.Fatalf("advisories = %v, %d paths; want nothing for flow label 0", reasons(s.advisories), s.e.nPaths)
	}
}

// Results without a send time, or sent before the engine started, cannot be
// placed in a window.
func TestUnusableResults(t *testing.T) {
	s := newSim(t, testConfig())
	s.flow(srcA, dst1, 0x1234)
	s.run(1)
	r := probe.ProbeResult{SourceGID: srcA, TargetGID: dst1, FlowLabel: 0x1234, PinglistType: probe.PinglistServiceTracing}
	s.e.Observe(&r) // no send time
	r.SentAt = s.start.Add(-time.Second)
	s.e.Observe(&r) // sent before the engine's first window
	s.e.Observe(nil)
	r.SourceGID, r.SentAt = [16]byte{}, s.start.Add(s.now)
	s.e.Observe(&r) // no source RNIC: ignored, as by the path aggregator
	if got := s.e.Stats().ResultsUnusable; got != 2 {
		t.Fatalf("ResultsUnusable = %d, want 2", got)
	}
}

// TestRandomScenarios runs the engine against random fabrics, loads and
// result losses and checks every advisory to steer against what really
// happened. It is the property test of the decision logic: whatever the
// engine is fed, an alternate it names was healthy, with enough probes, in
// the windows in which the flow was degraded.
func TestRandomScenarios(t *testing.T) {
	scenarios := 150
	if testing.Short() {
		scenarios = 25
	}
	var steers int
	for seed := int64(1); seed <= int64(scenarios); seed++ {
		rng := rand.New(rand.NewSource(seed))
		cfg := testConfig()
		cfg.DegradedWindows = 2 + rng.Intn(3)
		cfg.MinProbes = 3 + rng.Intn(5)
		cfg.MinHealthyAlternates = 1 + rng.Intn(2)
		cfg.CandidateLabels = []int{0, 2, 4, 6}[rng.Intn(4)]
		cfg.Cooldown = time.Duration(60+rng.Intn(240)) * time.Second
		cfg.MaxPaths = 64
		cfg.MaxCandidatePaths = 12
		s := newSim(t, cfg)
		s.rng = rng

		// Flows: a few destinations, one to three flows each.
		m := 2 + rng.Intn(6)
		nDst := 1 + rng.Intn(4)
		for d := 0; d < nDst; d++ {
			for f := 0; f < 1+rng.Intn(3); f++ {
				s.paths = append(s.paths, simPath{
					src: srcA, dst: gid(0x0b, byte(d+1)), label: uint32(1 + rng.Intn(flowLabelMask)),
					kind: kindService, perWindow: 4 + rng.Intn(12),
				})
			}
		}
		// Faults: per window, a member may be black-holed or lossy toward a
		// destination, a destination may be down, and the source link may
		// drop at random.
		type fault struct {
			from, to     int64
			dst          byte // 0: every destination
			memberOf     int  // -1: every label
			loss         float64
			slowInsteadP float64
		}
		var faults []fault
		for i := 0; i < 1+rng.Intn(4); i++ {
			from := int64(rng.Intn(40))
			f := fault{from: from, to: from + int64(1+rng.Intn(40)), dst: byte(rng.Intn(nDst + 1)), memberOf: rng.Intn(m+1) - 1}
			f.loss = []float64{1, 1, 0.5, 0.2, 0.05}[rng.Intn(5)]
			f.slowInsteadP = []float64{0, 0, 1}[rng.Intn(3)]
			faults = append(faults, f)
		}
		s.fabric = func(p probeInfo) outcome {
			for _, f := range faults {
				if p.window < f.from || p.window > f.to || (f.dst != 0 && p.dst[15] != f.dst) ||
					(f.memberOf >= 0 && member(p.label, m) != f.memberOf) {
					continue
				}
				if rng.Float64() < f.loss {
					if rng.Float64() < f.slowInsteadP {
						return slow
					}
					return lost
				}
			}
			return ok
		}
		// Result losses on the way to the engine: some scenarios drop or
		// delay results at random.
		dropP := []float64{0, 0, 0.002, 0.02}[rng.Intn(4)]
		lateP := []float64{0, 0.001}[rng.Intn(2)]
		s.deliver = func(probeInfo, outcome) (time.Duration, bool) {
			switch x := rng.Float64(); {
			case x < dropP:
				return 0, false
			case x < dropP+lateP:
				return time.Duration(rng.Intn(180)) * time.Second, true
			}
			return 0, true
		}

		s.run(90)

		last := map[uint32]int64{}
		for _, a := range s.advisories {
			if a.Advice == AdviceSteer {
				steers++
				s.checkSteer(a)
			}
			// One advisory per flow and cool-down.
			key := a.Flow.FlowLabel ^ uint32(mustParseGID(t, a.Destination.GID)[15])<<24
			if prev, ok := last[key]; ok && time.Duration(a.TimeUnixMs-prev)*time.Millisecond < cfg.Cooldown {
				t.Errorf("seed %d: flow %#x got two advisories %v apart (cool-down %v)",
					seed, a.Flow.FlowLabel, time.Duration(a.TimeUnixMs-prev)*time.Millisecond, cfg.Cooldown)
			}
			last[key] = a.TimeUnixMs
			if _, err := EncodeAdvisory(a); err != nil {
				t.Errorf("seed %d: advisory does not encode: %v", seed, err)
			}
		}
		if s.e.nPaths > cfg.MaxPaths {
			t.Errorf("seed %d: %d paths tracked, bound is %d", seed, s.e.nPaths, cfg.MaxPaths)
		}
		if n := len(s.candidates[srcA]); n > cfg.MaxCandidatePaths {
			t.Errorf("seed %d: %d candidate labels, bound is %d", seed, n, cfg.MaxCandidatePaths)
		}
		if t.Failed() {
			t.Fatalf("seed %d failed", seed)
		}
	}
	// The test is vacuous if the random scenarios never lead to a steer.
	if steers < scenarios/10 {
		t.Errorf("only %d steers in %d scenarios: the scenarios do not exercise the decision", steers, scenarios)
	}
	t.Logf("%d steers checked in %d scenarios", steers, scenarios)
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		ok     bool
	}{
		{"defaults", func(*Config) {}, true},
		{"RTT criterion off", func(c *Config) { c.DegradedRTT, c.HealthyRTT = 0, 0 }, true},
		{"no candidates", func(c *Config) { c.CandidateLabels, c.MaxCandidatePaths = 0, 0 }, true},
		{"zero window", func(c *Config) { c.Window = 0 }, false},
		{"zero settle", func(c *Config) { c.Settle = 0 }, false},
		{"zero windows", func(c *Config) { c.DegradedWindows = 0 }, false},
		{"one probe", func(c *Config) { c.MinProbes = 1 }, false},
		{"loss ratio 0", func(c *Config) { c.LossRatio = 0 }, false},
		{"loss ratio above 1", func(c *Config) { c.LossRatio = 1.5 }, false},
		{"healthy RTT above degraded", func(c *Config) { c.HealthyRTT = c.DegradedRTT + 1 }, false},
		{"degraded RTT without healthy RTT", func(c *Config) { c.HealthyRTT = 0 }, false},
		{"no healthy alternate required", func(c *Config) { c.MinHealthyAlternates = 0 }, false},
		{"negative cool-down", func(c *Config) { c.Cooldown = -1 }, false},
		{"negative candidates", func(c *Config) { c.CandidateLabels = -1 }, false},
		{"no paths", func(c *Config) { c.MaxPaths = 0 }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			tc.mutate(&cfg)
			_, err := New(cfg, time.Now())
			if (err == nil) != tc.ok {
				t.Fatalf("New error = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// An engine advanced less often than once per window evaluates windows
// after their data has left the rings. Such a window gets no verdict, so
// whatever is still advised must hold against what really happened.
func TestAdvanceSlowerThanWindow(t *testing.T) {
	cfg := testConfig()
	cfg.Window, cfg.Settle = 200*time.Millisecond, 300*time.Millisecond // the simulation advances once per second
	cfg.DegradedWindows, cfg.MinProbes = 2, 3
	s := newSim(t, cfg)
	s.promptLoss = true
	s.candidateRate = 20
	s.paths = append(s.paths, simPath{src: srcA, dst: dst1, label: labelOn(4, 1, 0), kind: kindService, perWindow: 20})
	s.fabric = blackhole(4, 1, 0)
	for i := 0; i < 40; i++ {
		s.step()
	}
	for _, a := range s.steers() {
		s.checkSteer(a)
	}
	if len(s.advisories) == 0 {
		t.Log("no advisory: every window was evaluated too late to have data")
	}
}

// A path's statistics begin with the first window that starts after the
// engine began to track it. Of earlier windows, results may have arrived,
// and been ignored, before the path existed; counting the rest of them (the
// timeouts, which arrive last) would judge those windows from a biased
// sample.
func TestPathStartsWithTheWindowAfterTracking(t *testing.T) {
	cfg := testConfig()
	start := time.Now()
	e, err := New(cfg, start)
	if err != nil {
		t.Fatal(err)
	}
	result := func(seq uint64, window int64, lostProbe bool) *probe.ProbeResult {
		r := &probe.ProbeResult{
			SequenceNum: seq, SourceGID: srcA, TargetGID: dst1, FlowLabel: 0x1234,
			PinglistType: probe.PinglistServiceTracing,
			SentAt:       start.Add(time.Duration(window)*cfg.Window + time.Second),
		}
		if lostProbe {
			r.FailureReason = probe.FailureTimeout
		} else {
			r.Success = true
			r.T1, r.T2, r.T3, r.T4, r.T5, r.T6 = 1000, 2000, 10_000, 10_500, 10_500, 11_500
		}
		return r
	}
	// The engine's clock is in window 5 when the first result arrives: a
	// timeout of a probe sent in window 5. It starts the path.
	e.Advance(start.Add(5*cfg.Window + 2*time.Second))
	e.Observe(result(1, 5, true))
	path := e.rnics[srcA].pairs[dst1].paths[0x1234]
	if path == nil || path.trackFrom != 6 {
		t.Fatalf("path = %+v, want one that is tracked from window 6", path)
	}
	// Results of window 5 are not counted, results of window 6 are.
	e.Observe(result(2, 5, true))
	if w := path.slot(5); w != nil {
		t.Errorf("window 5, in which the path was created, has statistics: %+v", w)
	}
	e.Observe(result(3, 6, false))
	e.Observe(result(4, 6, true))
	if w := path.slot(6); w == nil || w.sent != 2 || w.lost != 1 {
		t.Errorf("window 6 = %+v, want 2 sent and 1 lost", w)
	}
}
