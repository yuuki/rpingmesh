package pathheal_test

// Tests that compare what an advisory says with what really happened, on
// the second prober model (probermodel_test.go). The ground truth is
// recorded where the fabric decides each probe's fate, before any result is
// delayed, dropped or reordered.

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
	"github.com/yuuki/rpingmesh/internal/probe"
)

// A candidate label that the engine withdrew must not look healthy. Its
// successes arrived at once and its timeouts arrive 30 to 41 s later; an
// engine that decides at arrival whether a result counts keeps the first
// and drops the second.
//
// The fabric: every label toward the destination loses every fifth probe,
// so no label is healthy. The flow itself loses everything in windows 1-3
// and from window 6 on. The engine asks for candidates when window 1 is
// evaluated, withdraws them when windows 4 and 5 are not degraded, and asks
// again when window 6 is. The first version then steered the flow, 2 min
// 25 s after the start, to the four withdrawn candidates and reported "24
// probes, none lost" for each; they had lost 6 of 30.
func TestWithdrawnCandidateIsNotOfferedAsHealthy(t *testing.T) {
	cfg := defaultEngineConfig()
	s := newSim(1, cfg)
	s.sweepPhase = 9500 * time.Millisecond
	dst := gid(20)
	const flowLabel = 0x4321
	s.flows = append(s.flows, &simFlow{dst: dst, label: flowLabel})
	for k := 0; k < 9; k++ { // nine healthy flows to other hosts, so the flow gets 10 probes/s
		s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
	}
	count := map[uint32]int{}
	s.fabric = func(p simProbe) simFate {
		if p.dst != dst {
			return simFate{rttNs: 20_000}
		}
		w := int64(p.at / cfg.Window)
		if p.label == flowLabel {
			if (w >= 1 && w <= 3) || w >= 6 {
				return simFate{lost: true}
			}
			return simFate{rttNs: 20_000}
		}
		count[p.label]++
		if count[p.label]%5 == 0 {
			return simFate{lost: true}
		}
		return simFate{rttNs: 20_000}
	}

	var sizes []int // the candidate set's size each time it changed
	for s.now < 400*time.Second {
		s.step()
		if n := len(s.candidates); s.now%time.Second == 0 && (len(sizes) == 0 || sizes[len(sizes)-1] != n) {
			sizes = append(sizes, n)
		}
	}
	// The scenario is the one described only if candidates were asked for,
	// withdrawn and asked for again.
	if len(sizes) < 4 || sizes[0] != 0 || sizes[1] == 0 || sizes[2] != 0 || sizes[3] == 0 {
		t.Fatalf("candidate set sizes over time = %v, want none, some, none, some", sizes)
	}
	for i, a := range s.advisories {
		if a.Advice == pathheal.AdviceSteer {
			t.Errorf("at %v: steer to %+v although every label to the destination loses 20%% of its probes",
				s.advisoryAt[i], a.Alternates)
		}
	}
}

// The same for cluster-monitoring probes: they start a path only while a
// flow of the destination awaits a decision, and when the flow's verdict
// flickers, the timeouts of a pinglist label arrive after that. The flow is
// black-holed from window 30 on, except in windows 36 and 37. Pinglist label
// p1 loses every probe from 382 s to 395 s, inside the windows the decision
// rests on. The first version offered p1 with "85 probes, none lost"; 150
// were sent and 65 lost.
func TestPinglistLossIsCountedWhenTheFlowFlickers(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.CandidateLabels, cfg.MaxCandidatePaths = 0, 0 // only the pinglist evidence
	s := newSim(1, cfg)
	s.sweepPhase = 5500 * time.Millisecond
	dst := gid(20)
	const flowLabel, p1, p2 = 0x4321, 0x71111, 0x72222
	s.flows = append(s.flows, &simFlow{dst: dst, label: flowLabel})
	for k := 0; k < 9; k++ {
		s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
	}
	s.pingTargets = append(s.pingTargets, &simPingTarget{dst: dst, pps: 10, labels: []uint32{p1, p2}})
	s.fabric = func(p simProbe) simFate {
		if p.dst != dst {
			return simFate{rttNs: 20_000}
		}
		w := int64(p.at / cfg.Window)
		switch p.label {
		case flowLabel:
			if w >= 30 && w != 36 && w != 37 {
				return simFate{lost: true}
			}
		case p1:
			if p.at >= 382*time.Second && p.at < 395*time.Second {
				return simFate{lost: true}
			}
		}
		return simFate{rttNs: 20_000}
	}
	s.run(470 * time.Second)

	startMs := s.start.UnixMilli()
	for i, a := range s.advisories {
		newest := (a.Evidence.UntilUnixMs-startMs+5)/cfg.Window.Milliseconds() - 1
		for _, alt := range a.Alternates {
			// p1 lost probes in windows 38 and 39.
			if alt.FlowLabel == p1 && newest >= 38 && newest-int64(cfg.DegradedWindows)+1 <= 39 {
				t.Errorf("at %v: label %#x is offered for windows up to %d with %d probes and no loss; it lost 65 probes in windows 38 and 39",
					s.advisoryAt[i], alt.FlowLabel, newest, alt.Probes)
			}
		}
	}
}

type truthKey struct {
	dst   [16]byte
	label uint32
	win   int64
}

// propertyOutcome counts what the random scenarios found.
type propertyOutcome struct {
	steers, nones                int
	altLost, altCount, flowCount int
	examples                     []string
}

// runGroundTruthScenario runs one random scenario for 40 simulated minutes:
// two destinations with one to four flows each, a fabric of two to eight
// ECMP members with faults that lose all or part of the probes for a while,
// sometimes cluster-monitoring probes, results lost in bursts between the
// prober and the engine, and stalls of the engine. Every steer is checked
// against the truth.
func runGroundTruthScenario(seed int64, o *propertyOutcome) {
	rng := rand.New(rand.NewSource(seed))
	cfg := defaultEngineConfig()
	cfg.DegradedWindows = 2 + rng.Intn(3)
	cfg.MinProbes = 3 + rng.Intn(3)
	cfg.MinHealthyAlternates = 1 + rng.Intn(3)
	cfg.CandidateLabels = []int{0, 3, 4, 6}[rng.Intn(4)]
	if cfg.CandidateLabels > 0 && cfg.CandidateLabels < cfg.MinHealthyAlternates {
		cfg.CandidateLabels = cfg.MinHealthyAlternates
	}
	cfg.MaxCandidatePaths = 100
	if cfg.CandidateLabels == 0 {
		cfg.MaxCandidatePaths = 0
	}
	cfg.Cooldown = time.Duration(60+rng.Intn(300)) * time.Second
	s := newSim(seed, cfg)
	s.candInterval = cfg.Window / time.Duration(2*cfg.MinProbes)
	if rng.Intn(2) == 0 {
		s.seq = (1 << 32) - uint64(rng.Intn(20000)) - 1 // the sequence wraps during the run
	}

	m := 2 + rng.Intn(7)
	dsts := []([16]byte){gid(20), gid(21)}
	type fault struct {
		from, to time.Duration
		rate     float64
	}
	faults := map[[16]byte]map[int][]fault{}
	dur := 40 * time.Minute
	for _, d := range dsts {
		faults[d] = map[int][]fault{}
		for k := 0; k < m; k++ {
			for n := rng.Intn(3); n > 0; n-- {
				from := time.Duration(rng.Int63n(int64(dur)))
				length := time.Duration(30+rng.Intn(600)) * time.Second
				rate := []float64{1, 1, 0.5, 0.2, 0.12, 0.05}[rng.Intn(6)]
				faults[d][k] = append(faults[d][k], fault{from, from + length, rate})
			}
		}
	}
	for _, d := range dsts {
		for n := 1 + rng.Intn(4); n > 0; n-- {
			f := &simFlow{dst: d, label: uint32(1 + rng.Intn(0xFFFFE))}
			if rng.Intn(3) == 0 {
				f.from = time.Duration(rng.Int63n(int64(dur / 2)))
			}
			if rng.Intn(3) == 0 {
				f.to = f.from + time.Duration(60+rng.Intn(900))*time.Second
			}
			s.flows = append(s.flows, f)
		}
	}
	for k := rng.Intn(12); k > 0; k-- {
		s.flows = append(s.flows, &simFlow{dst: gid(byte(40 + k)), label: uint32(0x5000 + k)})
	}
	if rng.Intn(3) == 0 {
		pt := &simPingTarget{dst: dsts[0], pps: 10}
		for i := 0; i < 2+rng.Intn(4); i++ {
			pt.labels = append(pt.labels, uint32(1+rng.Intn(0xFFFFE)))
		}
		s.pingTargets = append(s.pingTargets, pt)
	}

	sent, lost := map[truthKey]int{}, map[truthKey]int{}
	frng := rand.New(rand.NewSource(seed * 7919))
	s.fabric = func(p simProbe) simFate {
		k := truthKey{p.dst, p.label & 0xFFFFF, int64(p.at / cfg.Window)}
		sent[k]++
		for _, f := range faults[p.dst][member(p.label, m)] {
			if p.at >= f.from && p.at < f.to && frng.Float64() < f.rate {
				lost[k]++
				return simFate{lost: true}
			}
		}
		return simFate{rttNs: 20_000}
	}
	// Results lost between the prober and the engine, in bursts.
	dropRate := []float64{0, 0, 0.0005, 0.005}[rng.Intn(4)]
	drng := rand.New(rand.NewSource(seed * 104729))
	burstLeft := 0
	s.dropResult = func(*probe.ProbeResult) bool {
		if burstLeft > 0 {
			burstLeft--
			return true
		}
		if dropRate > 0 && drng.Float64() < dropRate {
			burstLeft = drng.Intn(20)
			return true
		}
		return false
	}
	if rng.Intn(3) == 0 {
		for n := 1 + rng.Intn(3); n > 0; n-- {
			from := time.Duration(rng.Int63n(int64(dur)))
			s.stalls = append(s.stalls, [2]time.Duration{from, from + time.Duration(5+rng.Intn(240))*time.Second})
		}
	}

	startMs := s.start.UnixMilli()
	s.onAdvisory = func(a pathheal.Advisory, at time.Duration) {
		if a.Advice != pathheal.AdviceSteer {
			o.nones++
			return
		}
		o.steers++
		var dst [16]byte
		for _, d := range dsts {
			if probe.FormatGID(d) == a.Destination.GID {
				dst = d
			}
		}
		newest := (a.Evidence.UntilUnixMs-startMs+5)/cfg.Window.Milliseconds() - 1
		sum := func(label uint32) (ns, nl int) {
			for w := newest - int64(cfg.DegradedWindows) + 1; w <= newest; w++ {
				ns += sent[truthKey{dst, label, w}]
				nl += lost[truthKey{dst, label, w}]
			}
			return
		}
		note := func(format string, args ...any) {
			if len(o.examples) < 12 {
				o.examples = append(o.examples, fmt.Sprintf("seed %d at %v: ", seed, at)+fmt.Sprintf(format, args...))
			}
		}
		for _, alt := range a.Alternates {
			switch ns, nl := sum(alt.FlowLabel); {
			case nl > 0:
				o.altLost++
				note("alternate %d (%s): the advisory says %d probes and no loss; %d were sent and %d lost",
					alt.FlowLabel, alt.Origin, alt.Probes, ns, nl)
			case int(alt.Probes) != ns:
				o.altCount++
				note("alternate %d (%s): the advisory says %d probes; %d were sent", alt.FlowLabel, alt.Origin, alt.Probes, ns)
			}
		}
		if ns, nl := sum(a.Flow.FlowLabel); int(a.Flow.Probes) != ns || int(a.Flow.Lost) != nl {
			o.flowCount++
			note("flow %d: the advisory says %d probes, %d lost; %d were sent and %d lost",
				a.Flow.FlowLabel, a.Flow.Probes, a.Flow.Lost, ns, nl)
		}
	}
	s.run(dur)
}

// TestAdvisoriesMatchGroundTruth is the property test of the engine against
// the second prober model: in every steer, each alternate really lost no
// probe in the windows the advisory names, and the probe and loss counts of
// the alternates and of the flow are the real ones. Whether a probe counts
// must never depend on when its result arrives.
func TestAdvisoriesMatchGroundTruth(t *testing.T) {
	t.Parallel() // simulated time only
	runs := 60
	if testing.Short() {
		runs = 12
	}
	var o propertyOutcome
	for seed := int64(1); seed <= int64(runs); seed++ {
		runGroundTruthScenario(seed, &o)
	}
	t.Logf("%d random scenarios: %d steer and %d none advisories", runs, o.steers, o.nones)
	if o.altLost != 0 || o.altCount != 0 || o.flowCount != 0 {
		t.Errorf("%d steers name an alternate that lost probes, %d give a wrong probe count for an alternate, %d for the flow",
			o.altLost, o.altCount, o.flowCount)
		for _, e := range o.examples {
			t.Log("  " + e)
		}
	}
	// The property is vacuous without steers.
	if o.steers < runs/2 {
		t.Errorf("only %d steers in %d scenarios: the scenarios do not exercise the decision", o.steers, runs)
	}
}
