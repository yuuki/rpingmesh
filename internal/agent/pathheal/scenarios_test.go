package pathheal_test

// Scenarios on the second prober model (probermodel_test.go): a consumer
// that follows the advice, many flows behind one failed path, small fabrics,
// many destinations at once. Each began as a finding of the review of the
// engine's first version.

import (
	"flag"
	"sort"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
)

// A consumer that follows every steer must not be steered again for the
// same local RNIC and destination within the cool-down. It reconnects on
// the first alternate, so the engine sees a new flow on a new label; the
// cool-down has to follow the connection there.
//
// The hard case is a path that degrades under the flow's own load: whichever
// ECMP member carries the connection is slow, so every move is followed by
// a new degradation. The first version, with a cool-down per label, steered
// such a connection 35 times in an hour.
func TestConsumerThatFollowsIsNotSteeredAgainWithinTheCooldown(t *testing.T) {
	const m = 8
	for _, tc := range []struct {
		name          string
		selfInflicted bool
		// delay is the time the consumer takes to reconnect after a steer.
		delay time.Duration
	}{
		{"one member fails", false, 0},
		{"the member that carries the connection is slow", true, 0},
		// By the time this consumer moves, the offered label has not been
		// probed for longer than the engine keeps an idle path. The
		// cool-down must still be there when the connection appears on it.
		{"the same, and the consumer takes two and a half minutes to move", true, 150 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultEngineConfig()
			s := newSim(5, cfg)
			dst := gid(20)
			current := &simFlow{dst: dst, label: 0x4321}
			failed := member(current.label, m)
			s.flows = append(s.flows, current)
			for k := 1; k < 10; k++ {
				s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
			}
			var next *simFlow // the connection after the move that is under way
			s.fabric = func(p simProbe) simFate {
				if next != nil && p.at >= next.from {
					current, next = next, nil
				}
				bad := failed
				if tc.selfInflicted {
					bad = member(current.label, m)
				}
				if p.dst == dst && p.at >= time.Minute && member(p.label, m) == bad {
					return simFate{rttNs: 900_000}
				}
				return simFate{rttNs: 20_000}
			}
			var moves []time.Duration
			s.onAdvisory = func(a pathheal.Advisory, at time.Duration) {
				if a.Advice != pathheal.AdviceSteer || a.Flow.FlowLabel != current.label || next != nil {
					return
				}
				// The consumer reconnects the queue pair with the first alternate.
				current.to = at + tc.delay
				next = &simFlow{dst: dst, label: a.Alternates[0].FlowLabel, from: at + tc.delay}
				s.flows = append(s.flows, next)
				moves = append(moves, at)
			}
			s.run(time.Hour)

			t.Logf("the connection was steered %d times in an hour, at %v", len(moves), moves)
			if !tc.selfInflicted {
				if len(moves) != 1 {
					t.Errorf("the connection was steered %d times (at %v), want once: its new path is healthy", len(moves), moves)
				}
				return
			}
			if len(moves) < 3 {
				t.Fatalf("the connection was steered %d times in an hour (at %v): the scenario does not exercise the cool-down", len(moves), moves)
			}
			for i := 1; i < len(moves); i++ {
				if gap := moves[i] - moves[i-1]; gap < cfg.Cooldown {
					t.Errorf("the connection was steered at %v and again at %v, %v apart; the cool-down is %v", moves[i-1], moves[i], gap, cfg.Cooldown)
				}
			}
		})
	}
}

// When one path fails, every flow of a destination that used it is advised
// at about the same time. The alternates are offered in an order that
// depends on the flow, so consumers that take the first one spread over
// them instead of moving every flow onto one path.
func TestFlowsAdvisedTogetherGetDifferentFirstAlternates(t *testing.T) {
	const m, bad, nFlows = 8, 3, 16
	s := newSim(9, defaultEngineConfig())
	dst := gid(20)
	for i := 0; i < nFlows; i++ { // 16 queue pairs to one peer, all hashed onto the failed member
		s.flows = append(s.flows, &simFlow{dst: dst, label: labelOnMember(m, bad, i)})
	}
	s.fabric = func(p simProbe) simFate {
		if p.dst == dst && p.at >= 5*time.Minute && member(p.label, m) == bad {
			return simFate{lost: true}
		}
		return simFate{rttNs: 20_000}
	}
	s.run(12 * time.Minute)

	first := map[uint32]int{}
	steered := 0
	for _, a := range s.advisories {
		if a.Advice != pathheal.AdviceSteer {
			continue
		}
		steered++
		first[a.Alternates[0].FlowLabel]++
		seen := map[uint32]bool{}
		for _, alt := range a.Alternates {
			if seen[alt.FlowLabel] || member(alt.FlowLabel, m) == bad {
				t.Errorf("flow %#x: alternates %+v repeat a label or name the failed member", a.Flow.FlowLabel, a.Alternates)
			}
			seen[alt.FlowLabel] = true
		}
	}
	if steered != nFlows {
		t.Fatalf("%d of %d flows were steered", steered, nFlows)
	}
	most := 0
	for _, n := range first {
		most = max(most, n)
	}
	t.Logf("first alternates of the %d steers: %v (label -> flows)", nFlows, first)
	if len(first) < 2 || most > nFlows/2 {
		t.Errorf("first alternates of the %d steers: %v (label -> flows); want them spread over the alternates", nFlows, first)
	}
}

// A fabric with two equal-cost paths, one of them dead. Half of all labels
// fall on the dead path, so all four candidates of a turn do once in sixteen
// times. That is a fault of one ECMP member: the engine must not call it
// "no healthy alternate" or "not path specific", and whatever it says first,
// the steer must not wait for a cool-down.
func TestTwoMemberFabricWithOneDeadMember(t *testing.T) {
	t.Parallel() // simulated time only
	runs := 60
	if brief() {
		runs = 12
	}
	const m, bad = 2, 1
	cfg := defaultEngineConfig()
	first := map[string]int{}
	var worst time.Duration
	for i := 0; i < runs; i++ {
		s := newSim(int64(i+1), cfg)
		dst := gid(20)
		dst[13], dst[14] = byte(i), byte(i>>8)
		faultAt := 2*time.Minute + time.Duration(s.rng.Intn(10_000))*time.Millisecond
		s.flows = append(s.flows, &simFlow{dst: dst, label: labelOnMember(m, bad, i%7)})
		for k := 1; k < 10; k++ {
			s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
		}
		s.fabric = func(p simProbe) simFate {
			if p.dst == dst && p.at >= faultAt && member(p.label, m) == bad {
				return simFate{lost: true}
			}
			return simFate{rttNs: 20_000}
		}
		s.run(12 * time.Minute)

		if len(s.advisories) == 0 {
			t.Errorf("run %d: no advisory within 10 minutes of the fault", i)
			continue
		}
		reason := s.advisories[0].Advice + "/" + s.advisories[0].Reason
		first[reason]++
		if r := s.advisories[0].Reason; r == pathheal.ReasonNoHealthyAlternate || r == pathheal.ReasonNotPathSpecific {
			t.Errorf("run %d: the first advisory for a dead member of two says %s", i, reason)
		}
		steerAt := time.Duration(-1)
		for k, a := range s.advisories {
			if a.Advice == pathheal.AdviceSteer {
				steerAt = s.advisoryAt[k]
				break
			}
		}
		if steerAt < 0 {
			t.Errorf("run %d: no steer within 10 minutes of the fault: %v", i, reasons(s.advisories))
			continue
		}
		worst = max(worst, steerAt-faultAt)
		// A "none" starts no cool-down.
		if s.advisories[0].Advice == pathheal.AdviceNone && steerAt-s.advisoryAt[0] >= cfg.Cooldown {
			t.Errorf("run %d: the steer came %v after a none, a cool-down or more", i, steerAt-s.advisoryAt[0])
		}
	}
	t.Logf("%d runs: first advisory %v; slowest steer %v after the fault", runs, first, worst.Round(time.Second))
	if n := first[pathheal.AdviceSteer+"/"+pathheal.ReasonHealthyAlternates]; n < runs*8/10 {
		t.Errorf("the first advisory was a steer in %d of %d runs, want at least 80%%", n, runs)
	}
}

func reasons(advs []pathheal.Advisory) []string {
	out := make([]string, len(advs))
	for i, a := range advs {
		out[i] = a.Advice + "/" + a.Reason
	}
	return out
}

// TestTimeToFirstAdvisory measures the delay between the failure of one
// ECMP member of eight and the first advisory of each affected flow, for 1,
// 25, 100 and 190 destinations behind that member, with the failure at a
// random time within a window. The numbers are the ones
// docs/design/ecmp-path-healing.md states ("How long an advisory takes");
// the bounds keep them from growing unnoticed. One RNIC probes the
// candidates of 25 destinations at a time at the default rate, so more
// destinations than that take turns.
//
// With 190 flows the default service-tracing rate of 100 probes per second
// gives a flow 5.3 probes per window on average, and the engine wants 5:
// about every third window of a flow has too few probes and no verdict, so
// the flow is seldom degraded in three windows in a row and its advisory is
// late. That is the limit of the probe budget, not of the turns; the case
// is measured here and its bound is loose.
func TestTimeToFirstAdvisory(t *testing.T) {
	const m, bad = 8, 3
	for _, tc := range []struct {
		destinations      int
		runs              int
		maxMean, maxWorst time.Duration
		short             bool
	}{
		{1, 20, 150 * time.Second, 160 * time.Second, true},
		{25, 4, 150 * time.Second, 160 * time.Second, true},
		{100, 2, 4 * time.Minute, 7 * time.Minute, false},
		{190, 2, 7 * time.Minute, 20 * time.Minute, false},
	} {
		if brief() && !tc.short {
			continue
		}
		var worst, sum, best time.Duration
		n := 0
		kinds := map[string]int{}
		for run := 0; run < tc.runs; run++ {
			s := newSim(int64(17+run), defaultEngineConfig())
			faultAt := 3*time.Minute + time.Duration(s.rng.Intn(10_000))*time.Millisecond
			for d := 0; d < tc.destinations; d++ {
				g := gid(20)
				g[13], g[14], g[15] = 7, byte(d>>8), byte(d)
				s.flows = append(s.flows, &simFlow{dst: g, label: labelOnMember(m, bad, d)})
			}
			for k := tc.destinations; k < 10; k++ { // at least ten flows, so each gets 10 probes/s at most
				s.flows = append(s.flows, &simFlow{dst: gid(byte(200 + k)), label: uint32(0x5000 + k)})
			}
			s.fabric = func(p simProbe) simFate {
				if p.at >= faultAt && p.dst[13] == 7 && member(p.label, m) == bad {
					return simFate{lost: true}
				}
				return simFate{rttNs: 20_000}
			}
			first := map[string]time.Duration{}
			s.onAdvisory = func(a pathheal.Advisory, at time.Duration) {
				if _, ok := first[a.Destination.GID]; !ok {
					first[a.Destination.GID] = at - faultAt
					kinds[a.Advice+"/"+a.Reason]++
				}
			}
			s.run(faultAt + tc.maxWorst + time.Minute)
			if len(first) != tc.destinations {
				t.Errorf("%d destinations, run %d: only %d got an advisory within %v", tc.destinations, run, len(first), tc.maxWorst+time.Minute)
			}
			for _, d := range first {
				if n == 0 || d < best {
					best = d
				}
				worst = max(worst, d)
				sum += d
				n++
			}
		}
		if n == 0 {
			continue
		}
		mean := sum / time.Duration(n)
		t.Logf("%3d destinations behind the failed member, %d runs: first advisory after %v at best, %v on average, %v at worst; %v",
			tc.destinations, tc.runs, best.Round(time.Second), mean.Round(time.Second), worst.Round(time.Second), kinds)
		if mean > tc.maxMean || worst > tc.maxWorst {
			t.Errorf("%d destinations: mean %v (bound %v), worst %v (bound %v)", tc.destinations, mean, tc.maxMean, worst, tc.maxWorst)
		}
		if k := kinds[pathheal.AdviceSteer+"/"+pathheal.ReasonHealthyAlternates]; k != n {
			t.Errorf("%d destinations: the first advisory was a steer for %d of %d flows: %v", tc.destinations, k, n, kinds)
		}
	}
}

// restartScenario is a network without any fault in which the agent on the
// destination host restarts: its responder gets a new queue pair number, and
// the probes that still go to the old number are not answered.
type restartScenario struct {
	cooldown time.Duration
	// The cluster-monitoring pinglist toward the destination: its labels,
	// its probe rate, and how long after the restart it carries the new
	// queue pair number. No labels: the destination is not on the pinglist.
	pinglistLabels  int
	pinglistPPS     float64
	pinglistRefresh time.Duration
	// phase shifts the restart within a window, downFor is how long the
	// peer's responder is away, and honourResolve says whether a request of
	// the engine to resolve the destination again is served (two seconds
	// later, with the queue pair number the controller has by then).
	// Without it the service flows keep the old number until the periodic
	// refresh, 290 s after the restart.
	phase, downFor time.Duration
	honourResolve  bool
}

// run plays the scenario, three minutes before the restart and seven after
// it, and returns the simulation and the times, relative to the restart, at
// which the engine asked to resolve the destination again.
func (sc restartScenario) run(seed int64) (*sim, []time.Duration) {
	cfg := defaultEngineConfig()
	cfg.Cooldown = sc.cooldown
	s := newSim(seed, cfg)
	dst := gid(20)
	restartAt := 3*time.Minute + sc.phase
	backAt := restartAt + sc.downFor
	live := func(at time.Duration) uint32 { // the queue pair that answers at a time; 0: none
		switch {
		case at < restartAt:
			return 100
		case at < backAt:
			return 0
		}
		return 200
	}
	registered := func(at time.Duration) uint32 { // what the controller answers
		if at >= backAt {
			return 200
		}
		return 100
	}
	serviceQPN, resolves := uint32(100), []time.Duration{restartAt + 290*time.Second}
	s.qpnOf = func(_ [16]byte, at time.Duration) uint32 {
		for len(resolves) > 0 && resolves[0] <= at {
			serviceQPN = registered(resolves[0])
			resolves = resolves[1:]
		}
		return serviceQPN
	}
	var asked []time.Duration
	s.onResolve = func(r pathheal.ResolveRequest, at time.Duration) {
		if r.TargetGID != dst {
			return
		}
		asked = append(asked, at-restartAt)
		if sc.honourResolve {
			resolves = append(resolves, at+2*time.Second)
			sort.Slice(resolves, func(i, j int) bool { return resolves[i] < resolves[j] })
		}
	}
	s.pinglistQPN = func(_ [16]byte, at time.Duration) uint32 {
		if at >= max(backAt, restartAt+sc.pinglistRefresh) {
			return 200
		}
		return 100
	}
	for i := 0; i < 4; i++ { // an application with four queue pairs to the peer
		s.flows = append(s.flows, &simFlow{dst: dst, label: uint32(0x4321 + 0x1111*i)})
	}
	for k := 0; k < 6; k++ {
		s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
	}
	if sc.pinglistLabels > 0 {
		pt := &simPingTarget{dst: dst, pps: sc.pinglistPPS}
		for i := 0; i < sc.pinglistLabels; i++ {
			pt.labels = append(pt.labels, uint32(0x70000+977*i))
		}
		s.pingTargets = append(s.pingTargets, pt)
	}
	s.fabric = func(p simProbe) simFate {
		if p.dst == dst && p.qpn != live(p.at) {
			return simFate{lost: true} // sent to a queue pair that does not exist
		}
		return simFate{rttNs: 20_000}
	}
	s.run(10 * time.Minute)
	return s, asked
}

// A restart of the peer's agent is no path fault. After it, the probes
// along the traced flows go to the responder's old queue pair number until
// the destination is resolved again, and time out, while the pinglist
// carries the new number earlier or later and its labels look healthy. The
// first version advised to steer onto those pinglist labels, or said "none"
// for every flow of the peer.
//
// With the destination on the pinglist there is no advisory at all, also
// when the engine's request to resolve again is not served. Without the
// pinglist there is none when the request is served and the peer's agent is
// back within two and a half minutes (measured: none up to 170 s, "none"
// advisories from 200 s on; see TestPeerAgentThatStaysDown).
func TestPeerAgentRestartGivesNoAdvisory(t *testing.T) {
	type pinglist struct {
		name   string
		labels int
		pps    float64
	}
	lists := []pinglist{
		{"not on the pinglist", 0, 0},
		{"64 labels at 2 probes/s", 64, 2},
		{"5 labels at 10 probes/s", 5, 10},
		{"13 labels at 10 probes/s", 13, 10},
	}
	t.Parallel() // simulated time only
	refreshes := []int{31, 73}
	phases := []int{0, 4, 8}
	if brief() {
		refreshes, phases = []int{31, 73}, []int{0, 6}
	}
	total := 0
	defer func() { t.Logf("%d runs", total) }()
	for _, pl := range lists {
		for _, cooldown := range []time.Duration{300 * time.Second, 60 * time.Second} {
			for _, honour := range []bool{true, false} {
				if pl.labels == 0 && !honour {
					continue // see TestPeerAgentThatStaysDown
				}
				for _, downFor := range []time.Duration{2 * time.Second, 45 * time.Second, 150 * time.Second} {
					runs, firstAsk := 0, time.Duration(0)
					for _, refresh := range refreshes {
						for _, phase := range phases {
							sc := restartScenario{
								cooldown: cooldown, pinglistLabels: pl.labels, pinglistPPS: pl.pps,
								pinglistRefresh: time.Duration(refresh) * time.Second,
								phase:           time.Duration(phase) * time.Second, downFor: downFor, honourResolve: honour,
							}
							s, asked := sc.run(int64(100 + refresh*10 + phase))
							runs++
							total++
							if len(s.advisories) != 0 {
								t.Errorf("%s, cool-down %v, resolve served %v, peer away %v, pinglist refreshed after %ds, phase %ds: advisories %v at %v",
									pl.name, cooldown, honour, downFor, refresh, phase, reasons(s.advisories), s.advisoryAt)
							}
							if len(asked) == 0 {
								t.Errorf("%s, peer away %v, pinglist refreshed after %ds, phase %ds: the engine never asked to resolve the destination again",
									pl.name, downFor, refresh, phase)
								continue
							}
							firstAsk = max(firstAsk, asked[0])
						}
					}
					if firstAsk > 70*time.Second {
						t.Errorf("%s, peer away %v: the first request to resolve came %v after the restart", pl.name, downFor, firstAsk)
					}
					if testing.Verbose() {
						t.Logf("%s, cool-down %v, resolve served %v, peer away %v: no advisory in %d runs; first request at most %v after the restart",
							pl.name, cooldown, honour, downFor, runs, firstAsk.Round(time.Second))
					}
				}
			}
		}
	}
}

// A peer whose agent stays down is not told apart from a destination that
// no path reaches: every label loses every probe. The engine never advises
// to steer; after two turns of candidates it says "none" because no label
// is healthy, and it keeps asking for the destination to be resolved.
func TestPeerAgentThatStaysDown(t *testing.T) {
	sc := restartScenario{cooldown: 300 * time.Second, downFor: 30 * time.Minute, honourResolve: true}
	s, asked := sc.run(7)
	if len(s.advisories) == 0 {
		t.Fatal("no advisory for flows whose destination answers nothing for seven minutes")
	}
	for i, a := range s.advisories {
		if a.Advice != pathheal.AdviceNone || a.Reason != pathheal.ReasonNoHealthyAlternate {
			t.Errorf("advisory %d at %v is %s/%s, want none/%s", i, s.advisoryAt[i], a.Advice, a.Reason, pathheal.ReasonNoHealthyAlternate)
		}
	}
	// Requests about 1, 1.7, 3 and 5.7 minutes after the agent stopped, then
	// one per cool-down.
	if len(asked) != 4 {
		t.Errorf("the engine asked %d times in seven minutes to resolve the destination (at %v), want 4", len(asked), asked)
	}
	t.Logf("first advisory %v after the agent stopped; resolve requests at %v", s.advisoryAt[0]-3*time.Minute, asked)
}

// A fault of one ECMP member costs one request to resolve per destination,
// also when nobody moves the flows. The flows then lose every probe for
// hours, their steer is repeated after every cool-down, and between the
// turns of candidate labels nothing else is probed toward the destination.
// The engine once took each of those silences for a silent responder: 29
// requests per destination and hour, which the service monitor turned into
// 28 to 280 controller calls per hour for 1 to 150 destinations.
//
// Until a candidate label answers, nothing tells the fault from a silent
// responder. So a destination that waits for its turn at candidate probing
// longer than N + 1 windows is asked for a second time (the candidate rate
// pays for 25 destinations at once), and so is a destination whose four
// candidates of a turn all fall on the failed member (one turn in 4096
// with eight members).
func TestMemberFailureCostsOneRequestToResolve(t *testing.T) {
	t.Parallel() // simulated time only
	const m, bad = 8, 3
	const faultAt = 3 * time.Minute
	hours := 2
	if brief() {
		hours = 1
	}
	for _, nDst := range []int{1, 10, 50, 150} {
		s := newSim(6, defaultEngineConfig())
		for d := 0; d < nDst; d++ {
			g := gid(20)
			g[13], g[14] = 7, byte(d)
			s.flows = append(s.flows, &simFlow{dst: g, label: labelOnMember(m, bad, d)})
		}
		s.fabric = func(p simProbe) simFate {
			if p.at >= faultAt && member(p.label, m) == bad {
				return simFate{lost: true}
			}
			return simFate{rttNs: 20_000}
		}
		requests := map[[16]byte]int{}
		// The service monitor serves the requests of two seconds with one
		// controller call.
		calls := map[time.Duration]bool{}
		total, late := 0, 0
		s.onResolve = func(r pathheal.ResolveRequest, at time.Duration) {
			requests[r.TargetGID]++
			calls[at/(2*time.Second)] = true
			total++
			if at > faultAt+10*time.Minute {
				late++
			}
		}
		s.run(faultAt + time.Duration(hours)*time.Hour)
		steers := 0
		for _, a := range s.advisories {
			if a.Advice == pathheal.AdviceSteer {
				steers++
			}
		}
		t.Logf("%d destinations behind a failed member for %d h, flows not moved: %d steers; %d requests to resolve (%d of them later than 10 min after the fault) in %d controller calls",
			nDst, hours, steers, total, late, len(calls))
		if steers < nDst*hours*8 {
			t.Errorf("%d destinations: %d steers in %d h, want one per flow and cool-down", nDst, steers, hours)
		}
		if len(requests) != nDst {
			t.Errorf("%d destinations: requests for %d of them, want one for each", nDst, len(requests))
		}
		// Up to 25 destinations get their candidates at once.
		if nDst <= 25 && total != nDst {
			t.Errorf("%d destinations: %d requests, want one for each", nDst, total)
		}
		// Beyond that some wait for N + 1 windows or more. The requests
		// stay a few per destination, in a few controller calls, and they
		// end when the candidates have answered: the old rule sent 29 per
		// destination and hour for as long as the flows stayed.
		if total > 3*nDst || len(calls) > 10 || late > 1+nDst/25 {
			t.Errorf("%d destinations: %d requests (%d later than 10 min after the fault) in %d controller calls", nDst, total, late, len(calls))
		}
	}
}

// sharedLossRuns overrides the number of one-hour runs per loss pattern of
// TestLossSharedByAllPathsGivesNoSteer, for a measurement with more
// flow-hours than the test's own:
//
//	go test ./internal/agent/pathheal -run TestLossSharedByAllPathsGivesNoSteer -v -args -pathheal.shared-loss-runs=100
var sharedLossRuns = flag.Int("pathheal.shared-loss-runs", 0, "one-hour runs per loss pattern of TestLossSharedByAllPathsGivesNoSteer (0: the test's own number)")

// lossPattern is loss that every probe toward one destination meets,
// whatever its flow label: independent per probe with probability iid, or
// in bursts of a fixed length, one per period on average, at random times
// or exactly periodic.
type lossPattern struct {
	name           string
	iid            float64
	period, length time.Duration
	periodic       bool
	// The simulation's state of the random bursts.
	next, end time.Duration
}

func (b *lossPattern) lost(rng interface{ ExpFloat64() float64 }, uniform func() float64, at, phase time.Duration) bool {
	switch {
	case b.iid > 0:
		return uniform() < b.iid
	case b.periodic:
		return (at+phase)%b.period < b.length
	}
	// Bursts that start as a Poisson process and do not overlap.
	for at >= b.next {
		b.end = b.next + b.length
		b.next = b.end + time.Duration(rng.ExpFloat64()*float64(b.period-b.length))
	}
	return at < b.end && at >= b.end-b.length
}

// Loss on a link that every path to the destination shares (the
// destination's own link, its ToR downlink) cannot be steered around, so
// every steer under it is wrong. The engine must say nothing or "none".
//
// The hard patterns are the ones in which the labels of the destination
// could see different loss although the network treats them alike: bursts
// shorter than the time between two candidate probes, and bursts that
// repeat with the period of the candidate pass. While the candidates of a
// destination were probed back to back once per second, a 120 ms burst
// every second gave a wrong steer in 18 of 20 one-hour runs: the
// candidates never met the burst and looked healthy, the flow met it
// often. The candidate pass now spreads its probes with random gaps.
func TestLossSharedByAllPathsGivesNoSteer(t *testing.T) {
	t.Parallel() // simulated time only
	runs := 3
	if brief() {
		runs = 1
	}
	if *sharedLossRuns > 0 {
		runs = *sharedLossRuns
	}
	const dur = time.Hour
	for _, pattern := range []lossPattern{
		{name: "independent loss of 5%", iid: 0.05},
		{name: "independent loss of 12%", iid: 0.12},
		{name: "60 ms bursts at random times, 12% of the time", period: 500 * time.Millisecond, length: 60 * time.Millisecond},
		{name: "200 ms bursts at random times, 5% of the time", period: 4 * time.Second, length: 200 * time.Millisecond},
		{name: "a 120 ms burst every second", period: time.Second, length: 120 * time.Millisecond, periodic: true},
	} {
		for _, flows := range []int{10, 100} {
			steered, nones := 0, 0
			for i := 0; i < runs; i++ {
				s := newSim(int64(1000+i), defaultEngineConfig())
				b := pattern
				phase := time.Duration(s.rng.Int63n(int64(time.Second)))
				dst := gid(20)
				s.flows = append(s.flows, &simFlow{dst: dst, label: 0x4321})
				for k := 1; k < flows; k++ {
					s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k%200)), label: uint32(0x5000 + k)})
				}
				s.fabric = func(p simProbe) simFate {
					if p.dst == dst && b.lost(s.rng, s.rng.Float64, p.at, phase) {
						return simFate{lost: true}
					}
					return simFate{rttNs: 20_000}
				}
				s.run(dur)
				for _, a := range s.advisories {
					if a.Advice == pathheal.AdviceSteer {
						steered++
					} else {
						nones++
					}
				}
			}
			t.Logf("%s, %d flows on the RNIC: %d wrong steers and %d none advisories in %d flow-hours",
				pattern.name, flows, steered, nones, runs)
			if steered != 0 {
				t.Errorf("%s, %d flows on the RNIC: %d steers although every path has the same loss", pattern.name, flows, steered)
			}
		}
	}
}

// A member that loses part of the packets, a failing optic for example. The
// fault follows the ECMP hash, so a steer away from it is right, but a
// label on such a member is not degraded in every window: it is often
// mixed, and a mixed label holds a steer back (rule 2). The steer then
// comes with a later set of windows, sometimes after a "none" that says
// "not_path_specific". What must hold: the steer comes, and it never names
// a label on the lossy member. The numbers this test logs are the ones in
// docs/design/ecmp-path-healing.md ("Limits").
func TestPartialLossOnAMember(t *testing.T) {
	t.Parallel() // simulated time only
	runs := 24
	if brief() {
		runs = 6
	}
	const bad = 1
	const faultAt = 2 * time.Minute
	for _, m := range []int{2, 8} {
		for _, loss := range []float64{1.0, 0.3} {
			first := map[string]int{}
			var sum, worst time.Duration
			steered := 0
			for i := 0; i < runs; i++ {
				s := newSim(int64(i+1)*31+int64(m), defaultEngineConfig())
				dst := gid(20)
				s.flows = append(s.flows, &simFlow{dst: dst, label: labelOnMember(m, bad, 0)})
				for k := 1; k < 10; k++ {
					s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
				}
				s.fabric = func(p simProbe) simFate {
					if p.dst == dst && p.at >= faultAt && member(p.label, m) == bad && s.rng.Float64() < loss {
						return simFate{lost: true}
					}
					return simFate{rttNs: 20_000}
				}
				s.run(faultAt + 12*time.Minute)

				if len(s.advisories) > 0 {
					first[s.advisories[0].Advice+"/"+s.advisories[0].Reason]++
				}
				steerAt := time.Duration(-1)
				for k, a := range s.advisories {
					if a.Advice != pathheal.AdviceSteer {
						continue
					}
					if steerAt < 0 {
						steerAt = s.advisoryAt[k] - faultAt
					}
					for _, alt := range a.Alternates {
						if member(alt.FlowLabel, m) == bad {
							t.Errorf("%d members, loss %.0f%%, run %d: a steer names label %#x on the lossy member", m, 100*loss, i, alt.FlowLabel)
						}
					}
				}
				if steerAt < 0 {
					t.Errorf("%d members, loss %.0f%%, run %d: no steer within 12 minutes of the fault: %v", m, 100*loss, i, reasons(s.advisories))
					continue
				}
				steered++
				sum += steerAt
				worst = max(worst, steerAt)
				if loss == 1.0 {
					if r := s.advisories[0].Reason; r == pathheal.ReasonNotPathSpecific || r == pathheal.ReasonNoHealthyAlternate {
						t.Errorf("%d members, run %d: the first advisory for a dead member says %s", m, i, r)
					}
				}
			}
			if steered > 0 {
				t.Logf("%d members, the flow's member loses %3.0f%%, %d runs: first advisory %v; steer after %v on average, %v at worst",
					m, 100*loss, runs, first, (sum / time.Duration(steered)).Round(time.Second), worst.Round(time.Second))
			}
		}
	}
}

// A label is healthy when none of its probes in the evaluated windows was
// lost, which is about 28 probes for a candidate. A path that loses 8 % of
// its packets passes that one time in ten. Other labels on the same member
// usually show the loss and hold the steer back, but not always, so a steer
// can name a mildly lossy path. This test measures how often, in a fabric
// where the flow's member loses 12 % (around the threshold, so the flow is
// advised again and again), another member loses 8 % and six are clean, and
// keeps the share from growing. The counts in the advisory stay true: see
// TestAdvisoriesMatchGroundTruth.
func TestAlternateOnAMildlyLossyMember(t *testing.T) {
	t.Parallel() // simulated time only
	runs := 20
	if brief() {
		runs = 4
	}
	const m, bad, lossy = 8, 3, 5
	steers, onLossy := 0, 0
	for seed := int64(1); seed <= int64(runs); seed++ {
		s := newSim(seed, defaultEngineConfig())
		dst := gid(20)
		s.flows = append(s.flows, &simFlow{dst: dst, label: labelOnMember(m, bad, 0)})
		for k := 1; k < 10; k++ {
			s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
		}
		s.fabric = func(p simProbe) simFate {
			if p.dst == dst {
				switch member(p.label, m) {
				case bad:
					if s.rng.Float64() < 0.12 {
						return simFate{lost: true}
					}
				case lossy:
					if s.rng.Float64() < 0.08 {
						return simFate{lost: true}
					}
				}
			}
			return simFate{rttNs: 20_000}
		}
		s.run(time.Hour)
		for _, a := range s.advisories {
			if a.Advice != pathheal.AdviceSteer {
				continue
			}
			steers++
			for _, alt := range a.Alternates {
				if mm := member(alt.FlowLabel, m); mm == lossy || mm == bad {
					onLossy++
					break
				}
			}
		}
	}
	t.Logf("%d flow-hours: %d steers, %d of them name an alternate on a lossy member", runs, steers, onLossy)
	if steers == 0 {
		t.Fatal("no steer: the scenario measures nothing")
	}
	if onLossy*100 > steers*15 {
		t.Errorf("%d of %d steers name an alternate on a lossy member, more than 15%%", onLossy, steers)
	}
}

// A destination that is down for hours, while the application keeps its
// queue pair, is given one turn of candidate labels after the other. The
// turns must replace labels, not pile them up: the first version of the
// turns kept every path of a destination for as long as a flow there
// awaited a decision, so the destination reached its bound of 256 labels
// after 1 h 40 min, its candidate probing stopped, and its advisories
// turned from "no healthy alternate" into "no alternate evidence".
func TestPathTableStaysBoundedForADestinationThatIsDown(t *testing.T) {
	t.Parallel() // simulated time only
	s := newSim(1, defaultEngineConfig())
	down := gid(20)
	s.flows = append(s.flows, &simFlow{dst: down, label: 0x4321})
	for k := 0; k < 9; k++ {
		s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
	}
	s.fabric = func(p simProbe) simFate {
		if p.dst == down && p.at >= 2*time.Minute {
			return simFate{lost: true}
		}
		return simFate{rttNs: 20_000}
	}
	hours := 3
	if brief() {
		hours = 2 // the old growth reached the bound after 1 h 40 min
	}
	most := 0
	for s.now < time.Duration(hours)*time.Hour {
		before := s.sent[kindCandidate]
		s.run(10 * time.Minute)
		paths := s.eng.Stats().Devices["mlx5_0"].Paths
		most = max(most, paths)
		if s.now >= 20*time.Minute && s.sent[kindCandidate] == before {
			t.Fatalf("t=%v: no candidate probe in the last 10 minutes; %d paths tracked", s.now, paths)
		}
	}
	// Ten flows, the candidates of the running turn and of the one before.
	t.Logf("most paths tracked in %d h: %d (10 flows)", hours, most)
	if most > 30 {
		t.Errorf("%d paths tracked for ten flows and one destination that is down, want at most 30", most)
	}
	if len(s.advisories) < hours*8 {
		t.Errorf("%d advisories in %d h, want one per cool-down", len(s.advisories), hours)
	}
	for i, a := range s.advisories {
		if a.Advice != pathheal.AdviceNone || a.Reason != pathheal.ReasonNoHealthyAlternate {
			t.Fatalf("advisory %d at %v: %s/%s, want none/%s for the whole time", i, s.advisoryAt[i], a.Advice, a.Reason, pathheal.ReasonNoHealthyAlternate)
		}
	}
}

// After hours of an old fault the table has room for a new one. Twenty
// destinations are down; an hour and three quarters later a flow to another
// destination loses one ECMP member of eight. It gets its steer as it would
// on a quiet host. With the first version of the turns the twenty
// destinations had filled the table of 4096 paths after an hour and a half,
// and the new flow got "no alternate evidence" for as long as it was
// watched.
func TestNewFaultIsAdvisedAfterHoursOfAnOldOne(t *testing.T) {
	t.Parallel() // simulated time only
	const m, bad, nDown = 8, 3, 20
	s := newSim(2, defaultEngineConfig())
	for d := 0; d < nDown; d++ {
		g := gid(20)
		g[13], g[14] = 9, byte(d)
		s.flows = append(s.flows, &simFlow{dst: g, label: uint32(0x4000 + d)})
	}
	for k := 0; k < 9; k++ {
		s.flows = append(s.flows, &simFlow{dst: gid(byte(30 + k)), label: uint32(0x5000 + k)})
	}
	victim := gid(99)
	const victimFrom = time.Hour + 45*time.Minute
	s.flows = append(s.flows, &simFlow{dst: victim, label: labelOnMember(m, bad, 0), from: victimFrom})
	s.fabric = func(p simProbe) simFate {
		if p.dst[13] == 9 && p.at >= 2*time.Minute {
			return simFate{lost: true} // the rack is down
		}
		if p.dst == victim && member(p.label, m) == bad {
			return simFate{lost: true}
		}
		return simFate{rttNs: 20_000}
	}
	var first *pathheal.Advisory
	var firstAt time.Duration
	s.onAdvisory = func(a pathheal.Advisory, at time.Duration) {
		if first == nil && a.Destination.GID == "fe80:0000:0000:0000:0000:0000:0000:0063" {
			first, firstAt = &a, at-victimFrom
		}
	}
	most := 0
	for s.now < victimFrom+6*time.Minute {
		s.run(5 * time.Minute)
		most = max(most, s.eng.Stats().Devices["mlx5_0"].Paths)
	}
	t.Logf("%d destinations down for 1 h 45 min: at most %d of 4096 paths tracked", nDown, most)
	if most > 600 {
		t.Errorf("%d paths tracked, want far fewer than the table holds", most)
	}
	if first == nil {
		t.Fatal("no advisory for the new flow within 6 minutes")
	}
	t.Logf("the new flow's first advisory: %s/%s after %v", first.Advice, first.Reason, firstAt.Round(time.Second))
	if first.Advice != pathheal.AdviceSteer || firstAt > 4*time.Minute {
		t.Errorf("the new flow's first advisory is %s/%s after %v, want a steer within 4 minutes", first.Advice, first.Reason, firstAt)
	}
}
