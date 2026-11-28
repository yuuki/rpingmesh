package pathheal_test

// Scenarios on the second prober model (probermodel_test.go): a consumer
// that follows the advice, many flows behind one failed path, small fabrics,
// many destinations at once. Each began as a finding of the review of the
// engine's first version.

import (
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
	}{
		{"one member fails", false},
		{"the member that carries the connection is slow", true},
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
			s.fabric = func(p simProbe) simFate {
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
				if a.Advice != pathheal.AdviceSteer || a.Flow.FlowLabel != current.label {
					return
				}
				// The consumer reconnects the queue pair with the first alternate.
				current.to = at
				next := &simFlow{dst: dst, label: a.Alternates[0].FlowLabel, from: at}
				s.flows = append(s.flows, next)
				current = next
				moves = append(moves, at)
			}
			s.run(30 * time.Minute)

			if !tc.selfInflicted {
				if len(moves) != 1 {
					t.Errorf("the connection was steered %d times (at %v), want once: its new path is healthy", len(moves), moves)
				}
				return
			}
			if len(moves) < 3 {
				t.Fatalf("the connection was steered %d times in 30 minutes (at %v): the scenario does not exercise the cool-down", len(moves), moves)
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
	runs := 60
	if testing.Short() {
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
// 25, 100 and 190 destinations behind that member. The numbers are the ones
// docs/design/ecmp-path-healing.md states ("Latency"); the bounds keep them
// from growing unnoticed. One RNIC probes the candidates of 25 destinations
// at a time at the default rate, so more destinations than that take turns.
func TestTimeToFirstAdvisory(t *testing.T) {
	const m, bad = 8, 3
	const faultAt = 3 * time.Minute
	for _, tc := range []struct {
		destinations      int
		maxMean, maxWorst time.Duration
		short             bool
	}{
		{1, 150 * time.Second, 150 * time.Second, true},
		{25, 170 * time.Second, 200 * time.Second, true},
		{100, 5 * time.Minute, 8 * time.Minute, false},
		{190, 8 * time.Minute, 14 * time.Minute, false},
	} {
		if testing.Short() && !tc.short {
			continue
		}
		s := newSim(17, defaultEngineConfig())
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
		kinds := map[string]int{}
		s.onAdvisory = func(a pathheal.Advisory, at time.Duration) {
			if _, ok := first[a.Destination.GID]; !ok {
				first[a.Destination.GID] = at - faultAt
				kinds[a.Advice+"/"+a.Reason]++
			}
		}
		s.run(faultAt + tc.maxWorst + time.Minute)

		var worst, sum time.Duration
		for _, d := range first {
			worst = max(worst, d)
			sum += d
		}
		if len(first) != tc.destinations {
			t.Errorf("%d destinations: only %d got an advisory within %v", tc.destinations, len(first), tc.maxWorst+time.Minute)
			continue
		}
		mean := sum / time.Duration(len(first))
		t.Logf("%3d destinations behind the failed member: first advisory after %v on average, %v at worst; %v",
			tc.destinations, mean.Round(time.Second), worst.Round(time.Second), kinds)
		if mean > tc.maxMean || worst > tc.maxWorst {
			t.Errorf("%d destinations: mean %v (bound %v), worst %v (bound %v)", tc.destinations, mean, tc.maxMean, worst, tc.maxWorst)
		}
		if n := kinds[pathheal.AdviceSteer+"/"+pathheal.ReasonHealthyAlternates]; n != tc.destinations {
			t.Errorf("%d destinations: the first advisory was a steer for %d of them: %v", tc.destinations, n, kinds)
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
	refreshes := []int{31, 52, 73}
	phases := []int{0, 4, 8}
	if testing.Short() {
		refreshes, phases = []int{31, 73}, []int{0, 6}
	}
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
