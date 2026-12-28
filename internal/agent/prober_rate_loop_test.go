package agent

import (
	"context"
	"math/rand"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// These tests run the whole probeLoop on the fake clock of testing/synctest. They
// check the bounds of specs/RATE_LIMITER.md on the sends themselves, and state the
// findings of that document: the ...Today tests describe behaviour that is known and
// not repaired, so a repair makes them fail.

const (
	loopInterval        = 120 * time.Millisecond
	loopServiceInterval = 20 * time.Millisecond
	loopServicePeriod   = 50 * time.Millisecond
	loopInterPeriod     = 480 * time.Millisecond
)

// sentProbe is one attempt to send.
type sentProbe struct {
	at     time.Time
	target int64
}

// loopRun is a Prober whose probeLoop runs.
type loopRun struct {
	prober *Prober
	mu     sync.Mutex
	sent   []sentProbe
}

// startLoop starts the probe loop of p. Each send takes as long as cost says.
func startLoop(t *testing.T, p *Prober, cost func() time.Duration) *loopRun {
	t.Helper()
	r := &loopRun{prober: p}
	p.transmit = func(_ [16]byte, qpn uint32, _ uint64, _ uint32, _ uint32) rdmabridge.SendResult {
		r.mu.Lock()
		r.sent = append(r.sent, sentProbe{time.Now(), int64(qpn)})
		r.mu.Unlock()
		time.Sleep(cost())
		return rdmabridge.SendResult{T1NS: 1, T2NS: 2}
	}
	p.start()
	p.wg.Add(1)
	go p.probeLoop(context.Background())
	return r
}

// stop ends the loop and returns what it sent.
func (r *loopRun) stop() []sentProbe {
	r.prober.Stop()
	return r.sent
}

func loopProber() *Prober {
	p := fakeProber(1)
	p.probeInterval = loopInterval
	p.SetServiceTracingRate(rateOf(loopServicePeriod), uint32(loopServiceInterval/time.Millisecond))
	p.SetPerTypeRateLimit(0, rateOf(loopInterPeriod))
	return p
}

// pinglistOf has targets 1 to mesh, and 101 to 100+inter. Those of the flows are 201
// and up.
func pinglistOf(mesh, inter int) []*controller_agent.PingTarget {
	return append(rateTargets(upTo(1, mesh), controller_agent.PinglistType_TOR_MESH),
		rateTargets(upTo(101, inter), controller_agent.PinglistType_INTER_TOR)...)
}

func flowsOf(n int) []*controller_agent.PingTarget {
	return rateTargets(upTo(201, n), controller_agent.PinglistType_SERVICE_TRACING)
}

func upTo(first int64, n int) []int64 {
	var out []int64
	for i := range int64(n) {
		out = append(out, first+i)
	}
	return out
}

func sentTo(sent []sentProbe, first, last int64) []time.Time {
	var out []time.Time
	for _, s := range sent {
		if first <= s.target && s.target <= last {
			out = append(out, s.at)
		}
	}
	return out
}

// intervalSince is the interval that a limiter should have from a time on.
type intervalSince struct {
	from     time.Time
	interval time.Duration
}

// checkAttempts checks AttemptBound: in any window, there are at most two sends more
// than intervals, by the shortest interval that was set in the window.
func checkAttempts(t *testing.T, kind string, at []time.Time, set []intervalSince) {
	t.Helper()
	for i := range at {
		for j := i + 2; j < min(len(at), i+40); j++ {
			fastest := time.Duration(1<<62 - 1)
			for k, s := range set {
				if !s.from.After(at[j]) && (k == len(set)-1 || !set[k+1].from.Before(at[i])) {
					fastest = min(fastest, s.interval)
				}
			}
			if got, want := at[j].Sub(at[i]), time.Duration(j-i-1)*(fastest-rateRounding); got < want {
				t.Fatalf("%s: %d sends within %v, with an interval of %v", kind, j-i+1, got, fastest)
			}
		}
	}
}

// checkVisits checks PerTargetBound for every target in sent.
func checkVisits(t *testing.T, sent []sentProbe, interval func(target int64) time.Duration) {
	t.Helper()
	byTarget := map[int64][]time.Time{}
	for _, s := range sent {
		byTarget[s.target] = append(byTarget[s.target], s.at)
	}
	for target, at := range byTarget {
		for i := range at {
			for j := i + 2; j < min(len(at), i+40); j++ {
				if got, want := at[j].Sub(at[i]), time.Duration(j-i-1)*interval(target); got < want {
					t.Fatalf("target %d: %d probes within %v", target, j-i+1, got)
				}
			}
		}
	}
}

// TestProbeLoopKeepsRates changes the pinglist, the flows, the caps and the multiplier
// at random times, from goroutines of their own, while the loop runs.
func TestProbeLoopKeepsRates(t *testing.T) {
	for seed := range int64(20) {
		synctest.Test(t, func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			costs := rand.New(rand.NewSource(seed + 1000))
			p := loopProber()
			mesh, inter, slow, interPeriod := 1+rng.Intn(4), 1+rng.Intn(3), 1.0, loopInterPeriod
			var meshSet, interSet, flowSet []intervalSince
			note := func() {
				now := time.Now()
				meshSet = append(meshSet, intervalSince{now, time.Duration(float64(loopInterval) * slow / float64(mesh))})
				interSet = append(interSet, intervalSince{now, time.Duration(float64(interPeriod) * slow / float64(inter))})
				flowSet = append(flowSet, intervalSince{now, time.Duration(float64(loopServicePeriod) * slow)})
			}
			p.UpdateTargets(pinglistOf(mesh, inter))
			p.UpdateServiceTargets(flowsOf(3), nil)
			note()
			run := startLoop(t, p, func() time.Duration { return time.Duration(costs.Intn(3000)) * time.Microsecond })

			for range 60 {
				time.Sleep(time.Duration(rng.Intn(400_000)) * time.Microsecond)
				switch rng.Intn(4) {
				case 0:
					mesh, inter = 1+rng.Intn(4), 1+rng.Intn(3)
					p.UpdateTargets(pinglistOf(mesh, inter))
				case 1:
					p.UpdateServiceTargets(flowsOf(rng.Intn(6)), nil)
				case 2:
					interPeriod = []time.Duration{loopInterval, loopInterPeriod}[rng.Intn(2)]
					p.SetPerTypeRateLimit(0, rateOf(interPeriod))
				case 3:
					mult := throttleLadder[rng.Intn(len(throttleLadder))]
					slow = 1 / mult
					p.SetRateMultiplier(mult)
				}
				note()
			}
			// The load ends: every target gets its full rate again.
			mesh, inter, slow, interPeriod = 3, 2, 1, loopInterPeriod
			p.SetRateMultiplier(1)
			p.SetPerTypeRateLimit(0, rateOf(interPeriod))
			p.UpdateTargets(pinglistOf(mesh, inter))
			p.UpdateServiceTargets(flowsOf(4), nil)
			note()
			// Longer than any sleep and any interval of before.
			time.Sleep(stalePendingCleanupPeriod)
			from := time.Now()
			const long = 20 * time.Second
			time.Sleep(long)
			sent := run.stop()

			checkAttempts(t, "ToR-mesh", sentTo(sent, 1, 100), meshSet)
			checkAttempts(t, "inter-ToR", sentTo(sent, 101, 200), interSet)
			checkAttempts(t, "service", sentTo(sent, 201, 300), flowSet)
			checkVisits(t, sent, func(target int64) time.Duration {
				if target > 200 {
					return loopServiceInterval
				}
				return loopInterval
			})
			late := slices.DeleteFunc(slices.Clone(sent), func(s sentProbe) bool { return s.at.Before(from) })
			for target, period := range map[int64]time.Duration{
				1: loopInterval, 2: loopInterval, 3: loopInterval, 101: loopInterPeriod, 102: loopInterPeriod,
				201: 4 * loopServicePeriod, 204: 4 * loopServicePeriod,
			} {
				// A send that is late moves the next ones, by up to 3 ms each.
				got, want := len(sentTo(late, target, target)), int(long/period)
				if got < want*85/100 || got > want+2 {
					t.Errorf("seed %d: target %d got %d probes in %v, want about %d", seed, target, got, long, want)
				}
			}
		})
	}
}

// TestSendAfterLastTargetToday: a pinglist update takes all targets of a kind away
// between the refresh of the passes and the look at the limiters. The limiter is then
// off, and the next probe of the old pass goes out before its slot. The pass after that
// has the new list, so there is one such probe for each update.
func TestSendAfterLastTargetToday(t *testing.T) {
	p := loopProber()
	p.UpdateTargets(pinglistOf(3, 0)) // one send every 40 ms
	passes := [...]sendPass{{ptype: controller_agent.PinglistType_TOR_MESH}}
	var seen seenGens
	now := time.Unix(1_000_000, 0)

	pass, wait := p.nextSend(passes[:], &seen, now)
	if pass == nil || wait != 0 {
		t.Fatalf("the first probe has to wait for %v", wait)
	}
	pass.next++
	p.reserveSend(pass.ptype, now)

	now = now.Add(time.Millisecond)
	p.refreshPasses(passes[:], &seen, now)
	if _, wait = p.chooseSend(passes[:], now); wait != 39*time.Millisecond {
		t.Fatalf("the second probe has to wait for %v, want 39ms", wait)
	}
	p.UpdateTargets(nil)
	pass, wait = p.chooseSend(passes[:], now)
	if pass == nil || wait != 0 {
		t.Fatalf("the prober waits for %v: the finding is repaired, so change specs/RATE_LIMITER.md", wait)
	}
	pass.next++
	// If the targets come back before the slot is booked, the debt is not lost.
	p.UpdateTargets(pinglistOf(3, 0))
	p.reserveSend(pass.ptype, now)
	if got, want := p.sendDelay(pass.ptype, now), 79*time.Millisecond; got != want {
		t.Errorf("the next slot comes in %v, want %v", got, want)
	}
	if pass, _ = p.nextSend(passes[:], &seen, now); pass != nil {
		t.Error("the prober sends more than one probe of the old pass")
	}
}

// TestSlowSendsStarveNoKind: when every send takes as long as the interval of the ToR
// mesh, or longer, a mesh target is ready at every look. The other kinds still get their
// turns.
func TestSlowSendsStarveNoKind(t *testing.T) {
	for _, cost := range []time.Duration{39 * time.Millisecond, 40 * time.Millisecond, 200 * time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			p := loopProber()
			p.UpdateTargets(pinglistOf(3, 1)) // the mesh: one send every 40 ms
			p.UpdateServiceTargets(flowsOf(1), nil)
			run := startLoop(t, p, func() time.Duration { return cost })
			time.Sleep(time.Minute)
			sent := run.stop()
			mesh, inter, flows := sentTo(sent, 1, 100), sentTo(sent, 101, 200), sentTo(sent, 201, 300)
			t.Logf("sends of %v: %d to the mesh, %d to the other ToR, %d to the flow", cost, len(mesh), len(inter), len(flows))
			for _, kind := range []struct {
				name     string
				at       []time.Time
				interval time.Duration // without slow sends
			}{{"mesh", mesh, loopInterval / 3}, {"other ToR", inter, loopInterPeriod}, {"flow", flows, loopServicePeriod}} {
				at := kind.at
				// The slot can come during a send, and then each other kind has one turn.
				limit := kind.interval + 3*cost
				for i := 1; i < len(at); i++ {
					if gap := at[i].Sub(at[i-1]); gap > limit {
						t.Errorf("sends of %v: %v between two probes to the %s, want at most %v", cost, gap, kind.name, limit)
						break
					}
				}
				if len(at) < 2 {
					t.Errorf("sends of %v: %d probes to the %s", cost, len(at), kind.name)
				}
			}
		})
	}
}

// TestUpdateDelaysPassToday: an update cuts the ToR-mesh pass. Until its interval ends,
// the loop has forgotten that the mesh has targets, and sleeps until the slot of
// another kind.
func TestUpdateDelaysPassToday(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := fakeProber(1)
		p.probeInterval = 500 * time.Millisecond // the shipped configuration
		p.SetPerTypeRateLimit(10, 1)
		p.SetRateMultiplier(minThrottleMultiplier)
		p.UpdateTargets(pinglistOf(20, 1)) // 0.25 s for each send to the mesh, 10 s to the other ToR
		run := startLoop(t, p, func() time.Duration { return 0 })
		time.Sleep(4800 * time.Millisecond) // the second pass of the mesh began at 4.75 s
		p.UpdateTargets(pinglistOf(20, 1))
		time.Sleep(30 * time.Second)
		mesh := sentTo(run.stop(), 1, 100)
		var longest time.Duration
		for i := 1; i < len(mesh); i++ {
			longest = max(longest, mesh[i].Sub(mesh[i-1]))
		}
		t.Logf("longest pause of the mesh: %v", longest)
		if longest < 5*time.Second || longest > stalePendingCleanupPeriod+500*time.Millisecond {
			t.Errorf("longest pause of the mesh: %v, want between 5 s and 10.5 s", longest)
		}
	})
}

// TestTwoProbesWithinIntervalToday: a refresh of the pinglist starts a new pass, so a
// target that was late in the old pass and is early in the new one gets two probes
// within the interval.
func TestTwoProbesWithinIntervalToday(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := loopProber()
		list := pinglistOf(3, 0)
		p.UpdateTargets(list)
		run := startLoop(t, p, func() time.Duration { return 0 })
		time.Sleep(90 * time.Millisecond) // targets 1, 2, 3 at 0, 40 and 80 ms
		list = slices.Clone(list)         // the prober keeps the slice that it was given
		slices.Reverse(list)
		p.UpdateTargets(list)
		time.Sleep(loopInterval)
		at := sentTo(run.stop(), 3, 3)
		if len(at) < 2 || at[1].Sub(at[0]) >= loopInterval {
			t.Fatalf("probes to target 3 at %v, want two within %v", at, loopInterval)
		}
	})
}
