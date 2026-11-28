// Tests for the path-healing candidate pass of the probe loop: it exists
// only when enabled, has an aggregate rate and an interval of its own, never
// slows the other passes, and marks its results.
package agent

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

func healingTargets(n int) []*controller_agent.PingTarget {
	out := make([]*controller_agent.PingTarget, n)
	for i := range out {
		out[i] = &controller_agent.PingTarget{
			TargetGid:      fmt.Sprintf("fe80::c%d", i),
			TargetQpn:      uint32(300 + i),
			FlowLabel:      uint32(0x2000 + i),
			FlowLabelCount: 1,
			PinglistType:   controller_agent.PinglistType_SERVICE_TRACING,
		}
	}
	return out
}

// TestHealingPass_AbsentUnlessEnabled is the prober's part of "off by
// default changes nothing": without SetHealingProbeRate the probe loop has
// the three passes it always had and never probes a candidate target.
func TestHealingPass_AbsentUnlessEnabled(t *testing.T) {
	tor := typedTargets(controller_agent.PinglistType_TOR_MESH, "tor", 2)
	p := newSimProber(500*time.Millisecond, tor, nil)
	passes := p.newPasses()
	want := []controller_agent.PinglistType{
		controller_agent.PinglistType_TOR_MESH,
		controller_agent.PinglistType_INTER_TOR,
		controller_agent.PinglistType_SERVICE_TRACING,
	}
	if len(passes) != len(want) {
		t.Fatalf("%d passes without path healing, want %d", len(passes), len(want))
	}
	for i, ps := range passes {
		if ps.ptype != want[i] {
			t.Errorf("pass %d has type %v, want %v", i, ps.ptype, want[i])
		}
	}

	cand := healingTargets(3)
	p.UpdateHealingTargets(cand) // nothing enabled the pass
	sends := simSchedule(t, p, 5*time.Second, nil)
	for _, tg := range cand {
		if n := len(sends[tg.GetTargetGid()]); n != 0 {
			t.Errorf("candidate %s probed %d times without the pass enabled", tg.GetTargetGid(), n)
		}
	}
	assertRate(t, sends, tor, 5*time.Second, 2, "tor-mesh")

	p.SetHealingProbeRate(10, time.Second)
	if n := len(p.newPasses()); n != 4 {
		t.Fatalf("%d passes with path healing, want 4", n)
	}
}

// TestHealingPass_RateAndInterval verifies the two limits of the candidate
// pass: with few candidates the interval paces each of them, with many the
// aggregate cap does; the other passes keep their rates either way.
func TestHealingPass_RateAndInterval(t *testing.T) {
	tor := typedTargets(controller_agent.PinglistType_TOR_MESH, "tor", 2)
	svc := serviceTargets(5)
	const dur = 20 * time.Second

	t.Run("interval paces few candidates", func(t *testing.T) {
		cand := healingTargets(4)
		p := newSimProber(500*time.Millisecond, tor, nil)
		p.SetServiceTracingRate(100, 10)
		p.UpdateServiceTargets(svc, nil)
		p.SetHealingProbeRate(20, time.Second)
		p.UpdateHealingTargets(cand)
		sends := simSchedule(t, p, dur, nil)
		// One pass per second in a new random order and with random gaps:
		// about one probe per second and candidate (see
		// TestHealingPass_SpreadsTheProbesOfAPass).
		for _, tg := range cand {
			if n := len(sends[tg.GetTargetGid()]); n < 16 || n > 21 {
				t.Errorf("candidate %s: %d probes in %v, want 16 to 21", tg.GetTargetGid(), n, dur)
			}
		}
		assertServiceRate(t, sends, svc, dur, 100)
		assertRate(t, sends, tor, dur, 2, "tor-mesh")
	})

	t.Run("aggregate cap paces many candidates", func(t *testing.T) {
		cand := healingTargets(40)
		p := newSimProber(500*time.Millisecond, tor, nil)
		p.SetServiceTracingRate(100, 10)
		p.UpdateServiceTargets(svc, nil)
		p.SetHealingProbeRate(20, time.Second)
		p.UpdateHealingTargets(cand)
		sends := simSchedule(t, p, dur, nil)
		assertServiceRate(t, sends, cand, dur, 20) // 20 probes/s shared by 40 labels
		assertServiceRate(t, sends, svc, dur, 100)
		assertRate(t, sends, tor, dur, 2, "tor-mesh")
	})

	t.Run("self-protection scales the cap", func(t *testing.T) {
		cand := healingTargets(40)
		p := newSimProber(500*time.Millisecond, nil, nil)
		p.SetHealingProbeRate(20, time.Second)
		p.UpdateHealingTargets(cand)
		p.SetRateMultiplier(0.5)
		sends := simSchedule(t, p, dur, nil)
		assertServiceRate(t, sends, cand, dur, 10)
	})
}

// TestHealingPass_SpreadsTheProbesOfAPass verifies that the candidate labels
// are not probed back to back: the probes of a pass are at least half the
// mean gap apart, every label is still probed about once per interval, and
// the instants at which one label is probed drift over the whole interval
// instead of repeating at one phase of it. Path healing compares the labels
// of a destination, so they must not all sample the network at the same
// instants, nor at instants that repeat with the interval.
func TestHealingPass_SpreadsTheProbesOfAPass(t *testing.T) {
	for _, tc := range []struct {
		name       string
		candidates int
		pps        float64
	}{
		{"4 candidates", 4, 100},
		{"25 candidates", 25, 100},
		{"100 candidates, as many as the rate pays for", 100, 100},
		{"100 candidates, rate to spare", 100, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const interval = time.Second
			const dur = 400 * time.Second
			cand := healingTargets(tc.candidates)
			p := newSimProber(500*time.Millisecond, nil, nil)
			p.SetHealingProbeRate(tc.pps, interval)
			p.UpdateHealingTargets(cand)
			sends := simSchedule(t, p, dur, nil)

			var all []time.Time
			total := 0
			for _, tg := range cand {
				total += len(sends[tg.GetTargetGid()])
			}
			t.Logf("%.3f probes per interval and candidate", float64(total)/float64(tc.candidates)/dur.Seconds())
			for _, tg := range cand {
				got := sends[tg.GetTargetGid()]
				all = append(all, got...)
				// About one probe per interval: a pass whose random gaps
				// add up to less than the interval waits for it, one whose
				// gaps add up to more is not made up for.
				if rate := float64(len(got)) / dur.Seconds(); rate < 0.85 || rate > 1.0 {
					t.Errorf("candidate %s: %.2f probes per interval, want 0.85 to 1", tg.GetTargetGid(), rate)
				}
				// The phase of the label's probes within the interval.
				var buckets [10]int
				for _, at := range got {
					buckets[at.UnixNano()%int64(interval)*10/int64(interval)]++
				}
				for i, n := range buckets {
					if share := float64(n) / float64(len(got)); share < 0.04 || share > 0.2 {
						t.Errorf("candidate %s: %.0f%% of its probes fall into tenth %d of the interval, want about 10%%: %v",
							tg.GetTargetGid(), 100*share, i, buckets)
						break
					}
				}
			}
			sort.Slice(all, func(i, j int) bool { return all[i].Before(all[j]) })
			// Half the mean gap, or the rate cap when that is the wider one.
			least := max(interval/time.Duration(tc.candidates)/2, time.Duration(float64(time.Second)/tc.pps))
			closest := time.Hour
			for i := 1; i < len(all); i++ {
				closest = min(closest, all[i].Sub(all[i-1]))
			}
			if closest < least-time.Microsecond {
				t.Errorf("two candidate probes were sent %v apart, want at least %v", closest, least)
			}
		})
	}
}

// TestHealingPass_ChurnDoesNotStarveOtherPasses verifies that replacing the
// candidates restarts only the candidate pass.
func TestHealingPass_ChurnDoesNotStarveOtherPasses(t *testing.T) {
	tor := typedTargets(controller_agent.PinglistType_TOR_MESH, "tor", 4)
	svc := serviceTargets(3)
	p := newSimProber(500*time.Millisecond, tor, nil)
	p.SetServiceTracingRate(30, 100)
	p.UpdateServiceTargets(svc, nil)
	p.SetHealingProbeRate(20, time.Second)

	const dur = 20 * time.Second
	var last time.Time
	sends := simSchedule(t, p, dur, func(now time.Time) {
		if now.Sub(last) >= 100*time.Millisecond {
			p.UpdateHealingTargets(healingTargets(4))
			last = now
		}
	})
	assertRate(t, sends, tor, dur, 2, "tor-mesh")
	assertServiceRate(t, sends, svc, dur, 30)
}

// TestHealingResults_Marked verifies that every way a probe ends (both
// ACKs, timeout, send failure) reports when the probe was sent and whether
// it was a candidate, and that a candidate never feeds the stale-target
// streak behind the early pinglist refresh.
func TestHealingResults_Marked(t *testing.T) {
	target := healingTargets(1)[0]
	sent := time.Now().Add(-2 * stalePendingTimeout)

	for _, candidate := range []bool{true, false} {
		// Both ACKs.
		p := fakeProber(4)
		pp := &pendingProbe{target: target, meas: probe.NewPendingMeasurement(), createdAt: sent, candidate: candidate}
		pp.meas.ApplySend(1, 100)
		pp.meas.ApplyFirstAck(1000, 2400)
		pp.meas.ApplySecondAck(1000, 1300, 2500)
		if r := p.finalizeIfCompleteLocked(1, pp); r == nil || r.HealingCandidate != candidate || !r.SentAt.Equal(sent) {
			t.Fatalf("candidate=%v: completed result = %+v", candidate, r)
		}

		// Timeouts: three in a row to a current pinglist target.
		p = fakeProber(4)
		p.UpdateTargets([]*controller_agent.PingTarget{target})
		for seq := uint64(1); seq <= staleTargetTimeoutStreak; seq++ {
			p.pending[seq] = &pendingProbe{target: target, meas: probe.NewPendingMeasurement(), createdAt: sent, candidate: candidate}
		}
		p.cleanupStalePending()
		for i := 0; i < staleTargetTimeoutStreak; i++ {
			if r := <-p.resultChan; r.FailureReason != probe.FailureTimeout || r.HealingCandidate != candidate || !r.SentAt.Equal(sent) {
				t.Fatalf("candidate=%v: timed-out result = %+v", candidate, r)
			}
		}
		select {
		case <-p.RefreshHint():
			if candidate {
				t.Error("candidate timeouts requested a pinglist refresh")
			}
		default:
			if !candidate {
				t.Error("pinglist timeouts did not request a pinglist refresh (the control case)")
			}
		}

		// Send failure: a null bridge handle fails without RDMA hardware.
		p = fakeProber(4)
		p.queue = &rdmabridge.Queue{}
		before := time.Now()
		p.sendProbe(target, 0, nil, candidate)
		if r := <-p.resultChan; r.FailureReason != probe.FailureSendError || r.HealingCandidate != candidate || r.SentAt.Before(before) {
			t.Fatalf("candidate=%v: send-failure result = %+v", candidate, r)
		}
	}
}
