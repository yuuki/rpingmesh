// Tests for the path-healing candidate pass of the probe loop: it exists
// only when enabled, has an aggregate rate and an interval of its own, never
// slows the other passes, and marks its results.
package agent

import (
	"fmt"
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
		// One pass per second in a new random order: one probe per second
		// and candidate, not evenly spaced.
		for _, tg := range cand {
			if n := len(sends[tg.GetTargetGid()]); n < 19 || n > 21 {
				t.Errorf("candidate %s: %d probes in %v, want ~20", tg.GetTargetGid(), n, dur)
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
