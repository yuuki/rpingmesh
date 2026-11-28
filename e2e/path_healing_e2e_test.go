// Path healing end-to-end test. It runs in the privileged soft-RoCE
// container of `make test-e2e` and skips elsewhere.
package e2e_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// TestPathHealingCandidateProbePath verifies the prober's candidate pass on
// a real queue: a candidate target (the remote RNIC of a traced flow with a
// flow label no flow uses) is probed through the agent's UD queue, and its
// result carries the label, the candidate mark and the send time the path
// healing engine places it by. A failed probe is tolerated: soft-RoCE does
// not complete every exchange, and a timed-out result carries the same
// fields.
func TestPathHealingCandidateProbePath(t *testing.T) {
	if os.Getenv("RDMA_E2E_ENABLED") != "1" {
		t.Skip("RDMA_E2E_ENABLED not set; run via 'make test-e2e' or set RDMA_E2E_ENABLED=1")
	}
	const (
		candidateFlowLabel = uint32(0x5a5a5)
		probeIntervalMS    = uint32(200)
		// A lost probe is reported up to 41 s after it was sent.
		resultTimeout = 50 * time.Second
	)

	rdmaCtx, err := rdmabridge.Init()
	if err != nil {
		t.Fatalf("rdmabridge.Init: %v", err)
	}
	defer rdmaCtx.Destroy()

	proberDev, err := rdmaCtx.OpenDeviceByName(proberDeviceName, gidIndex, testServiceLevel, testTrafficClass)
	if err != nil {
		t.Fatalf("open prober device %q: %v", proberDeviceName, err)
	}
	defer proberDev.Close()
	responderDev, err := rdmaCtx.OpenDeviceByName(responderDeviceName, gidIndex, testServiceLevel, testTrafficClass)
	if err != nil {
		t.Fatalf("open responder device %q: %v", responderDeviceName, err)
	}
	defer responderDev.Close()

	proberRing, err := rdmabridge.NewEventRing(eventRingCapacity)
	if err != nil {
		t.Fatalf("create prober ring: %v", err)
	}
	defer proberRing.Destroy()
	responderRing, err := rdmabridge.NewEventRing(eventRingCapacity)
	if err != nil {
		t.Fatalf("create responder ring: %v", err)
	}
	defer responderRing.Destroy()

	prober, err := agent.NewProber(proberDev, proberRing, probeIntervalMS)
	if err != nil {
		t.Fatalf("NewProber: %v", err)
	}
	responder, err := agent.NewResponder(responderDev, responderRing)
	if err != nil {
		t.Fatalf("NewResponder: %v", err)
	}

	prober.SetHealingProbeRate(20, 200*time.Millisecond)
	prober.UpdateHealingTargets([]*controller_agent.PingTarget{{
		TargetGid:        responderDev.Info.GID,
		TargetQpn:        responder.GetQueueInfo().QPN,
		TargetIp:         responderDev.Info.IPAddr,
		TargetHostname:   "e2e-responder",
		TargetTorId:      "tor-e2e-target",
		TargetDeviceName: responderDev.Info.DeviceName,
		FlowLabel:        candidateFlowLabel,
		FlowLabelCount:   1,
		PinglistType:     controller_agent.PinglistType_SERVICE_TRACING,
	}})

	ctx, cancel := context.WithTimeout(context.Background(), resultTimeout+10*time.Second)
	defer cancel()
	started := time.Now()
	if err := responder.Start(ctx); err != nil {
		t.Fatalf("responder.Start: %v", err)
	}
	if err := prober.Start(ctx); err != nil {
		t.Fatalf("prober.Start: %v", err)
	}

	var got *probe.ProbeResult
	deadline := time.After(resultTimeout)
wait:
	for {
		select {
		case r, ok := <-prober.Results():
			if !ok {
				break wait
			}
			// Prefer a completed probe, but any candidate result will do.
			if r.HealingCandidate && (got == nil || r.Success) {
				got = r
			}
			if got != nil && got.Success {
				break wait
			}
		case <-deadline:
			break wait
		}
	}

	prober.Destroy()
	responder.Destroy()

	if got == nil {
		t.Fatal("no result of a candidate probe within the timeout")
	}
	if got.FlowLabel != candidateFlowLabel {
		t.Errorf("result flow label = %#x, want %#x", got.FlowLabel, candidateFlowLabel)
	}
	if got.SentAt.Before(started) || got.SentAt.After(time.Now()) {
		t.Errorf("result send time %v is outside the test's run (started %v)", got.SentAt, started)
	}
	t.Logf("candidate probe: seq=%d flow_label=%#x success=%v reason=%q sent %v ago",
		got.SequenceNum, got.FlowLabel, got.Success, got.FailureReason, time.Since(got.SentAt).Round(time.Millisecond))
}
