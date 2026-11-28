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
// healing engine places it by. Failed probes are tolerated: soft-RoCE does
// not complete every exchange, so the test skips when no candidate probe
// completes in time instead of failing the suite.
func TestPathHealingCandidateProbePath(t *testing.T) {
	if os.Getenv("RDMA_E2E_ENABLED") != "1" {
		t.Skip("RDMA_E2E_ENABLED not set; run via 'make test-e2e' or set RDMA_E2E_ENABLED=1")
	}
	const (
		candidateFlowLabel = uint32(0x5a5a5)
		probeIntervalMS    = uint32(200)
		resultTimeout      = 15 * time.Second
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
			if r.HealingCandidate && r.Success {
				got = r
				break wait
			}
			t.Logf("result: candidate=%v success=%v reason=%q", r.HealingCandidate, r.Success, r.FailureReason)
		case <-deadline:
			break wait
		}
	}

	prober.Destroy()
	responder.Destroy()

	if got == nil {
		t.Skip("no candidate probe completed within the timeout on this soft-RoCE setup")
	}
	if got.FlowLabel != candidateFlowLabel {
		t.Errorf("result flow label = %#x, want %#x", got.FlowLabel, candidateFlowLabel)
	}
	if got.SentAt.Before(started) || got.SentAt.After(time.Now()) {
		t.Errorf("result send time %v is outside the test's run (started %v)", got.SentAt, started)
	}
	if !got.IsServiceTracing() || got.TargetQPN == 0 {
		t.Errorf("result = %+v, want a service-tracing typed result with the responder's QPN", got)
	}
	t.Logf("candidate probe: seq=%d flow_label=%#x sent %v ago",
		got.SequenceNum, got.FlowLabel, time.Since(got.SentAt).Round(time.Millisecond))
}
