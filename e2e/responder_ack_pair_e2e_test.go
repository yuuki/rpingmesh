package e2e_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
)

// TestResponderAckPairBurst sends bursts of probes, each larger than the
// responder queue's 32 send slots, back to back at an agent.Responder and
// requires both ACKs for every probe. The responder answers with
// Queue.SendAckPair, which returns once the first ACK is posted and leaves
// the second ACK to the CQ poller, so this exercises the asynchronous path:
// T4 stamped into the staged second ACK from the first ACK's completion,
// slot reuse for the second ACK, and the responder's wait for a free slot
// when every slot is in flight. It runs in event and busy CQ poll modes,
// since the second ACK is posted from the poller thread in both.
func TestResponderAckPairBurst(t *testing.T) {
	if os.Getenv("RDMA_E2E_ENABLED") != "1" {
		t.Skip("RDMA_E2E_ENABLED not set; run via 'make test-e2e' or set RDMA_E2E_ENABLED=1")
	}
	for _, tc := range []struct {
		name string
		mode int
	}{
		{name: "event", mode: rdmabridge.CQPollEvent},
		{name: "busy", mode: rdmabridge.CQPollBusy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runResponderAckPairBurst(t, tc.mode)
		})
	}
}

// ackPair collects the two ACKs of one probe as seen by the prober.
type ackPair struct {
	first, second *rdmabridge.CompletionEvent
}

func runResponderAckPairBurst(t *testing.T, mode int) {
	const (
		numProbes = 256
		// Each probe can return two ACKs before the prober's CQ poller
		// runs again. UD silently drops datagrams without a posted receive,
		// even if the Go event ring has room (issue #119).
		burstSize = rdmabridge.InitialRecvBuffers / 2
		// Large enough that the burst cannot overflow either ring: this
		// test is about the ACK path, not ring sizing.
		ringCapacity = 4096
		burstTimeout = 20 * time.Second // shared across all bursts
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
	proberDev.CQPollMode = mode

	responderDev, err := rdmaCtx.OpenDeviceByName(responderDeviceName, gidIndex, testServiceLevel, testTrafficClass)
	if err != nil {
		t.Fatalf("open responder device %q: %v", responderDeviceName, err)
	}
	defer responderDev.Close()
	responderDev.CQPollMode = mode

	proberRing, err := rdmabridge.NewEventRing(ringCapacity)
	if err != nil {
		t.Fatalf("create prober ring: %v", err)
	}
	defer proberRing.Destroy()
	responderRing, err := rdmabridge.NewEventRing(ringCapacity)
	if err != nil {
		t.Fatalf("create responder ring: %v", err)
	}
	defer responderRing.Destroy()

	proberQueue, err := proberDev.CreateQueue(rdmabridge.QueueTypeSender, proberRing)
	if err != nil {
		t.Fatalf("create prober queue: %v", err)
	}
	defer proberQueue.Destroy()

	responder, err := agent.NewResponder(responderDev, responderRing)
	if err != nil {
		t.Fatalf("NewResponder: %v", err)
	}
	defer responder.Destroy()
	responderInfo := responder.GetQueueInfo()

	responderGID, err := probe.ParseGID(responderDev.Info.GID)
	if err != nil {
		t.Fatalf("parse responder GID %q: %v", responderDev.Info.GID, err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), burstTimeout)
	if err := responder.Start(ctx); err != nil {
		cancel()
		t.Fatalf("responder.Start: %v", err)
	}

	acks := make(chan rdmabridge.CompletionEvent, 2*burstSize)
	pollerDone := startEventPoller(ctx, proberQueue, proberRing, func(ev rdmabridge.CompletionEvent) {
		if ev.IsSend || !ev.IsAck || ev.Status != 0 {
			return
		}
		select {
		case acks <- ev:
		case <-ctx.Done():
		}
	})
	defer func() {
		cancel()
		stats := <-pollerDone // join before destroying the ring
		peak := responderRing.TakeMaxOccupancy()
		if t.Failed() {
			t.Logf("prober: cq_events=%t eventfd=%t wakeups=%d poller_error=%v ring_peak=%d drops=%d",
				proberQueue.Info.UsesCQEvents, stats.usingEventFD, stats.wakeups, stats.err,
				proberRing.TakeMaxOccupancy(), proberRing.DropCount())
			t.Logf("responder: cq_events=%t ring_peak=%d drops=%d",
				responderInfo.UsesCQEvents, peak, responderRing.DropCount())
		} else if peak == 0 || peak > responderRing.Capacity() {
			t.Errorf("responder ring max occupancy = %d, want 1..%d", peak, responderRing.Capacity())
		}
	}()

	const seqBase = uint64(0x5eed) << 32
	var pairs [numProbes]ackPair
	for start := 0; start < numProbes; start += burstSize {
		end := min(start+burstSize, numProbes)
		for i := start; i < end; i++ {
			res := proberQueue.SendProbe(responderGID, responderInfo.QPN, seqBase+uint64(i), 0, probeTimeoutMS)
			if res.Error != nil {
				t.Fatalf("SendProbe(%d): %v", i, res.Error)
			}
		}

		waitForAckBurst(t, ctx, acks, seqBase+uint64(start), pairs[start:end])
	}

	for i, p := range pairs {
		first, second := p.first, p.second
		if second.T3 != first.T3 || second.T1 != first.T1 {
			t.Errorf("seq %d: second ACK (T1=%d T3=%d) does not echo the first (T1=%d T3=%d)",
				i, second.T1, second.T3, first.T1, first.T3)
		}
		if second.T4 == 0 {
			t.Errorf("seq %d: T4 is zero in the second ACK", i)
		}
		// With software timestamps (rxe) T3 and T4 are both CLOCK_MONOTONIC
		// on the responder, and T4 is taken after the first ACK completes.
		if responderInfo.UsesSWTimestamps && second.T4 < second.T3 {
			t.Errorf("seq %d: T4=%d < T3=%d", i, second.T4, second.T3)
		}
	}
	t.Logf("all %d ACK pairs received; responder ring capacity %d", numProbes, responderRing.Capacity())
}

// waitForAckBurst counts each ACK type once per sequence, in either order.
// A duplicate must never let the next burst start with ACKs outstanding.
func waitForAckBurst(t *testing.T, ctx context.Context, acks <-chan rdmabridge.CompletionEvent, base uint64, pairs []ackPair) {
	t.Helper()
	var first, second, complete int
	for complete < len(pairs) {
		var ev rdmabridge.CompletionEvent
		select {
		case ev = <-acks:
		case <-ctx.Done():
			t.Fatalf("ACK burst starting at %d: %v (sent=%d first=%d second=%d complete=%d)",
				base, ctx.Err(), len(pairs), first, second, complete)
		}
		i := ev.SequenceNum - base
		if i >= uint64(len(pairs)) {
			t.Fatalf("unexpected ACK sequence %d in burst starting at %d", ev.SequenceNum, base)
		}
		p := &pairs[i]
		switch {
		case ev.AckType == rdmabridge.AckTypeFirst && p.first == nil:
			p.first = &ev
			first++
		case ev.AckType == rdmabridge.AckTypeSecond && p.second == nil:
			p.second = &ev
			second++
		default:
			continue
		}
		if p.first != nil && p.second != nil {
			complete++
		}
	}
}
