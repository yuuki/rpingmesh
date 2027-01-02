package agent

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yuuki/rpingmesh/internal/rdmabridge"
)

// TestProbeLifecycleConcurrent runs the steps of the probe life cycle in
// parallel, which the model-based test does not. Every probe must get exactly
// one result, whichever step comes first. The race detector checks the use of
// pendingMu.
func TestProbeLifecycleConcurrent(t *testing.T) {
	t.Run("inputs", func(t *testing.T) {
		// Both ACKs, a copy of each, the send completion and the sweep of a
		// probe that is not stale: a success each time.
		runConcurrently(t, 2000, func(c *concurrentProbe, _ int) []func() {
			return []func(){
				func() { c.firstAck(5); c.firstAck(55); c.secondAck(); c.secondAck() },
				func() { c.sendReturns(nil) },
				c.prober.cleanupStalePending,
			}
		}, false)
	})
	t.Run("two ACK pairs", func(t *testing.T) {
		// The network duplicated the probe: the ACKs of two pairs, one of which
		// is incomplete for some probes, and the send completion.
		runConcurrently(t, 2000, func(c *concurrentProbe, i int) []func() {
			return []func(){
				func() {
					c.ofPair(1).firstAck(5)
					if i%3 != 0 {
						c.ofPair(1).secondAck()
					}
				},
				func() { c.secondAck(); c.firstAck(5) },
				func() { c.sendReturns(nil) },
			}
		}, false)
	})
	t.Run("last input and sweep", func(t *testing.T) {
		// The last input of a stale probe and the sweep: the result of that
		// input or a timeout.
		runConcurrently(t, 6000, func(c *concurrentProbe, i int) []func() {
			var last func()
			switch i % 4 {
			case 0:
				c.sendReturns(nil)
				c.firstAck(5)
				last = c.secondAck
			case 1:
				c.sendReturns(nil)
				c.secondAck()
				last = func() { c.firstAck(5) }
			case 2:
				c.firstAck(5)
				c.secondAck()
				last = func() { c.sendReturns(nil) }
			case 3:
				c.firstAck(5)
				c.secondAck()
				last = func() { c.sendReturns(errors.New("send completion timeout")) }
			}
			time.Sleep(mbtTimeout + time.Millisecond)
			return []func(){last, c.prober.cleanupStalePending}
		}, true)
	})
}

// concurrentProbe is one probe whose send has not returned yet.
type concurrentProbe struct {
	prober *Prober
	call   *sendCall
	pair   uint64 // of its ACKs
}

// ofPair is the same probe with the ACKs of another pair.
func (c *concurrentProbe) ofPair(pair uint64) *concurrentProbe {
	return &concurrentProbe{prober: c.prober, call: c.call, pair: pair}
}

func (c *concurrentProbe) sendReturns(err error) {
	c.call.result <- rdmabridge.SendResult{T1NS: 1, T2NS: 2, Error: err}
	<-c.call.returned
}

func (c *concurrentProbe) firstAck(t5 uint64) { c.ack(rdmabridge.AckTypeFirst, 0, 100*c.pair+t5) }
func (c *concurrentProbe) secondAck()         { c.ack(rdmabridge.AckTypeSecond, 100*c.pair+4, 99) }

func (c *concurrentProbe) ack(ackType uint8, t4, receivedAt uint64) {
	c.prober.handleACKEvent(&rdmabridge.CompletionEvent{
		SequenceNum: c.call.seq, IsAck: true, AckType: ackType, SourceGID: c.call.gid, SourceQPN: c.call.qpn,
		T3: 100*c.pair + 3, T4: t4, TimestampNS: receivedAt,
	})
}

// runConcurrently starts probes one after another. For each, it runs the steps
// that prepare returns in parallel and checks the result. mayFail says that a
// timeout or a send error is a correct result too.
func runConcurrently(t *testing.T, probes int, prepare func(*concurrentProbe, int) []func(), mayFail bool) {
	synctest.Test(t, func(t *testing.T) {
		target := lifecycleTarget(1)
		p := fakeProber(8)
		defer recordTrace(t, p, "run")()
		entered := make(chan *sendCall)
		p.transmit = func(gid [16]byte, qpn uint32, seq uint64, _, _ uint32) rdmabridge.SendResult {
			call := &sendCall{gid: gid, qpn: qpn, seq: seq, result: make(chan rdmabridge.SendResult)}
			entered <- call
			return <-call.result
		}
		succeeded := 0
		for i := range probes {
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				p.sendProbe(target, 0, nil)
			}()
			var ready atomic.Int32
			var done sync.WaitGroup
			done.Go(p.cleanupStalePending) // during the registration
			call := <-entered
			done.Wait()
			call.returned = returned
			steps := prepare(&concurrentProbe{prober: p, call: call}, i)
			for n, step := range steps {
				done.Go(func() {
					ready.Add(1)
					for int(ready.Load()) < len(steps) {
						runtime.Gosched()
					}
					// Shift the steps against each other, a little more for
					// each probe, so that they meet at every point.
					for range (i / 4 * (n + 1)) % 200 {
						ready.Load()
					}
					step()
				})
			}
			done.Wait()

			if got := len(p.resultChan); got != 1 || len(p.pending) != 0 {
				t.Fatalf("probe %d: %d results and %d pending entries after its last input, want 1 and 0", i, got, len(p.pending))
			}
			r := <-p.resultChan
			if r.SequenceNum != call.seq || r.Success == (r.FailureReason != "") {
				t.Fatalf("probe %d: result %+v", i, r)
			}
			pair := r.T3 / 100 * 100
			if got := [5]uint64{r.T1, r.T2, r.T3, r.T4, r.T5}; r.Success && (got != [5]uint64{1, 2, pair + 3, pair + 4, pair + 5} || r.T6 == 0) {
				t.Fatalf("probe %d: success with T1..T5 = %v, T6 = %d", i, got, r.T6)
			}
			if r.Success {
				succeeded++
			}
		}
		t.Logf("%d of %d probes succeeded", succeeded, probes)
		if succeeded == 0 || (!mayFail && succeeded != probes) {
			t.Errorf("%d of %d probes succeeded", succeeded, probes)
		}
	})
}
