package e2e_test

import (
	"context"
	"time"

	"github.com/yuuki/rpingmesh/internal/rdmabridge"
)

type eventPollerStats struct {
	usingEventFD bool
	wakeups      int // successful Wait calls; eventfd can coalesce notifications
	err          error
}

// startEventPoller drains ring in a goroutine and hands every completion event
// to handler until ctx is cancelled. It is the test-only counterpart of the
// agent's prober/responder loops: it blocks on the ring's eventfd when the
// queue's CQ poller is in event mode and polls on a short timer otherwise.
// The result is sent once the goroutine has stopped accessing the ring.
func startEventPoller(ctx context.Context, q *rdmabridge.Queue, ring *rdmabridge.EventRing, handler func(rdmabridge.CompletionEvent)) <-chan eventPollerStats {
	done := make(chan eventPollerStats, 1)
	go func() {
		var stats eventPollerStats
		defer func() { done <- stats }()
		const (
			maxBatch  = 32
			idleSleep = 100 * time.Microsecond
		)
		var waiter *rdmabridge.RingWaiter
		if q.Info.UsesCQEvents {
			waiter, stats.err = ring.NewWaiter()
		}
		if waiter != nil {
			stats.usingEventFD = true
			defer waiter.Close()
			stop := context.AfterFunc(ctx, func() { _ = waiter.Close() })
			defer stop()
		}
		for ctx.Err() == nil {
			events := ring.Poll(maxBatch)
			if len(events) == 0 {
				if waiter == nil {
					time.Sleep(idleSleep)
				} else if err := waiter.Wait(); err != nil {
					if ctx.Err() == nil {
						stats.err = err
					}
					return
				} else {
					stats.wakeups++
				}
				continue
			}
			for _, ev := range events {
				handler(ev)
			}
		}
	}()
	return done
}
