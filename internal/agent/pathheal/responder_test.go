package pathheal

import (
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// responderProbe is one probe of a responder test: the window it was sent
// in, the queue pair it was sent to and whether it was answered.
type responderProbe struct {
	window int64
	qpn    uint32
	acked  bool
}

func TestComparable(t *testing.T) {
	tests := []struct {
		name   string
		probes []responderProbe // in arrival order
		window int64
		want   bool
	}{
		{"no probe in the window", []responderProbe{{2, 100, true}}, 3, true},
		{"one queue pair that never answered", []responderProbe{{3, 100, false}, {3, 100, false}}, 3, true},
		{"one queue pair that answers", []responderProbe{{3, 100, true}, {3, 100, false}}, 3, true},
		{"two queue pairs in the window", []responderProbe{{3, 100, false}, {3, 200, true}}, 3, false},
		{"two queue pairs, none answered", []responderProbe{{3, 100, false}, {3, 200, false}}, 3, false},
		{"another queue pair answered later", []responderProbe{{3, 100, false}, {5, 200, true}}, 3, false},
		{"another queue pair answered last, long ago", []responderProbe{{1, 200, true}, {3, 100, false}}, 3, false},
		{"the window's queue pair answered last", []responderProbe{{1, 100, true}, {2, 200, true}, {3, 200, false}}, 3, true},
		// The timeout of a probe to the old responder arrives after the
		// answers of the new one; the newest answer by send time decides.
		{"a late result does not bring the old responder back",
			[]responderProbe{{4, 200, true}, {2, 100, true}, {5, 200, false}}, 5, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			start := time.Unix(1_700_000_000, 0)
			e, err := New(cfg, start)
			if err != nil {
				t.Fatal(err)
			}
			rn := &rnicState{pairs: make(map[[16]byte]*pairState)}
			pair := e.newPair(rn, gid(2, 1))
			for i, p := range tc.probes {
				pair.observeResponder(p.window, &probe.ProbeResult{
					TargetQPN: p.qpn, Success: p.acked,
					SentAt: start.Add(time.Duration(p.window)*cfg.Window + time.Duration(i)*time.Millisecond),
				})
			}
			if got := pair.comparable(tc.window); got != tc.want {
				t.Errorf("comparable(%d) = %v, want %v", tc.window, got, tc.want)
			}
		})
	}
}

// The engine asks for a destination to be resolved again when probes along
// a traced flow time out and nothing shows that their responder is alive.
// It repeats the request while the responder stays silent, less and less
// often.
//
// The test feeds the engine as the agent does: a window is evaluated when
// the answers of the five windows after it are known as well (Settle), and
// its own timeouts.
func TestResolveDue(t *testing.T) {
	cfg := testConfig()
	start := time.Unix(1_700_000_000, 0)
	src, dst := gid(1, 1), gid(2, 1)
	const label, other = 0x12345, 0x777
	const lag = 5
	first := int64(cfg.DegradedWindows) + 1
	cooldown := int64(cfg.Cooldown / cfg.Window)

	type window struct {
		lost, acked bool // of the flow's probes
		sendError   bool // a probe of the flow failed before it left the host
		otherAcked  bool // another label was probed and answered by the same queue pair
		otherLost   bool // another label was probed and not answered
		want        bool
	}
	// lostFor returns n windows in which the flow loses its probes; the
	// request is due in the windows named, counted from 1.
	lostFor := func(n int, due ...int) []window {
		out := make([]window, n)
		for i := range out {
			out[i].lost = true
		}
		for _, d := range due {
			out[d-1].want = true
		}
		return out
	}
	with := func(windows []window, change func(w *window)) []window {
		for i := range windows {
			change(&windows[i])
		}
		return windows
	}
	join := func(parts ...[]window) []window {
		var out []window
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	run := func(t *testing.T, windows []window) {
		t.Helper()
		e, err := New(cfg, start)
		if err != nil {
			t.Fatal(err)
		}
		var seq uint64
		send := func(idx int64, l uint32, service bool, reason probe.FailureReason) {
			seq++
			r := &probe.ProbeResult{
				SequenceNum: seq, SourceGID: src, TargetGID: dst, TargetQPN: 100, FlowLabel: l,
				SourceRdmaDevice: "mlx5_0", SentAt: start.Add(time.Duration(idx)*cfg.Window + time.Second),
				PinglistType: probe.PinglistServiceTracing, Success: reason == "", FailureReason: reason,
				HealingCandidate: !service,
			}
			e.Observe(r)
		}
		// Window 0 only creates the paths: their statistics start with
		// window 1. The other label is a candidate label.
		send(0, label, true, "")
		pair := e.rnics[src].pairs[dst]
		e.newPath(pair, other, 0)
		answers := func(idx int64) {
			if w := windows[idx-1]; w.acked {
				send(idx, label, true, "")
			}
			if w := windows[idx-1]; w.otherAcked {
				send(idx, other, false, "")
			}
		}
		fed := int64(0)
		for i, w := range windows {
			idx := int64(i + 1)
			for fed < idx+lag && fed < int64(len(windows)) {
				fed++
				answers(fed)
			}
			if w.lost {
				send(idx, label, true, probe.FailureTimeout)
			}
			if w.sendError {
				send(idx, label, true, probe.FailureSendError)
			}
			if w.otherLost {
				send(idx, other, false, probe.FailureTimeout)
			}
			if got := e.resolveDue(pair, idx); got != w.want {
				t.Errorf("window %d: resolveDue = %v, want %v", idx, got, w.want)
			}
		}
	}

	// At once, after N + 1 windows, after twice as many, and so on, but not
	// less often than once per cool-down.
	t.Run("silent responder: at once, then with growing gaps up to the cool-down", func(t *testing.T) {
		due := []int{1}
		for gap := first; due[len(due)-1] < 120; gap = min(2*gap, cooldown) {
			due = append(due, due[len(due)-1]+int(gap))
		}
		if want := []int{1, 5, 13, 29, 59, 89, 119, 149}; len(due) != len(want) || due[4] != want[4] || due[7] != want[7] {
			t.Fatalf("the test expects requests in windows %v, want %v", due, want)
		}
		run(t, lostFor(140, due[:len(due)-1]...))
	})
	t.Run("no timeout, no request", func(t *testing.T) {
		run(t, []window{{acked: true}, {}, {acked: true}})
	})
	// A probe that could not be sent says nothing about the responder.
	t.Run("send errors only, no request", func(t *testing.T) {
		run(t, []window{{sendError: true}, {sendError: true}, {sendError: true}})
	})
	// Only the probes along traced flows ask the question: a candidate
	// label that answers nothing is a path, and the engine judges it.
	t.Run("another label loses its probes, no request", func(t *testing.T) {
		run(t, []window{{acked: true, otherLost: true}, {otherLost: true}, {otherLost: true}, {otherLost: true}})
	})
	t.Run("the flow's own probes are answered in part", func(t *testing.T) {
		run(t, []window{{lost: true, acked: true}, {lost: true, acked: true}})
	})
	t.Run("another label is answered by the same queue pair", func(t *testing.T) {
		run(t, []window{{lost: true, otherAcked: true}, {lost: true, otherAcked: true}})
	})
	// The answer must be newer than the first window in which the flow
	// got none: within that window, the answer may have come before the
	// responder went away.
	t.Run("an answer of another label in the first window without an answer of the flow", func(t *testing.T) {
		run(t, join([]window{{lost: true, otherAcked: true}}, lostFor(6, 1, 5)))
	})
	// The answer in window 20 is known when the windows from 15 on are
	// evaluated. After it the interval starts anew: the request for the
	// timeouts from window 21 on is not held back until window 29, and the
	// one after it follows N + 1 windows later.
	t.Run("an answer of the flow ends the episode", func(t *testing.T) {
		run(t, join(lostFor(19, 1, 5, 13), []window{{acked: true}}, lostFor(7, 1, 5)))
	})
	// A flow on a failed ECMP member that nobody moves. Its probes time
	// out for as long as it stays; the candidate labels answer in their
	// turns, from window 7 on (the first turn begins when window 1 is
	// evaluated). One request: before the first candidate answered,
	// nothing told the fault from a silent responder.
	failedMember := func() []window {
		candidates := func(w *window) { w.otherAcked = true }
		return join(lostFor(6, 1), with(lostFor(5), candidates), lostFor(30), with(lostFor(5), candidates), lostFor(15))
	}
	t.Run("a flow that stays on a failed member costs one request", func(t *testing.T) {
		run(t, failedMember())
	})
	// The same, and then the responder is replaced: the next candidate
	// labels are not answered either. That asks again, at once, and then
	// with the gaps that follow the first one.
	t.Run("a responder that is replaced during the fault is asked for", func(t *testing.T) {
		silent := func(w *window) { w.otherLost = true }
		run(t, join(failedMember(), with(lostFor(10, 1, 9), silent)))
	})
	// A flow with a probe in every second window. A window without a probe
	// of the flow does not start the interval anew.
	t.Run("a flow that is probed in every second window", func(t *testing.T) {
		windows := lostFor(31, 1, 5, 13, 29)
		for i := 1; i < len(windows); i += 2 {
			windows[i] = window{}
		}
		run(t, windows)
	})
	// Timeouts that ended without an answer (the flow is gone) are a
	// closed episode once the rings have turned over: 10 windows.
	t.Run("timeouts that ended 9 windows ago are the same episode", func(t *testing.T) {
		run(t, join(lostFor(13, 1, 5, 13), make([]window, 9), lostFor(3)))
	})
	t.Run("timeouts that ended 10 windows ago are a closed episode", func(t *testing.T) {
		run(t, join(lostFor(13, 1, 5, 13), make([]window, 10), lostFor(3, 1)))
	})
}
