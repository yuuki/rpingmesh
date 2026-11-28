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
// a traced flow time out and their responder answers nothing. It repeats
// the request while the responder stays silent, less and less often.
func TestResolveDue(t *testing.T) {
	cfg := testConfig()
	start := time.Unix(1_700_000_000, 0)
	src, dst := gid(1, 1), gid(2, 1)
	const label = 0x12345
	first := int64(cfg.DegradedWindows) + 1

	type window struct {
		lost, acked bool // of the flow's probes
		sendError   bool // a probe of the flow failed before it left the host
		otherAcked  bool // another label answered on the same queue pair
		want        bool
	}
	run := func(t *testing.T, windows []window) {
		t.Helper()
		e, err := New(cfg, start)
		if err != nil {
			t.Fatal(err)
		}
		var seq uint64
		send := func(idx int64, l uint32, service, ok bool) {
			seq++
			r := &probe.ProbeResult{
				SequenceNum: seq, SourceGID: src, TargetGID: dst, TargetQPN: 100, FlowLabel: l,
				SourceRdmaDevice: "mlx5_0", SentAt: start.Add(time.Duration(idx)*cfg.Window + time.Second),
				PinglistType: probe.PinglistTorMesh, Success: ok,
			}
			if service {
				r.PinglistType = probe.PinglistServiceTracing
			}
			if !ok {
				r.FailureReason = probe.FailureTimeout
			}
			e.Observe(r)
		}
		// Window 0 only creates the path: its statistics start with window 1.
		send(0, label, true, true)
		for i, w := range windows {
			idx := int64(i + 1)
			if w.lost {
				send(idx, label, true, false)
			}
			if w.acked {
				send(idx, label, true, true)
			}
			if w.sendError {
				seq++
				e.Observe(&probe.ProbeResult{
					SequenceNum: seq, SourceGID: src, TargetGID: dst, TargetQPN: 100, FlowLabel: label,
					SourceRdmaDevice: "mlx5_0", SentAt: start.Add(time.Duration(idx)*cfg.Window + time.Second),
					PinglistType: probe.PinglistServiceTracing, FailureReason: probe.FailureSendError,
				})
			}
			if w.otherAcked {
				send(idx, 0x777, false, true)
			}
			pair := e.rnics[src].pairs[dst]
			if got := e.resolveDue(pair, idx); got != w.want {
				t.Errorf("window %d: resolveDue = %v, want %v", idx, got, w.want)
			}
		}
	}

	t.Run("silent responder: at once, then with growing gaps", func(t *testing.T) {
		var windows []window
		due := map[int64]bool{1: true, 1 + first: true, 1 + 3*first: true, 1 + 7*first: true}
		for idx := int64(1); idx <= 1+7*first; idx++ {
			windows = append(windows, window{lost: true, want: due[idx]})
		}
		run(t, windows)
	})
	t.Run("no timeout, no request", func(t *testing.T) {
		run(t, []window{{acked: true}, {}, {acked: true}})
	})
	// A probe that could not be sent says nothing about the responder.
	t.Run("send errors only, no request", func(t *testing.T) {
		run(t, []window{{sendError: true}, {sendError: true}, {sendError: true}})
	})
	t.Run("the flow's own probes are answered in part", func(t *testing.T) {
		run(t, []window{{lost: true, acked: true}, {lost: true, acked: true}})
	})
	t.Run("another label is answered by the same queue pair", func(t *testing.T) {
		run(t, []window{{lost: true, otherAcked: true}, {lost: true, otherAcked: true}})
	})
	t.Run("an answer ends the episode", func(t *testing.T) {
		run(t, []window{
			{lost: true, want: true}, {lost: true}, {acked: true},
			{lost: true, want: true}, // a new episode asks at once
		})
	})
}
