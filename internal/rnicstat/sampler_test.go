package rnicstat

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// reading builds a Reading with the given raw values of TxPause and RxPause
// from one source each; the other counters are unknown (no source).
func reading(tx, rx uint64) Reading {
	var r Reading
	for c := range r {
		r[c] = Value{Why: ReasonNoSource}
	}
	r[TxPause] = Value{parts: []uint64{tx}, origin: "ethtool:tx_prio3_pause ifindex=7"}
	r[RxPause] = Value{parts: []uint64{rx}, origin: "ethtool:rx_prio3_pause ifindex=7"}
	return r
}

const testWindow = 30 * time.Second

// observe passes a reading whose monotonic time agrees with its wall time,
// as on a host whose wall clock does not step.
func observe(s *Sampler, key string, at time.Time, r Reading) (Deltas, bool) {
	return s.Observe(key, at, at.Sub(time.Unix(1_600_000_000, 0)), r)
}

// boundary returns the k-th window boundary after a fixed start.
func boundary(k int) time.Time {
	return time.Unix(1_700_000_010, 0).Add(time.Duration(k) * testWindow)
}

func wantDelta(t *testing.T, d Deltas, c Counter, want uint64) {
	t.Helper()
	if got := d.Counter[c]; !got.Known() || got.Value != want {
		t.Errorf("%s = %d (why %q), want %d", c, got.Value, got.Why, want)
	}
}

func wantNoDelta(t *testing.T, d Deltas, c Counter, why Reason) {
	t.Helper()
	if got := d.Counter[c]; got.Known() || got.Why != why {
		t.Errorf("%s = %d (why %q), want unknown because %q", c, got.Value, got.Why, why)
	}
}

func TestSampler_IncrementsBetweenTwoBoundaries(t *testing.T) {
	s := NewSampler(testWindow)
	if _, ok := observe(s, "mlx5_0", boundary(0), reading(100, 7)); ok {
		t.Fatal("the first reading closed a window")
	}
	d, ok := observe(s, "mlx5_0", boundary(1), reading(350, 7))
	if !ok {
		t.Fatal("the second reading closed no window")
	}
	if !d.WindowStart.Equal(boundary(0)) || d.Window != testWindow {
		t.Errorf("window = %v + %v, want %v + %v", d.WindowStart, d.Window, boundary(0), testWindow)
	}
	wantDelta(t, d, TxPause, 250)
	wantDelta(t, d, RxPause, 0) // a known zero: the counter was read and did not move
	wantNoDelta(t, d, OutOfBuffer, ReasonNoSource)
	if !d.AnyKnown() {
		t.Error("AnyKnown() = false")
	}

	d, ok = observe(s, "mlx5_0", boundary(2), reading(351, 9))
	if !ok || !d.WindowStart.Equal(boundary(1)) {
		t.Fatalf("third reading: ok=%v window=%v", ok, d.WindowStart)
	}
	wantDelta(t, d, TxPause, 1)
	wantDelta(t, d, RxPause, 2)
}

// TestSampler_FirstReadingIsNeverAnIncrement: an agent that starts on an
// RNIC whose counters already hold millions reports nothing for its first
// window, not millions.
func TestSampler_FirstReadingIsNeverAnIncrement(t *testing.T) {
	s := NewSampler(testWindow)
	if d, ok := observe(s, "mlx5_0", boundary(5), reading(9_000_000, 4_000_000)); ok {
		t.Fatalf("the first reading after a start gave increments: %+v", d)
	}
	// So does a restart: a new Sampler has no reading of the boundary before.
	restarted := NewSampler(testWindow)
	if d, ok := observe(restarted, "mlx5_0", boundary(6), reading(9_000_100, 4_000_000)); ok {
		t.Fatalf("the first reading after a restart gave increments: %+v", d)
	}
}

func TestSampler_ResetOrWrapIsUnknownNotASurge(t *testing.T) {
	s := NewSampler(testWindow)
	observe(s, "mlx5_0", boundary(0), reading(5_000_000, 100))
	// The RNIC was re-initialized: the counter starts again.
	d, ok := observe(s, "mlx5_0", boundary(1), reading(12, 150))
	if !ok {
		t.Fatal("no window closed")
	}
	wantNoDelta(t, d, TxPause, ReasonReset)
	wantDelta(t, d, RxPause, 50) // the other counter is not touched
	// The next window counts from the new value.
	d, _ = observe(s, "mlx5_0", boundary(2), reading(20, 150))
	wantDelta(t, d, TxPause, 8)

	// A 32-bit counter that wraps.
	observe(s, "mlx5_1", boundary(0), reading(math.MaxUint32-5, 0))
	d, _ = observe(s, "mlx5_1", boundary(1), reading(10, 0))
	wantNoDelta(t, d, TxPause, ReasonReset)

	// One source of several that goes backwards makes the sum unknown.
	two := func(a, b uint64) Reading {
		r := reading(0, 0)
		r[TxPause] = Value{parts: []uint64{a, b}, origin: "ethtool:tx_prio3_pause ethtool:tx_prio4_pause ifindex=7"}
		return r
	}
	observe(s, "mlx5_2", boundary(0), two(100, 100))
	d, _ = observe(s, "mlx5_2", boundary(1), two(5000, 99))
	wantNoDelta(t, d, TxPause, ReasonReset)
	d, _ = observe(s, "mlx5_2", boundary(2), two(5001, 104))
	wantDelta(t, d, TxPause, 6)
}

func TestSampler_ChangedSourcesAreUnknown(t *testing.T) {
	s := NewSampler(testWindow)
	observe(s, "mlx5_0", boundary(0), reading(100, 100))

	// The netdev was registered again under the same name: another
	// interface index, and counters that happen to be larger.
	again := reading(900, 900)
	again[TxPause].origin = "ethtool:tx_prio3_pause ifindex=12"
	again[RxPause].origin = "ethtool:rx_prio3_pause ifindex=12"
	d, ok := observe(s, "mlx5_0", boundary(1), again)
	if !ok {
		t.Fatal("no window closed")
	}
	wantNoDelta(t, d, TxPause, ReasonSourceChanged)
	wantNoDelta(t, d, RxPause, ReasonSourceChanged)

	// PFC was enabled on a second priority: the sum has another source.
	more := reading(0, 901)
	more[RxPause].origin = "ethtool:rx_prio3_pause ifindex=12"
	more[TxPause] = Value{parts: []uint64{901, 5000}, origin: "ethtool:tx_prio3_pause ethtool:tx_prio4_pause ifindex=12"}
	d, _ = observe(s, "mlx5_0", boundary(2), more)
	wantNoDelta(t, d, TxPause, ReasonSourceChanged)
	wantDelta(t, d, RxPause, 1)
}

func TestSampler_CounterThatBecomesReadableHasNoBaseline(t *testing.T) {
	s := NewSampler(testWindow)
	unknown := reading(0, 0)
	unknown[TxPause] = Value{Why: ReasonReadError}
	observe(s, "mlx5_0", boundary(0), unknown)
	d, _ := observe(s, "mlx5_0", boundary(1), reading(777, 0))
	wantNoDelta(t, d, TxPause, ReasonNoBaseline)
	wantDelta(t, d, RxPause, 0)
	// And one that stops being readable says why.
	d, _ = observe(s, "mlx5_0", boundary(2), unknown)
	wantNoDelta(t, d, TxPause, ReasonReadError)
	if d.AnyKnown() != true {
		t.Error("rx_pause is known in this window")
	}
}

func TestSampler_MissedAndLateReadings(t *testing.T) {
	t.Run("a missed boundary", func(t *testing.T) {
		s := NewSampler(testWindow)
		observe(s, "mlx5_0", boundary(0), reading(100, 0))
		// Boundary 1 was missed: the increment of two windows is not that
		// of one.
		if d, ok := observe(s, "mlx5_0", boundary(2), reading(100_000, 0)); ok {
			t.Fatalf("a reading two windows later gave increments: %+v", d)
		}
		d, ok := observe(s, "mlx5_0", boundary(3), reading(100_010, 0))
		if !ok {
			t.Fatal("the window after the gap did not close")
		}
		wantDelta(t, d, TxPause, 10)
	})
	t.Run("a late reading", func(t *testing.T) {
		s := NewSampler(testWindow)
		observe(s, "mlx5_0", boundary(0), reading(100, 0))
		late := boundary(1).Add(s.Tolerance() + time.Millisecond)
		if d, ok := observe(s, "mlx5_0", late, reading(100_000, 0)); ok {
			t.Fatalf("a late reading gave increments: %+v", d)
		}
		// It also is no baseline: the next window stays unknown.
		if d, ok := observe(s, "mlx5_0", boundary(2), reading(100_010, 0)); ok {
			t.Fatalf("a window that began with a late reading gave increments: %+v", d)
		}
		d, ok := observe(s, "mlx5_0", boundary(3), reading(100_020, 0))
		if !ok {
			t.Fatal("no window closed")
		}
		wantDelta(t, d, TxPause, 10)
	})
	t.Run("within the tolerance, before and after", func(t *testing.T) {
		s := NewSampler(testWindow)
		observe(s, "mlx5_0", boundary(0).Add(-s.Tolerance()), reading(100, 0))
		d, ok := observe(s, "mlx5_0", boundary(1).Add(s.Tolerance()), reading(130, 0))
		if !ok || !d.WindowStart.Equal(boundary(0)) {
			t.Fatalf("ok=%v window=%v, want the window of boundary 0", ok, d.WindowStart)
		}
		wantDelta(t, d, TxPause, 30)
	})
	t.Run("the same boundary twice", func(t *testing.T) {
		s := NewSampler(testWindow)
		observe(s, "mlx5_0", boundary(0), reading(100, 0))
		if _, ok := observe(s, "mlx5_0", boundary(0).Add(time.Millisecond), reading(105, 0)); ok {
			t.Fatal("a second reading at the same boundary closed a window")
		}
		d, ok := observe(s, "mlx5_0", boundary(1), reading(110, 0))
		if !ok {
			t.Fatal("no window closed")
		}
		wantDelta(t, d, TxPause, 5) // from the later of the two readings
	})
	t.Run("a boundary in the past", func(t *testing.T) {
		s := NewSampler(testWindow)
		observe(s, "mlx5_0", boundary(5), reading(500, 0))
		if d, ok := observe(s, "mlx5_0", boundary(3), reading(900, 0)); ok {
			t.Fatalf("a reading of an earlier boundary gave increments: %+v", d)
		}
	})
}

// TestSampler_WallClockStep: the wall clock says that one window passed
// between two readings, the monotonic clock says otherwise. The increment
// is then that of another length of time and must not be reported as that
// of a window.
func TestSampler_WallClockStep(t *testing.T) {
	tolerance := NewSampler(testWindow).Tolerance()
	for name, passed := range map[string]time.Duration{
		"twice a window passed":        2 * testWindow,
		"a second passed":              time.Second,
		"nothing passed":               0,
		"an hour passed":               time.Hour,
		"the clock went back":          -testWindow,
		"just more than the tolerance": testWindow + 2*tolerance + time.Millisecond,
		"just less than the tolerance": testWindow - 2*tolerance - time.Millisecond,
	} {
		t.Run(name, func(t *testing.T) {
			s := NewSampler(testWindow)
			s.Observe("mlx5_0", boundary(0), time.Hour, reading(100, 0))
			if d, ok := s.Observe("mlx5_0", boundary(1), time.Hour+passed, reading(100_000, 0)); ok {
				t.Fatalf("increments over %v reported as those of a window: %+v", passed, d)
			}
			// The reading is the baseline of the next window all the same.
			d, ok := s.Observe("mlx5_0", boundary(2), time.Hour+passed+testWindow, reading(100_007, 0))
			if !ok {
				t.Fatal("the window after the step did not close")
			}
			wantDelta(t, d, TxPause, 7)
		})
	}
	for name, passed := range map[string]time.Duration{
		"exactly a window":   testWindow,
		"the tolerance more": testWindow + 2*tolerance,
		"the tolerance less": testWindow - 2*tolerance,
	} {
		t.Run(name, func(t *testing.T) {
			s := NewSampler(testWindow)
			s.Observe("mlx5_0", boundary(0), time.Hour, reading(100, 0))
			d, ok := s.Observe("mlx5_0", boundary(1), time.Hour+passed, reading(160, 0))
			if !ok {
				t.Fatal("no window closed")
			}
			wantDelta(t, d, TxPause, 60)
		})
	}
}

func TestSampler_RNICsAreIndependent(t *testing.T) {
	s := NewSampler(testWindow)
	observe(s, "mlx5_0", boundary(0), reading(100, 0))
	observe(s, "mlx5_1", boundary(0), reading(1_000_000, 0))
	d0, _ := observe(s, "mlx5_0", boundary(1), reading(101, 0))
	d1, _ := observe(s, "mlx5_1", boundary(1), reading(1_000_005, 0))
	wantDelta(t, d0, TxPause, 1)
	wantDelta(t, d1, TxPause, 5)

	s.Forget("mlx5_0")
	if _, ok := observe(s, "mlx5_0", boundary(2), reading(200, 0)); ok {
		t.Error("a forgotten RNIC closed a window")
	}
	if _, ok := observe(s, "mlx5_1", boundary(2), reading(1_000_006, 0)); !ok {
		t.Error("forgetting one RNIC dropped another")
	}
	s.Reset()
	if _, ok := observe(s, "mlx5_1", boundary(3), reading(1_000_007, 0)); ok {
		t.Error("a window closed after Reset")
	}
}

func TestSampler_NextBoundaryAndTolerance(t *testing.T) {
	s := NewSampler(testWindow)
	if got := s.NextBoundary(boundary(0)); !got.Equal(boundary(1)) {
		t.Errorf("NextBoundary at a boundary = %v, want the next one %v", got, boundary(1))
	}
	if got := s.NextBoundary(boundary(0).Add(29 * time.Second)); !got.Equal(boundary(1)) {
		t.Errorf("NextBoundary = %v, want %v", got, boundary(1))
	}
	for window, want := range map[time.Duration]time.Duration{
		time.Second:            100 * time.Millisecond,
		100 * time.Millisecond: 50 * time.Millisecond,
		30 * time.Second:       2 * time.Second,
		10 * time.Minute:       2 * time.Second,
	} {
		if got := NewSampler(window).Tolerance(); got != want {
			t.Errorf("tolerance of a %v window = %v, want %v", window, got, want)
		}
	}
	if got := NewSampler(0).Window(); got != time.Second {
		t.Errorf("a zero window became %v, want 1s", got)
	}
}

func TestSampler_IncrementSaturates(t *testing.T) {
	s := NewSampler(testWindow)
	two := func(a, b uint64) Reading {
		r := reading(0, 0)
		r[TxPause] = Value{parts: []uint64{a, b}, origin: "x"}
		return r
	}
	observe(s, "mlx5_0", boundary(0), two(0, 0))
	d, _ := observe(s, "mlx5_0", boundary(1), two(math.MaxUint64, math.MaxUint64))
	wantDelta(t, d, TxPause, math.MaxUint64)
}

// TestSampler_IncrementNeverExceedsTheEvents is the property behind "a reset
// cannot look like a surge": whatever happens to the counter and to the
// agent, an increment the Sampler reports for a window is at most the
// events that happened in that window.
//
// The model: a counter that the hardware increments, a driver that resets
// it to zero or to an arbitrary lower value at random times, readings that
// are sometimes missed or late, counters that are sometimes unreadable, an
// agent that restarts, and a netdev that is registered again.
func TestSampler_IncrementNeverExceedsTheEvents(t *testing.T) {
	const windows = 400
	for seed := int64(1); seed <= 200; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := NewSampler(testWindow)
		raw := uint64(rng.Intn(1_000_000))
		ifindex := 7
		reported, known := 0, 0
		for k := 1; k <= windows; k++ {
			// The events of window k-1 .. k, in the middle of the window.
			events := uint64(0)
			switch rng.Intn(4) {
			case 0:
				events = uint64(rng.Intn(10))
			case 1:
				events = uint64(rng.Intn(100_000))
			}
			raw += events
			// What can go wrong before the reading at boundary k.
			switch rng.Intn(30) {
			case 0: // reset to zero, then a few more events
				after := uint64(rng.Intn(5))
				raw, events = after, events+after
			case 1: // reset, then events up to any value below the old one
				if raw > 0 {
					after := uint64(rng.Int63n(int64(min(raw, math.MaxInt64))))
					raw, events = after, events+after
				}
			case 2: // the agent restarts
				s = NewSampler(testWindow)
			case 3: // the netdev is registered again and counts from anywhere
				ifindex++
				raw = uint64(rng.Intn(10_000_000))
			case 4: // the reading is missed
				continue
			}
			at := boundary(k).Add(time.Duration(rng.Int63n(int64(2*s.Tolerance()))) - s.Tolerance())
			if rng.Intn(25) == 0 {
				at = boundary(k).Add(s.Tolerance() + time.Duration(1+rng.Int63n(int64(time.Second))))
			}
			r := reading(raw, 0)
			r[TxPause].origin = "ethtool:tx_prio3_pause ifindex=" + string(rune('0'+ifindex%10)) + string(rune('0'+ifindex/10%10))
			if rng.Intn(25) == 0 {
				r[TxPause] = Value{Why: ReasonReadError}
			}
			d, ok := observe(s, "mlx5_0", at, r)
			if !ok {
				continue
			}
			reported++
			if !d.WindowStart.Equal(boundary(k - 1)) {
				t.Fatalf("seed %d: window %v reported at boundary %d", seed, d.WindowStart, k)
			}
			if got := d.Counter[TxPause]; got.Known() {
				known++
				if got.Value > events {
					t.Fatalf("seed %d, window %d: reported %d events, %d happened", seed, k, got.Value, events)
				}
			}
		}
		// The property must not hold because nothing is ever reported.
		if known < windows/3 {
			t.Fatalf("seed %d: only %d of %d windows had a known increment (%d reported)", seed, known, windows, reported)
		}
	}
}
