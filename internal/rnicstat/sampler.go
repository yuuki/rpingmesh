package rnicstat

import (
	"time"
)

// Delta is the increment of one logical counter over one window.
type Delta struct {
	// Value is the increment. It is meaningful only when Why is ReasonNone,
	// and is then a lower bound of the events in the window.
	Value uint64
	// Why says why the increment is unknown; ReasonNone when it is known.
	Why Reason
}

// Known reports whether the increment is known.
func (d Delta) Known() bool { return d.Why == ReasonNone }

// Deltas holds the increments of an RNIC's counters over one window.
type Deltas struct {
	// WindowStart is the start of the window, a multiple of the window
	// length on the wall clock, like the windows of probe.PathAggregator.
	WindowStart time.Time
	// Window is the window length.
	Window  time.Duration
	Counter [NumCounters]Delta
}

// AnyKnown reports whether at least one increment is known.
func (d Deltas) AnyKnown() bool {
	for _, c := range d.Counter {
		if c.Known() {
			return true
		}
	}
	return false
}

// Sampler turns readings taken at the window boundaries into increments per
// window. It is not safe for concurrent use.
//
// A reading counts for a boundary only when it was taken within Tolerance of
// it. An increment is reported for the
// window between two boundaries only when the Sampler holds a reading of
// both, the two were taken one window apart on the monotonic clock as well,
// both name the same sources, and no source went backwards. In every other
// case the increment is unknown: the first window after a start, a reading
// that was missed or late, a step of the wall clock, a counter that was
// reset or wrapped, a netdev that was registered again.
type Sampler struct {
	window    time.Duration
	tolerance time.Duration
	prev      map[string]boundaryReading
}

// boundaryReading is the reading of one RNIC at one window boundary.
type boundaryReading struct {
	// index is the boundary: the wall-clock time index × window.
	index int64
	// mono is when the reading was taken on the monotonic clock, which
	// does not follow a step of the wall clock.
	mono    time.Duration
	reading Reading
}

// Tolerance of a reading's distance from its boundary: a tenth of the
// window, within these limits. The events of that time are counted in the
// neighbouring window.
const (
	minTolerance = 50 * time.Millisecond
	maxTolerance = 2 * time.Second
)

// NewSampler returns a Sampler for windows of the given length. A length
// below one millisecond is taken as one second.
func NewSampler(window time.Duration) *Sampler {
	if window < time.Millisecond {
		window = time.Second
	}
	return &Sampler{
		window:    window,
		tolerance: min(max(window/10, minTolerance), maxTolerance),
		prev:      make(map[string]boundaryReading),
	}
}

// Window returns the window length.
func (s *Sampler) Window() time.Duration { return s.window }

// Tolerance returns how far from a boundary a reading still counts for it.
func (s *Sampler) Tolerance() time.Duration { return s.tolerance }

// NextBoundary returns the first window boundary after now.
func (s *Sampler) NextBoundary(now time.Time) time.Time {
	w := s.window.Nanoseconds()
	next := (floorDiv(now.UnixNano(), w) + 1) * w
	return time.Unix(0, next)
}

// Observe takes the reading r of the RNIC key. wall is the wall-clock time
// of the reading, which decides the window; mono is the time of the reading
// on a monotonic clock (the time since any fixed moment of the process),
// which decides whether one window really passed since the previous
// reading.
//
// It returns the increments of the window that ended at the boundary the
// reading was taken at, and true; or false when the reading closes no
// window: it is the first one, it was not taken at a boundary, or the
// boundary before it has no reading.
//
// A reading that was not taken at a boundary discards the RNIC's previous
// one, so that no increment is ever computed over a time that is not one
// window.
func (s *Sampler) Observe(key string, wall time.Time, mono time.Duration, r Reading) (Deltas, bool) {
	w := s.window.Nanoseconds()
	// The nearest boundary within the tolerance, before or after: a timer
	// can fire a little early on the wall clock while the clock is slewed.
	index := floorDiv(wall.UnixNano()+s.tolerance.Nanoseconds(), w)
	if off := time.Duration(wall.UnixNano() - index*w); off > s.tolerance {
		delete(s.prev, key)
		return Deltas{}, false
	}
	prev, ok := s.prev[key]
	s.prev[key] = boundaryReading{index: index, mono: mono, reading: r}
	if !ok || prev.index != index-1 {
		return Deltas{}, false
	}
	// The wall clock says that one window passed. The monotonic clock must
	// agree: after a step of the wall clock the two readings can be any time
	// apart, and the increment of that time is not that of a window.
	if elapsed := mono - prev.mono; elapsed < s.window-2*s.tolerance || elapsed > s.window+2*s.tolerance {
		return Deltas{}, false
	}

	out := Deltas{WindowStart: time.Unix(0, (index-1)*w), Window: s.window}
	for c := Counter(0); c < NumCounters; c++ {
		out.Counter[c] = delta(prev.reading[c], r[c])
	}
	return out, true
}

// Forget drops the previous reading of the RNIC key, so that its next
// reading starts anew.
func (s *Sampler) Forget(key string) {
	delete(s.prev, key)
}

// Reset drops every previous reading.
func (s *Sampler) Reset() {
	clear(s.prev)
}

// delta is the increment of one logical counter between two readings one
// window apart.
func delta(prev, cur Value) Delta {
	switch {
	case !cur.Known():
		return Delta{Why: cur.Why}
	case !prev.Known():
		// The counter became readable in this window: where it started is
		// not known.
		return Delta{Why: ReasonNoBaseline}
	case prev.origin != cur.origin || len(prev.parts) != len(cur.parts):
		return Delta{Why: ReasonSourceChanged}
	}
	var sum uint64
	for i, p := range cur.parts {
		if p < prev.parts[i] {
			// A reset or a wrap. What the counter did before it is lost.
			return Delta{Why: ReasonReset}
		}
		sum = saturatingAdd(sum, p-prev.parts[i])
	}
	return Delta{Value: sum}
}

// floorDiv divides rounding towards negative infinity, so that boundaries
// stay ordered for times before 1970 as well.
func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}
