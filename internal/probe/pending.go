package probe

import "encoding/json"

// PendingMeasurement tracks the in-flight 6-timestamp state of a single probe.
//
// The three inputs — the send-side timestamps (T1/T2), the first ACK, and the
// second ACK — can arrive in ANY order relative to one another. In particular
// an ACK can arrive before the send-side timestamps are known: SendProbe
// blocks until its own send completion (T2), and on a low-latency RNIC the ACK
// can reach the ACK-processing loop before the send call has returned and
// recorded T1/T2. The pending entry is therefore created (and its sequence
// number registered) BEFORE the send, and the send-side timestamps are applied
// afterwards via ApplySend. This state machine buffers whichever inputs arrive
// first and only reports completion once all three are present. The two ACKs
// may themselves also arrive out of order (second before first).
//
// The network can deliver an ACK twice. The first copy of each ACK counts: a
// later copy has a later receive time (T5 or T6), which would make the RTT
// depend on when the copy arrived.
//
// The network can also duplicate the probe itself. The responder then answers
// each copy with an ACK pair of its own, and T3 and T4 of different pairs do
// not belong together. Both ACKs of a pair carry the same T3, so the
// measurement keeps the ACKs apart by T3 and completes with the first pair of
// which both ACKs arrived. It keeps up to maxAckPairs pairs, so that a lost
// ACK of one pair does not lose the probe when the other pair is complete.
//
// PendingMeasurement is NOT safe for concurrent use; callers must provide their
// own synchronization (the prober guards it with its pending-map mutex).
//
// This logic is deliberately kept free of any RDMA/cgo dependency so it can be
// unit-tested on any platform.
type PendingMeasurement struct {
	t1, t2      uint64
	sendApplied bool
	// pairs is filled in the order in which the pairs answered.
	pairs [maxAckPairs]ackPair
}

// maxAckPairs bounds the ACK pairs kept for one probe: the pair of the probe
// and that of one duplicate. ACKs of any further pair are dropped.
const maxAckPairs = 2

// ackPair holds the timestamps of the two ACKs that answer one received copy
// of the probe.
type ackPair struct {
	t3                          uint64 // identifies the pair once an ACK arrived
	t4, t6                      uint64 // from the second ACK
	t5                          uint64 // from the first ACK
	firstArrived, secondArrived bool
}

func (a *ackPair) used() bool     { return a.firstArrived || a.secondArrived }
func (a *ackPair) complete() bool { return a.firstArrived && a.secondArrived }

// NewPendingMeasurement creates an empty pending measurement. It is registered
// at probe-send time BEFORE the send so that an ACK arriving before the send
// completes still finds its pending entry; the send-side timestamps (T1/T2)
// are filled in afterwards via ApplySend.
func NewPendingMeasurement() *PendingMeasurement {
	return &PendingMeasurement{}
}

// ApplySend records the send-side timestamps T1 (prober send time) and T2
// (send-completion timestamp), which become known only once SendProbe returns.
// Until this is called the measurement can never be Complete(), so the ACK
// handlers cannot finalize (and delete) the entry before the send path has
// recorded T1/T2 — even if both ACKs have already arrived.
func (m *PendingMeasurement) ApplySend(t1, t2 uint64) {
	m.t1 = t1
	m.t2 = t2
	m.sendApplied = true
}

// ApplyFirstAck records the timestamps associated with the first ACK: T3 (the
// responder recv timestamp echoed in the ACK) and T5 (the prober's recv
// timestamp for this ACK). A repeated first ACK of the same pair changes
// nothing.
func (m *PendingMeasurement) ApplyFirstAck(t3, t5 uint64) {
	pair := m.pairOf(t3)
	if pair == nil || pair.firstArrived {
		return
	}
	pair.t3, pair.t5 = t3, t5
	pair.firstArrived = true
}

// ApplySecondAck records the timestamps associated with the second ACK: T3 and
// T4 (both carried in the ACK payload) and T6 (the prober's recv time for this
// ACK, captured by the caller). A repeated second ACK of the same pair changes
// nothing.
func (m *PendingMeasurement) ApplySecondAck(t3, t4, t6 uint64) {
	pair := m.pairOf(t3)
	if pair == nil || pair.secondArrived {
		return
	}
	pair.t3, pair.t4, pair.t6 = t3, t4, t6
	pair.secondArrived = true
}

// pairOf returns the pair that an ACK with the given T3 belongs to: a known
// pair, an unused one for a new T3, or nil when maxAckPairs others are known.
func (m *PendingMeasurement) pairOf(t3 uint64) *ackPair {
	for i := range m.pairs {
		if pair := &m.pairs[i]; !pair.used() || pair.t3 == t3 {
			return pair
		}
	}
	return nil
}

// Complete reports whether the send-side timestamps and both ACKs of one pair
// have arrived, so the measurement is ready to be finalized into a
// ProbeResult. Requiring sendApplied guarantees T1/T2 are present in the
// result and that an ACK-only arrival (before the send completes) cannot
// finalize the entry prematurely.
func (m *PendingMeasurement) Complete() bool {
	return m.sendApplied && m.reported().complete()
}

// Result copies the timestamps into a ProbeResult; those that have not arrived
// are zero. T3 to T6 are always of one ACK pair. Caller-owned fields (sequence
// number, target metadata, Success) are filled in by the caller.
func (m *PendingMeasurement) Result() ProbeResult {
	pair := m.reported()
	return ProbeResult{
		T1: m.t1,
		T2: m.t2,
		T3: pair.t3,
		T4: pair.t4,
		T5: pair.t5,
		T6: pair.t6,
	}
}

// reported returns the pair that a result shows: of the complete pairs the one
// that answered first, or, when none is complete, the one that answered first.
func (m *PendingMeasurement) reported() *ackPair {
	for i := range m.pairs {
		if m.pairs[i].complete() {
			return &m.pairs[i]
		}
	}
	return &m.pairs[0]
}

// MarshalJSON writes everything that the measurement holds, for the traces that
// tests record (docs/verification.md). A result shows only one of the pairs.
func (m *PendingMeasurement) MarshalJSON() ([]byte, error) {
	type pair struct {
		T3     uint64 `json:"t3"`
		T4     uint64 `json:"t4"`
		T5     uint64 `json:"t5"`
		T6     uint64 `json:"t6"`
		First  bool   `json:"first"`
		Second bool   `json:"second"`
	}
	entry := struct {
		T1    uint64 `json:"t1"`
		T2    uint64 `json:"t2"`
		Sent  bool   `json:"sent"`
		Pairs []pair `json:"pairs"`
	}{T1: m.t1, T2: m.t2, Sent: m.sendApplied, Pairs: []pair{}}
	for _, p := range m.pairs {
		if p.used() {
			entry.Pairs = append(entry.Pairs, pair{p.t3, p.t4, p.t5, p.t6, p.firstArrived, p.secondArrived})
		}
	}
	return json.Marshal(entry)
}
