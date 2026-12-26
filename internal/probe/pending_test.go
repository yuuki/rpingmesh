package probe

import (
	"reflect"
	"testing"
)

// TestPendingMeasurement_InOrder verifies the normal case where the send-side
// timestamps are applied first, then the first ACK, then the second ACK.
func TestPendingMeasurement_InOrder(t *testing.T) {
	m := NewPendingMeasurement()

	if m.Complete() {
		t.Fatal("measurement should not be complete before any input")
	}

	m.ApplySend(100 /*t1*/, 101 /*t2*/)
	if m.Complete() {
		t.Fatal("measurement should not be complete after only the send timestamps")
	}

	m.ApplyFirstAck(200 /*t3*/, 301 /*t5*/)
	if m.Complete() {
		t.Fatal("measurement should not be complete after only the first ACK")
	}

	m.ApplySecondAck(200 /*t3*/, 202 /*t4*/, 302 /*t6*/)
	if !m.Complete() {
		t.Fatal("measurement should be complete after send timestamps and both ACKs")
	}

	got := m.Result()
	want := ProbeResult{T1: 100, T2: 101, T3: 200, T4: 202, T5: 301, T6: 302}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Result = %+v, want %+v", got, want)
	}
}

// TestPendingMeasurement_OutOfOrder verifies that a second ACK arriving before
// the first ACK is accepted and the measurement still completes with all six
// timestamps intact. This is the regression guard for the reorder bug where a
// second-ACK-first arrival orphaned the first ACK and lost the measurement.
func TestPendingMeasurement_OutOfOrder(t *testing.T) {
	m := NewPendingMeasurement()
	m.ApplySend(100, 101)

	// Second ACK arrives first: T3, T4, T6 recorded; T5 still unknown.
	m.ApplySecondAck(200 /*t3*/, 202 /*t4*/, 302 /*t6*/)
	if m.Complete() {
		t.Fatal("measurement should not be complete after only the second ACK")
	}

	// First ACK arrives afterwards: supplies T5 and authoritative T3.
	m.ApplyFirstAck(200 /*t3*/, 301 /*t5*/)
	if !m.Complete() {
		t.Fatal("measurement should be complete after both ACKs (out of order)")
	}

	got := m.Result()
	want := ProbeResult{T1: 100, T2: 101, T3: 200, T4: 202, T5: 301, T6: 302}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Result = %+v, want %+v", got, want)
	}
}

// TestPendingMeasurement_BothAcksBeforeSend verifies the low-latency race that
// motivated registering the pending entry before the send: both ACKs can be
// processed before SendProbe returns and applies T1/T2. The measurement must
// NOT be considered complete until ApplySend supplies the send-side
// timestamps, at which point it completes with all six timestamps intact.
func TestPendingMeasurement_BothAcksBeforeSend(t *testing.T) {
	m := NewPendingMeasurement()

	// Both ACKs arrive while the send is still in progress (T1/T2 unknown).
	m.ApplyFirstAck(200 /*t3*/, 301 /*t5*/)
	m.ApplySecondAck(200 /*t3*/, 202 /*t4*/, 302 /*t6*/)
	if m.Complete() {
		t.Fatal("measurement must not complete before the send timestamps are applied")
	}

	// The send finally completes and records T1/T2, completing the measurement.
	m.ApplySend(100 /*t1*/, 101 /*t2*/)
	if !m.Complete() {
		t.Fatal("measurement should be complete once the send timestamps arrive after both ACKs")
	}

	got := m.Result()
	want := ProbeResult{T1: 100, T2: 101, T3: 200, T4: 202, T5: 301, T6: 302}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Result = %+v, want %+v", got, want)
	}
}

// TestPendingMeasurement_OneAckBeforeSend covers the mixed case where only one
// ACK beats the send completion.
func TestPendingMeasurement_OneAckBeforeSend(t *testing.T) {
	m := NewPendingMeasurement()

	// First ACK beats the send completion.
	m.ApplyFirstAck(200, 301)
	m.ApplySend(100, 101)
	if m.Complete() {
		t.Fatal("measurement should not be complete with only send timestamps and first ACK")
	}

	m.ApplySecondAck(200, 202, 302)
	if !m.Complete() {
		t.Fatal("measurement should be complete once the second ACK arrives")
	}

	got := m.Result()
	want := ProbeResult{T1: 100, T2: 101, T3: 200, T4: 202, T5: 301, T6: 302}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Result = %+v, want %+v", got, want)
	}
}

// ackOfPair applies one ACK of an ACK pair. The two ACKs of a pair carry the
// same T3; every timestamp of pair B differs from that of pair A.
type ackOfPair func(*PendingMeasurement)

func ackPairs() (firstA, secondA, firstB, secondB ackOfPair) {
	return func(m *PendingMeasurement) { m.ApplyFirstAck(300, 500) },
		func(m *PendingMeasurement) { m.ApplySecondAck(300, 400, 600) },
		func(m *PendingMeasurement) { m.ApplyFirstAck(310, 510) },
		func(m *PendingMeasurement) { m.ApplySecondAck(310, 410, 610) }
}

func timestampsOf(m *PendingMeasurement) [6]uint64 {
	r := m.Result()
	return [6]uint64{r.T1, r.T2, r.T3, r.T4, r.T5, r.T6}
}

// When the network duplicates a probe, the responder answers twice. A
// measurement completes with the first pair of which both ACKs arrived, in
// whatever order the ACKs of the two pairs mix, and never combines two pairs.
func TestPendingMeasurement_AckPairsAreNotMixed(t *testing.T) {
	firstA, secondA, firstB, secondB := ackPairs()
	pairA := [6]uint64{100, 200, 300, 400, 500, 600}
	pairB := [6]uint64{100, 200, 310, 410, 510, 610}
	for _, tc := range []struct {
		name string
		acks []ackOfPair // the last one completes a pair
		want [6]uint64
	}{
		{"first B between the ACKs of A", []ackOfPair{firstA, firstB, secondA}, pairA},
		{"second B between the ACKs of A", []ackOfPair{firstA, secondB, secondA}, pairA},
		{"first ACK of A lost", []ackOfPair{secondA, firstB, secondB}, pairB},
		{"first ACK of A lost, B reordered", []ackOfPair{secondA, secondB, firstB}, pairB},
		{"second ACK of A lost", []ackOfPair{firstA, firstB, secondB}, pairB},
		{"second ACK of A lost, B reordered", []ackOfPair{firstA, secondB, firstB}, pairB},
		{"copies of the ACKs of A", []ackOfPair{firstA, firstA, firstB, firstA, secondB}, pairB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewPendingMeasurement()
			m.ApplySend(100, 200)
			for i, apply := range tc.acks {
				if m.Complete() {
					t.Fatalf("complete after %d ACKs, before both ACKs of one pair arrived", i)
				}
				apply(m)
			}
			if !m.Complete() {
				t.Fatal("not complete although both ACKs of one pair arrived")
			}
			if got := timestampsOf(m); got != tc.want {
				t.Errorf("T1..T6 = %v, want %v", got, tc.want)
			}

			// The same ACKs before the send completion give the same result.
			late := NewPendingMeasurement()
			for _, apply := range tc.acks {
				apply(late)
			}
			if late.Complete() {
				t.Error("complete without the send timestamps")
			}
			late.ApplySend(100, 200)
			if got := timestampsOf(late); !late.Complete() || got != tc.want {
				t.Errorf("send completion last: complete=%t, T1..T6 = %v, want %v", late.Complete(), got, tc.want)
			}
		})
	}
}

// Halves of two pairs are no measurement. The timestamps kept for the timeout
// are those of the pair that answered first, not a mixture.
func TestPendingMeasurement_HalvesOfTwoPairs(t *testing.T) {
	firstA, secondA, firstB, secondB := ackPairs()
	for _, tc := range []struct {
		name string
		acks []ackOfPair
		want [6]uint64
	}{
		{"first A, second B", []ackOfPair{firstA, secondB}, [6]uint64{100, 200, 300, 0, 500, 0}},
		{"second B, first A", []ackOfPair{secondB, firstA}, [6]uint64{100, 200, 310, 410, 0, 610}},
		{"second A, first B", []ackOfPair{secondA, firstB}, [6]uint64{100, 200, 300, 400, 0, 600}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewPendingMeasurement()
			m.ApplySend(100, 200)
			for _, apply := range tc.acks {
				apply(m)
			}
			if m.Complete() {
				t.Error("complete with one ACK of each pair")
			}
			if got := timestampsOf(m); got != tc.want {
				t.Errorf("T1..T6 = %v, want %v", got, tc.want)
			}
		})
	}
}

// When both pairs are there before the send completion, the pair that answered
// first counts, however the other ACKs arrived.
func TestPendingMeasurement_TwoCompletePairs(t *testing.T) {
	firstA, secondA, firstB, secondB := ackPairs()
	m := NewPendingMeasurement()
	for _, apply := range []ackOfPair{firstA, firstB, secondB, secondA} {
		apply(m)
	}
	m.ApplySend(100, 200)
	if got, want := timestampsOf(m), [6]uint64{100, 200, 300, 400, 500, 600}; !m.Complete() || got != want {
		t.Errorf("complete=%t, T1..T6 = %v, want %v", m.Complete(), got, want)
	}
}

// The state of a measurement is bounded: ACKs of a third pair are dropped, and
// they neither replace nor complete a pair that is kept.
func TestPendingMeasurement_ThirdPairIsDropped(t *testing.T) {
	firstA, _, firstB, secondB := ackPairs()
	m := NewPendingMeasurement()
	m.ApplySend(100, 200)
	firstA(m)
	firstB(m)
	m.ApplyFirstAck(320, 520)
	m.ApplySecondAck(320, 420, 620)
	if m.Complete() {
		t.Fatalf("completed by a third pair: T1..T6 = %v", timestampsOf(m))
	}
	secondB(m)
	if got, want := timestampsOf(m), [6]uint64{100, 200, 310, 410, 510, 610}; !m.Complete() || got != want {
		t.Errorf("complete=%t, T1..T6 = %v, want %v", m.Complete(), got, want)
	}
}

// A network can deliver one ACK twice. The copy arrives later, so its receive
// time (T5 or T6) must not replace that of the first copy: the measurement
// would depend on when the copy arrived.
func TestPendingMeasurement_FirstCopyOfAckWins(t *testing.T) {
	first := func(m *PendingMeasurement) { m.ApplyFirstAck(300, 500) }
	firstCopy := func(m *PendingMeasurement) { m.ApplyFirstAck(300, 550) }
	second := func(m *PendingMeasurement) { m.ApplySecondAck(300, 400, 600) }
	secondCopy := func(m *PendingMeasurement) { m.ApplySecondAck(300, 400, 650) }

	want := [6]uint64{100, 200, 300, 400, 500, 600}
	for name, acks := range map[string][]func(*PendingMeasurement){
		"copy of the first ACK":  {first, firstCopy, second},
		"copy of the second ACK": {second, secondCopy, first},
		"copies of both":         {first, second, firstCopy, secondCopy},
	} {
		t.Run(name, func(t *testing.T) {
			m := NewPendingMeasurement()
			for _, apply := range acks {
				apply(m)
			}
			m.ApplySend(100, 200)
			if !m.Complete() {
				t.Fatal("measurement is not complete")
			}
			r := m.Result()
			if got := [6]uint64{r.T1, r.T2, r.T3, r.T4, r.T5, r.T6}; got != want {
				t.Errorf("T1..T6 = %v, want %v", got, want)
			}
		})
	}
}

// TestPendingMeasurement_ResultFeedsCalculateRTT verifies that a completed
// measurement produces a ProbeResult that CalculateRTT accepts as valid once
// the caller-owned Success flag is set.
func TestPendingMeasurement_ResultFeedsCalculateRTT(t *testing.T) {
	m := NewPendingMeasurement()
	m.ApplySend(100_000, 101_000)
	m.ApplyFirstAck(200_000, 301_000)
	m.ApplySecondAck(200_000, 202_000, 302_000)

	res := m.Result()
	res.Success = true
	rtt := CalculateRTT(&res)
	if !rtt.Valid {
		t.Fatalf("expected valid RTT, got error: %s", rtt.ValidationError)
	}
}
