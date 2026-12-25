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

// TestPendingMeasurement_FirstAckT3Wins verifies that when the two ACKs carry
// differing T3 values (e.g., due to a responder-side quirk), the first ACK's
// T3 is used regardless of arrival order.
func TestPendingMeasurement_FirstAckT3Wins(t *testing.T) {
	// First ACK arrives first, then second ACK carries a different T3.
	m1 := NewPendingMeasurement()
	m1.ApplySend(100, 101)
	m1.ApplyFirstAck(200, 301)
	m1.ApplySecondAck(999 /*divergent t3*/, 202, 302)
	if m1.Result().T3 != 200 {
		t.Errorf("in-order: T3 = %d, want 200 (first ACK wins)", m1.Result().T3)
	}

	// Second ACK arrives first with a divergent T3, then the first ACK
	// overwrites it with the authoritative value.
	m2 := NewPendingMeasurement()
	m2.ApplySend(100, 101)
	m2.ApplySecondAck(999 /*divergent t3*/, 202, 302)
	if m2.Result().T3 != 999 {
		t.Errorf("out-of-order interim: T3 = %d, want 999 (only second ACK seen)", m2.Result().T3)
	}
	m2.ApplyFirstAck(200, 301)
	if m2.Result().T3 != 200 {
		t.Errorf("out-of-order final: T3 = %d, want 200 (first ACK wins)", m2.Result().T3)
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
