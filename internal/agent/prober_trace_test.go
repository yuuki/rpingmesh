package agent

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// traceDirEnv names the directory in which the tests of the probe life cycle
// write their traces. `make test-trace` sets it, and has the Lean model replay the
// traces (docs/verification.md).
const traceDirEnv = "RPINGMESH_TRACE_DIR"

// traceLine is one step of the life cycle in a trace. The checker recomputes from
// it what should have happened: a line holds raw inputs and the state after the
// step, and not what the prober made of an input.
type traceLine struct {
	Step string `json:"step"`
	Seq  uint64 `json:"seq,omitempty"`
	// Entry is the pending entry of Seq after the step; null when it has none.
	Entry *probe.PendingMeasurement `json:"entry"`

	At  int64  `json:"at,omitempty"`
	GID string `json:"gid,omitempty"` // the target (register), or the source of the event
	QPN uint32 `json:"qpn,omitempty"`
	T1  uint64 `json:"t1,omitempty"`
	T2  uint64 `json:"t2,omitempty"`

	IsSend   bool   `json:"is_send,omitempty"`
	IsAck    bool   `json:"is_ack,omitempty"`
	Status   int32  `json:"status,omitempty"`
	AckType  uint8  `json:"ack_type,omitempty"`
	T3       uint64 `json:"t3,omitempty"`
	T4       uint64 `json:"t4,omitempty"`
	Received uint64 `json:"received,omitempty"`

	Expired []uint64 `json:"expired,omitempty"`
	Pending int      `json:"pending,omitempty"`

	Outcome    string     `json:"outcome,omitempty"`
	Timestamps *[6]uint64 `json:"timestamps,omitempty"`
}

// recordTrace makes p write its steps to a new file in RPINGMESH_TRACE_DIR, if that
// is set. name tells the traces of one test apart. The returned function ends the trace.
func recordTrace(t *testing.T, p *Prober, name string) (end func()) {
	t.Helper()
	dir := os.Getenv(traceDirEnv)
	if dir == "" {
		return func() {}
	}
	name = regexp.MustCompile(`[^A-Za-z0-9_.-]+`).ReplaceAllString(t.Name()+"_"+name, "_")
	file, err := os.Create(filepath.Join(dir, name+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	// Steps of different goroutines: pendingMu orders all but the emissions.
	var mu sync.Mutex
	out := bufio.NewWriter(file)
	enc := json.NewEncoder(out)
	write := func(line any) {
		if err := enc.Encode(line); err != nil {
			t.Errorf("trace %s: %v", name, err)
		}
	}
	write(map[string]any{"trace": "probe_lifecycle", "version": 1})
	p.observe = func(step *probeStep) {
		mu.Lock()
		defer mu.Unlock()
		write(newTraceLine(step))
	}
	return func() {
		mu.Lock()
		defer mu.Unlock()
		p.observe = nil
		if err := out.Flush(); err != nil {
			t.Error(err)
		}
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}
}

func newTraceLine(step *probeStep) traceLine {
	line := traceLine{Step: string(step.kind), Seq: step.seq, T1: step.t1, T2: step.t2, Pending: step.pending}
	if step.pp != nil {
		line.Entry = step.pp.meas
	}
	if !step.at.IsZero() {
		line.At = step.at.UnixNano()
	}
	switch step.kind {
	case stepRegister:
		line.GID, line.QPN = hex.EncodeToString(step.pp.targetGID[:]), step.pp.targetQPN
	case stepEvent:
		e := step.event
		line.GID, line.QPN = hex.EncodeToString(e.SourceGID[:]), e.SourceQPN
		line.IsSend, line.IsAck, line.Status, line.AckType = e.IsSend, e.IsAck, e.Status, e.AckType
		line.T3, line.T4, line.Received = e.T3, e.T4, step.received
	case stepSweep:
		for _, result := range step.expired {
			line.Expired = append(line.Expired, result.SequenceNum)
		}
	case stepEmit:
		r := step.result
		line.Outcome = strings.ToLower(outcomeOf(r))
		line.Timestamps = &[6]uint64{r.T1, r.T2, r.T3, r.T4, r.T5, r.T6}
	}
	return line
}
