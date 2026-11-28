package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/proto/controller_agent"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeAnalyzer records ingest calls and returns a scripted violation count so
// the ReportProbeAnalysis handler can be tested without the real analyzer.
type fakeAnalyzer struct {
	calls      int
	lastReport *controller_agent.ProbeAnalysisReport
	violations int
}

func (f *fakeAnalyzer) Ingest(_ context.Context, r *controller_agent.ProbeAnalysisReport) int {
	f.calls++
	f.lastReport = r
	return f.violations
}

func TestReportProbeAnalysis_WithAnalyzer(t *testing.T) {
	svc := newTestService(&fakeRegistry{})
	az := &fakeAnalyzer{violations: 2}
	svc.SetAnalyzer(az)

	report := &controller_agent.ProbeAnalysisReport{
		AgentId: "agent-1",
		Summaries: []*controller_agent.PathSummary{
			summaryFixture("tor-a", "tor-b", 100, 50),
		},
	}
	ack, err := svc.ReportProbeAnalysis(context.Background(), report)
	if err != nil {
		t.Fatalf("ReportProbeAnalysis: %v", err)
	}
	if !ack.GetAccepted() {
		t.Errorf("Accepted = false, want true")
	}
	if ack.GetSloViolations() != 2 {
		t.Errorf("SloViolations = %d, want 2", ack.GetSloViolations())
	}
	if az.calls != 1 {
		t.Errorf("analyzer.Ingest calls = %d, want 1", az.calls)
	}
	if got := len(az.lastReport.GetSummaries()); got != 1 {
		t.Errorf("analyzer saw %d summaries, want 1", got)
	}
}

func TestReportProbeAnalysis_NoAnalyzer(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	ack, err := svc.ReportProbeAnalysis(context.Background(), &controller_agent.ProbeAnalysisReport{
		AgentId: "agent-1",
	})
	if err != nil {
		t.Fatalf("ReportProbeAnalysis: %v", err)
	}
	if ack.GetAccepted() {
		t.Errorf("Accepted = true, want false when analyzer disabled")
	}
}

func TestReportProbeAnalysis_EmptyAgentID(t *testing.T) {
	svc := newTestService(&fakeRegistry{})
	svc.SetAnalyzer(&fakeAnalyzer{})

	_, err := svc.ReportProbeAnalysis(context.Background(), &controller_agent.ProbeAnalysisReport{})
	if err == nil {
		t.Fatal("expected InvalidArgument for empty agent_id, got nil")
	}
	if code := statusCode(t, err); code != codes.InvalidArgument {
		t.Errorf("status code = %v, want InvalidArgument", code)
	}
}

func summaryFixture(sourceTor, targetTor string, total, failed uint32) *controller_agent.PathSummary {
	return &controller_agent.PathSummary{
		SourceGid:    "fe80::1",
		SourceTorId:  sourceTor,
		TargetGid:    "fe80::2",
		TargetTorId:  targetTor,
		ProbeTotal:   total,
		ProbeFailed:  failed,
		ProbeSuccess: total - failed,
	}
}

// TestReportProbeAnalysis_BoundsAgentID verifies that a report whose
// agent_id is longer than a registration's may be, or holds a NUL byte, is
// rejected before it reaches the analyzer, which keeps the ID in memory.
func TestReportProbeAnalysis_BoundsAgentID(t *testing.T) {
	for _, tc := range []struct {
		name, agentID string
		want          codes.Code
	}{
		{"at the limit", strings.Repeat("a", maxFieldLen), codes.OK},
		{"one byte over", strings.Repeat("a", maxFieldLen+1), codes.InvalidArgument},
		{"512 KiB", strings.Repeat("a", 512<<10), codes.InvalidArgument},
		{"NUL byte", "agent\x00-1", codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestService(&fakeRegistry{})
			az := &fakeAnalyzer{}
			svc.SetAnalyzer(az)
			_, err := svc.ReportProbeAnalysis(context.Background(), &controller_agent.ProbeAnalysisReport{
				AgentId:   tc.agentID,
				Summaries: []*controller_agent.PathSummary{summaryFixture("tor-a", "tor-b", 100, 1)},
			})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("status = %v, want %v (%v)", got, tc.want, err)
			}
			if wantCalls := map[bool]int{true: 1, false: 0}[tc.want == codes.OK]; az.calls != wantCalls {
				t.Errorf("analyzer.Ingest calls = %d, want %d", az.calls, wantCalls)
			}
		})
	}
}

// TestHoldsRNIC verifies the record of served registrations that fault
// localization checks a report's source RNICs against: an RNIC is held by
// the agent that registered it, in any spelling of the GID, not by another
// agent, not when the registry skipped it, and not after the record expired.
func TestHoldsRNIC(t *testing.T) {
	const (
		held    = "fe80:0000:0000:0000:0000:0000:0000:0001"
		skipped = "fe80:0000:0000:0000:0000:0000:0000:0002"
	)
	now := time.Unix(1_700_000_000, 0)
	svc := newTestService(&fakeRegistry{registerSkipped: []string{skipped}})
	svc.now = func() time.Time { return now }

	if svc.HoldsRNIC("agent-1", held) {
		t.Fatal("an RNIC is held before any registration")
	}
	resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId: "agent-1",
		Rnics:   []*controller_agent.RnicInfo{{Gid: held, Qpn: 1}, {Gid: skipped, Qpn: 2}},
	})
	if err != nil || !resp.GetSuccess() {
		t.Fatalf("RegisterAgent: %v, %+v", err, resp)
	}

	for _, tc := range []struct {
		name, agentID, gid string
		want               bool
	}{
		{"the registering agent", "agent-1", held, true},
		{"the same GID, abbreviated", "agent-1", "fe80::1", true},
		{"another agent", "agent-2", held, false},
		{"no agent", "", held, false},
		{"an RNIC the registry skipped", "agent-1", skipped, false},
		{"an RNIC nobody registered", "agent-1", "fe80::3", false},
		{"not a GID", "agent-1", "not-a-gid", false},
	} {
		if got := svc.HoldsRNIC(tc.agentID, tc.gid); got != tc.want {
			t.Errorf("%s: HoldsRNIC(%q, %q) = %v, want %v", tc.name, tc.agentID, tc.gid, got, tc.want)
		}
	}

	now = now.Add(sourceOwnerTTL)
	if !svc.HoldsRNIC("agent-1", held) {
		t.Error("the record expired before sourceOwnerTTL passed")
	}
	now = now.Add(time.Second)
	if svc.HoldsRNIC("agent-1", held) {
		t.Error("the record outlived sourceOwnerTTL without a new registration")
	}
}

// TestRecordSources_IsBounded verifies that the record of served
// registrations stops growing at maxSourceOwners and takes new RNICs again
// once old records expired.
func TestRecordSources_IsBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	svc := newTestService(&fakeRegistry{})
	svc.now = func() time.Time { return now }
	rnic := func(i int) *controller_agent.RnicInfo {
		return &controller_agent.RnicInfo{Gid: fmt.Sprintf("fd00::%x:%x", i>>16, i&0xffff)}
	}
	batch := make([]*controller_agent.RnicInfo, 0, 4096)
	for i := 0; i < maxSourceOwners+4096; i++ {
		batch = append(batch, rnic(i))
		if len(batch) == cap(batch) {
			svc.recordSources("agent-1", batch, nil)
			batch = batch[:0]
		}
	}
	if len(svc.sources) != maxSourceOwners {
		t.Fatalf("%d records, want %d", len(svc.sources), maxSourceOwners)
	}
	if svc.HoldsRNIC("agent-1", rnic(maxSourceOwners+1).GetGid()) {
		t.Error("an RNIC registered into a full table is held")
	}
	now = now.Add(sourceOwnerTTL + time.Second)
	svc.recordSources("agent-2", []*controller_agent.RnicInfo{rnic(maxSourceOwners + 1)}, nil)
	if !svc.HoldsRNIC("agent-2", rnic(maxSourceOwners+1).GetGid()) || len(svc.sources) != 1 {
		t.Errorf("after the old records expired: %d records, want only the new one", len(svc.sources))
	}
}

// observingAnalyzer is a fake analyzer that records the changed responders
// it is told about.
type observingAnalyzer struct {
	fakeAnalyzer
	changed [][]string
	since   []time.Time
	at      []time.Time
}

func (o *observingAnalyzer) ResponderChanged(gids []string, since, at time.Time) {
	o.changed = append(o.changed, append([]string(nil), gids...))
	o.since = append(o.since, since)
	o.at = append(o.at, at)
}

// TestRegisterAgent_ReportsChangedResponders verifies that the analyzer
// learns when an agent registers a responder queue pair other than the one
// it registered before, and since when the old one may be gone: the probes
// other agents send to it are lost until they refresh their pinglists. A
// heartbeat with the same queue pairs is not reported. An RNIC this process
// has no record of is reported as changed since sourceOwnerTTL ago, because
// nothing tells whether its agent restarted while this controller was down.
func TestRegisterAgent_ReportsChangedResponders(t *testing.T) {
	const (
		a = "fe80:0000:0000:0000:0000:0000:0000:0001"
		b = "fe80:0000:0000:0000:0000:0000:0000:0002"
		c = "fe80:0000:0000:0000:0000:0000:0000:0003"
	)
	now := time.Unix(1_700_000_000, 0)
	fake := &fakeRegistry{registerSkipped: []string{c}}
	svc := newTestService(fake)
	svc.now = func() time.Time { return now }
	az := &observingAnalyzer{}
	svc.SetAnalyzer(az)
	register := func(qpnA, qpnB uint32) {
		t.Helper()
		resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
			AgentId: "agent-1",
			Rnics:   []*controller_agent.RnicInfo{{Gid: a, Qpn: qpnA}, {Gid: b, Qpn: qpnB}, {Gid: c, Qpn: 9}},
		})
		if err != nil || !resp.GetSuccess() {
			t.Fatalf("RegisterAgent: %v, %+v", err, resp)
		}
	}
	// expect checks the number of reports so far and the latest of them.
	expect := func(what string, calls int, gids string, since, at time.Time) {
		t.Helper()
		if len(az.changed) != calls {
			t.Fatalf("%s: %d reports of changed responders, want %d", what, len(az.changed), calls)
		}
		last := calls - 1
		if got := strings.Join(az.changed[last], ","); got != gids || !az.since[last].Equal(since) || !az.at[last].Equal(at) {
			t.Errorf("%s: changed %s since %v at %v; want %s since %v at %v", what, got, az.since[last], az.at[last], gids, since, at)
		}
	}

	// The RNIC the registry skipped is never reported: it is not this
	// agent's.
	register(1, 2)
	first := now
	expect("first registration", 1, a+","+b, first.Add(-sourceOwnerTTL), first)

	now = now.Add(time.Minute)
	register(1, 2)
	heartbeat := now
	expect("heartbeat with the same queue pairs: no new report", 1, a+","+b, first.Add(-sourceOwnerTTL), first)

	now = now.Add(20 * time.Second)
	register(1, 7)
	expect("one queue pair changed", 2, b, heartbeat, now)

	// No registration for longer than the record lasts: unknown again.
	now = now.Add(sourceOwnerTTL + time.Second)
	register(1, 7)
	expect("after the record expired", 3, a+","+b, now.Add(-sourceOwnerTTL), now)

	// An analyzer that does not observe responders is not asked.
	svc.SetAnalyzer(&fakeAnalyzer{})
	now = now.Add(time.Minute)
	register(5, 6)
}
