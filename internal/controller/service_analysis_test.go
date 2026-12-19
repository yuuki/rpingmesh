package controller

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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

func TestReportProbeAnalysis_WithoutLocalizationKeepsLegacyIDs(t *testing.T) {
	svc := newTestService(&fakeRegistry{})
	az := &fakeAnalyzer{}
	svc.SetAnalyzer(az)
	_, err := svc.ReportProbeAnalysis(context.Background(), &controller_agent.ProbeAnalysisReport{
		AgentId:   strings.Repeat("a", maxFieldLen+1),
		Summaries: []*controller_agent.PathSummary{summaryFixture("tor-a", "tor-b", 100, 1)},
	})
	if err != nil || az.calls != 1 {
		t.Fatalf("unexpected rejection with localization disabled: calls=%d err=%v", az.calls, err)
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
			svc.TrackSources()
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
	svc.TrackSources()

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

// TestRegisterAgent_KeepsNoRecordWithoutTrackSources verifies that a
// controller without fault localization keeps no state about registrations
// in this process: no record, nothing held, and the analyzer is not told
// about responders.
func TestRegisterAgent_KeepsNoRecordWithoutTrackSources(t *testing.T) {
	const gid = "fe80:0000:0000:0000:0000:0000:0000:0001"
	svc := newTestService(&fakeRegistry{})
	az := &observingAnalyzer{}
	svc.SetAnalyzer(az)
	for _, qpn := range []uint32{1, 1, 2} {
		resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
			AgentId: "agent-1",
			Rnics:   []*controller_agent.RnicInfo{{Gid: gid, Qpn: qpn}},
		})
		if err != nil || !resp.GetSuccess() {
			t.Fatalf("RegisterAgent: %v, %+v", err, resp)
		}
	}
	if svc.sources != nil {
		t.Errorf("a record of registrations exists without TrackSources: %+v", svc.sources)
	}
	if svc.HoldsRNIC("agent-1", gid) || svc.SourcesUnrecorded() {
		t.Error("an RNIC is held, or the record reads as full, without a record")
	}
	if len(az.changed) != 0 {
		t.Errorf("the analyzer was told about changed responders without a record: %v", az.changed)
	}
}

// sourceTableRNIC is the i-th RNIC of the tests that fill the record of
// registrations.
func sourceTableRNIC(i int) *controller_agent.RnicInfo {
	return &controller_agent.RnicInfo{Gid: fmt.Sprintf("fd00::%x:%x", i>>16, i&0xffff), Qpn: 1}
}

// fillSourceTable registers maxSourceOwners RNICs, sixteen per agent, and
// returns the service with its clock.
func fillSourceTable(t *testing.T) (*ControllerService, *time.Time) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	svc := newTestService(&fakeRegistry{})
	svc.now = func() time.Time { return now }
	svc.TrackSources()
	batch := make([]*controller_agent.RnicInfo, 0, 16)
	for i := 0; i < maxSourceOwners; i++ {
		batch = append(batch, sourceTableRNIC(i))
		if len(batch) == cap(batch) {
			svc.recordSources(fmt.Sprintf("agent-%d", i/cap(batch)), batch, nil)
			batch = batch[:0]
		}
	}
	if n := svc.sources.len(); n != maxSourceOwners {
		t.Fatalf("%d records, want %d", n, maxSourceOwners)
	}
	return svc, &now
}

// TestRecordSources_IsBounded verifies the bounds of the record of served
// registrations, on a table filled to maxSourceOwners:
//   - it does not grow further, and the agents in it keep their records;
//   - a registration costs work in proportion to its RNICs and not to the
//     table: the heartbeat of a known agent reads and writes each of its
//     records once, and a new agent's registration reads once per RNIC;
//   - records that expired leave the table within two sourceOwnerTTL, a
//     generation at a time, and new RNICs are recorded again.
func TestRecordSources_IsBounded(t *testing.T) {
	svc, now := fillSourceTable(t)
	table := svc.sources
	known := []*controller_agent.RnicInfo{sourceTableRNIC(0), sourceTableRNIC(1), sourceTableRNIC(2)}
	fresh := []*controller_agent.RnicInfo{sourceTableRNIC(maxSourceOwners + 1), sourceTableRNIC(maxSourceOwners + 2)}

	*now = now.Add(time.Minute)
	before := table.touched
	if changed, _ := svc.recordSources("agent-0", known, nil); len(changed) != 0 {
		t.Errorf("a heartbeat at a full table reports changed responders: %v", changed)
	}
	if work := table.touched - before; work != uint64(2*len(known)) {
		t.Errorf("a heartbeat of %d RNICs at a full table touched %d records, want %d", len(known), work, 2*len(known))
	}
	before = table.touched
	svc.recordSources("agent-new", fresh, nil)
	if work := table.touched - before; work != uint64(len(fresh)) {
		t.Errorf("a new agent with %d RNICs at a full table touched %d records, want %d", len(fresh), work, len(fresh))
	}
	if n := table.len(); n != maxSourceOwners {
		t.Errorf("%d records after registrations at a full table, want %d", n, maxSourceOwners)
	}
	if !svc.HoldsRNIC("agent-0", known[0].GetGid()) || svc.HoldsRNIC("agent-new", fresh[0].GetGid()) {
		t.Error("at a full table: want the known agent's RNIC held and the new agent's not")
	}

	// One sourceOwnerTTL after the last write of the others, their records
	// have expired but are still in the table as the previous generation.
	*now = now.Add(sourceOwnerTTL + time.Second)
	svc.recordSources("agent-0", known, nil)
	if n := table.len(); n != maxSourceOwners {
		t.Errorf("%d records one generation later, want %d (expired, not yet dropped)", n, maxSourceOwners)
	}
	if svc.HoldsRNIC("agent-1", sourceTableRNIC(16).GetGid()) {
		t.Error("an expired record still vouches for its agent")
	}
	// Another one later that generation is dropped as a whole, without a
	// scan: only the records written since are left.
	*now = now.Add(sourceOwnerTTL + time.Second)
	before = table.touched
	svc.recordSources("agent-new", fresh, nil)
	if work := table.touched - before; work != uint64(2*len(fresh)) {
		t.Errorf("the registration that drops a generation touched %d records, want %d", work, 2*len(fresh))
	}
	if n := table.len(); n != len(known)+len(fresh) || !svc.HoldsRNIC("agent-new", fresh[0].GetGid()) {
		t.Errorf("after two generations: %d records, want the %d written since, with the new agent's RNIC held", n, len(known)+len(fresh))
	}
}

// TestRegisterAgent_AtAFullSourceTable verifies what a full record of
// registrations means for an agent that is not in it: its RNICs are not
// held, the service says that the record is full for as long as such a
// registration would have counted (so that the localizer can name the
// reason for refusing the agent's reports), a warning says so at most once
// a minute, and the analyzer is told at every registration that the RNIC's
// responder may have changed, because nothing would tell when it does.
func TestRegisterAgent_AtAFullSourceTable(t *testing.T) {
	const gid = "fe80:0000:0000:0000:0000:0000:0000:0001"
	svc, now := fillSourceTable(t)
	az := &observingAnalyzer{}
	svc.SetAnalyzer(az)
	if svc.SourcesUnrecorded() {
		t.Fatal("the record reads as full before it refused an RNIC")
	}
	var logs bytes.Buffer
	restore := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = restore })
	register := func() {
		t.Helper()
		resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
			AgentId: "agent-new",
			Rnics:   []*controller_agent.RnicInfo{{Gid: gid, Qpn: 1}},
		})
		if err != nil || !resp.GetSuccess() {
			t.Fatalf("RegisterAgent at a full table: %v, %+v", err, resp)
		}
	}

	register()
	first := *now
	*now = now.Add(30 * time.Second)
	register()
	if svc.HoldsRNIC("agent-new", gid) || !svc.SourcesUnrecorded() {
		t.Error("want the new agent's RNIC not held and the record reported as full")
	}
	if len(az.changed) != 2 || az.changed[1][0] != gid || !az.since[0].Equal(first.Add(-sourceOwnerTTL)) {
		t.Errorf("changed responders = %v since %v; want the RNIC at both registrations, since sourceOwnerTTL before the first", az.changed, az.since)
	}
	if n := strings.Count(logs.String(), "record of served registrations is full"); n != 1 || !strings.Contains(logs.String(), `"rnics":1`) {
		t.Errorf("want one warning about 1 RNIC within a minute, got %d: %s", n, logs.String())
	}
	*now = now.Add(30 * time.Second)
	register()
	if n := strings.Count(logs.String(), "record of served registrations is full"); n != 2 || !strings.Contains(logs.String(), `"rnics":2`) {
		t.Errorf("want a second warning a minute later, about the 2 RNICs since the first, got %d: %s", n, logs.String())
	}

	*now = now.Add(sourceOwnerTTL)
	if !svc.SourcesUnrecorded() {
		t.Error("the record stopped reading as full before the refused registration would have expired")
	}
	*now = now.Add(time.Second)
	if svc.SourcesUnrecorded() {
		t.Error("the record still reads as full sourceOwnerTTL after it last refused an RNIC")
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
	svc.TrackSources()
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

func TestTargetQPNRegistrationLifetime(t *testing.T) {
	now := time.Unix(1700000000, 0)
	svc := newTestService(&fakeRegistry{})
	svc.now = func() time.Time { return now }
	svc.TrackSources()
	register := func(qpn uint32) {
		svc.recordSources("agent-a", []*controller_agent.RnicInfo{{Gid: "fe80::1", Qpn: qpn}}, nil)
	}
	check := func(start time.Time, want uint32) {
		t.Helper()
		if got := svc.TargetQPN("fe80:0:0:0:0:0:0:1", uint64(start.UnixNano())); got != want {
			t.Fatalf("QPN %d, want %d", got, want)
		}
	}
	check(now, 0)
	register(1)
	old := now
	now = now.Add(time.Minute)
	register(2)
	changed := now
	now = now.Add(time.Minute)
	register(2)
	check(old, 0)
	check(changed, 2)
	check(now, 2)
	now = now.Add(sourceOwnerTTL + time.Second)
	check(now, 0)
}
