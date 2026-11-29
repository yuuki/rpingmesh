package controller_agent

import (
	"os"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// These tests check, at the protobuf level, that agents and controllers of
// adjacent versions understand each other after the congestion analyzer's
// additions to the gRPC API (PathSummary.delays,
// ProbeAnalysisReport.rnic_counters and
// AgentRegistrationResponse.congestion_reports).
//
// testdata/controller_agent_before_congestion.binpb is the descriptor set of
// controller_agent.proto as it was before those additions:
//
//	protoc --descriptor_set_out=testdata/controller_agent_before_congestion.binpb controller_agent.proto
//
// It stands for the older side. A message of the older side is a dynamic
// message built from that descriptor, so the tests exercise the real wire
// encoding in both directions and do not rest on a hand-written copy of the
// old schema.

const oldSchemaFile = "testdata/controller_agent_before_congestion.binpb"

// oldSchema loads the descriptor of the API before the congestion additions.
func oldSchema(t *testing.T) protoreflect.FileDescriptor {
	t.Helper()
	raw, err := os.ReadFile(oldSchemaFile)
	if err != nil {
		t.Fatalf("read %s: %v", oldSchemaFile, err)
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(raw, &set); err != nil {
		t.Fatalf("parse %s: %v", oldSchemaFile, err)
	}
	if len(set.GetFile()) != 1 {
		t.Fatalf("%s holds %d files, want 1", oldSchemaFile, len(set.GetFile()))
	}
	// Under its own path, so that it does not collide with the generated
	// file in the global registry.
	set.File[0].Name = proto.String("before_congestion/controller_agent.proto")
	fd, err := protodesc.NewFile(set.File[0], nil)
	if err != nil {
		t.Fatalf("build the old descriptor: %v", err)
	}
	return fd
}

// oldMessage returns an empty message of the old schema.
func oldMessage(t *testing.T, old protoreflect.FileDescriptor, name string) *dynamicpb.Message {
	t.Helper()
	md := old.Messages().ByName(protoreflect.Name(name))
	if md == nil {
		t.Fatalf("the old schema has no message %s", name)
	}
	return dynamicpb.NewMessage(md)
}

func setField(t *testing.T, m *dynamicpb.Message, name string, v any) {
	t.Helper()
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		t.Fatalf("%s has no field %s", m.Descriptor().Name(), name)
	}
	m.Set(fd, protoreflect.ValueOf(v))
}

func getField(t *testing.T, m protoreflect.Message, name string) protoreflect.Value {
	t.Helper()
	fd := m.Descriptor().Fields().ByName(protoreflect.Name(name))
	if fd == nil {
		t.Fatalf("%s has no field %s", m.Descriptor().Name(), name)
	}
	return m.Get(fd)
}

// TestSchemaOnlyAddsToTheOldOne checks that every message, field, enum value
// and RPC of the old schema is in the current one with the same number, type
// and cardinality. An older peer reads and writes exactly those.
func TestSchemaOnlyAddsToTheOldOne(t *testing.T) {
	old := oldSchema(t)
	cur := File_controller_agent_proto

	for i := 0; i < old.Messages().Len(); i++ {
		om := old.Messages().Get(i)
		cm := cur.Messages().ByName(om.Name())
		if cm == nil {
			t.Errorf("message %s was removed", om.Name())
			continue
		}
		for j := 0; j < om.Fields().Len(); j++ {
			of := om.Fields().Get(j)
			cf := cm.Fields().ByNumber(of.Number())
			if cf == nil {
				t.Errorf("%s: field %d (%s) was removed", om.Name(), of.Number(), of.Name())
				continue
			}
			if cf.Name() != of.Name() || cf.Kind() != of.Kind() || cf.Cardinality() != of.Cardinality() ||
				cf.HasPresence() != of.HasPresence() {
				t.Errorf("%s: field %d changed: %s %v %v presence=%v, was %s %v %v presence=%v",
					om.Name(), of.Number(),
					cf.Name(), cf.Kind(), cf.Cardinality(), cf.HasPresence(),
					of.Name(), of.Kind(), of.Cardinality(), of.HasPresence())
			}
			if of.Message() != nil && (cf.Message() == nil || cf.Message().Name() != of.Message().Name()) {
				t.Errorf("%s: field %d no longer holds a %s", om.Name(), of.Number(), of.Message().Name())
			}
			if of.Enum() != nil && (cf.Enum() == nil || cf.Enum().Name() != of.Enum().Name()) {
				t.Errorf("%s: field %d no longer holds a %s", om.Name(), of.Number(), of.Enum().Name())
			}
		}
	}
	for i := 0; i < old.Enums().Len(); i++ {
		oe := old.Enums().Get(i)
		ce := cur.Enums().ByName(oe.Name())
		if ce == nil {
			t.Errorf("enum %s was removed", oe.Name())
			continue
		}
		for j := 0; j < oe.Values().Len(); j++ {
			ov := oe.Values().Get(j)
			if cv := ce.Values().ByNumber(ov.Number()); cv == nil || cv.Name() != ov.Name() {
				t.Errorf("enum %s: value %d (%s) changed or was removed", oe.Name(), ov.Number(), ov.Name())
			}
		}
	}
	for i := 0; i < old.Services().Len(); i++ {
		os := old.Services().Get(i)
		cs := cur.Services().ByName(os.Name())
		if cs == nil {
			t.Errorf("service %s was removed", os.Name())
			continue
		}
		for j := 0; j < os.Methods().Len(); j++ {
			om := os.Methods().Get(j)
			cm := cs.Methods().ByName(om.Name())
			if cm == nil {
				t.Errorf("rpc %s was removed", om.Name())
				continue
			}
			if cm.Input().Name() != om.Input().Name() || cm.Output().Name() != om.Output().Name() ||
				cm.IsStreamingClient() != om.IsStreamingClient() || cm.IsStreamingServer() != om.IsStreamingServer() {
				t.Errorf("rpc %s changed its request, response or streaming", om.Name())
			}
		}
	}
}

// TestCongestionAdditionsKeepTheirNumbers pins the field numbers of the
// additions: once released they are a contract like the older ones.
func TestCongestionAdditionsKeepTheirNumbers(t *testing.T) {
	old := oldSchema(t)
	for _, f := range []struct {
		message string
		number  protoreflect.FieldNumber
		name    protoreflect.Name
	}{
		{"AgentRegistrationResponse", 6, "congestion_reports"},
		{"PathSummary", 17, "delays"},
		{"ProbeAnalysisReport", 3, "rnic_counters"},
	} {
		md := File_controller_agent_proto.Messages().ByName(protoreflect.Name(f.message))
		fd := md.Fields().ByNumber(f.number)
		if fd == nil || fd.Name() != f.name {
			t.Errorf("%s: field %d is not %s", f.message, f.number, f.name)
		}
		// The number was free before: an older peer has no field there and
		// keeps the bytes as an unknown field.
		if od := old.Messages().ByName(protoreflect.Name(f.message)); od.Fields().ByNumber(f.number) != nil {
			t.Errorf("%s: field %d already existed in the old schema", f.message, f.number)
		}
	}
	for _, f := range []struct {
		number   protoreflect.FieldNumber
		name     protoreflect.Name
		optional bool
	}{
		{1, "gid", false},
		{2, "tor_id", false},
		{3, "window_start_unix_ns", false},
		{4, "window_duration_ms", false},
		{5, "tx_pause_frames", true},
		{6, "rx_pause_frames", true},
		{7, "np_cnp_sent", true},
		{8, "rp_cnp_handled", true},
		{9, "out_of_buffer", true},
	} {
		fd := (&RnicCounterDeltas{}).ProtoReflect().Descriptor().Fields().ByNumber(f.number)
		if fd == nil || fd.Name() != f.name {
			t.Errorf("RnicCounterDeltas: field %d is not %s", f.number, f.name)
			continue
		}
		// A counter must be able to be absent: absent is unknown.
		if fd.HasPresence() != f.optional {
			t.Errorf("RnicCounterDeltas.%s: presence = %v, want %v", f.name, fd.HasPresence(), f.optional)
		}
	}
	for _, f := range []struct {
		number protoreflect.FieldNumber
		name   protoreflect.Name
	}{
		{1, "samples"},
		{2, "network_rtt_p50_ns"},
		{3, "responder_delay_p50_ns"},
		{4, "prober_delay_p50_ns"},
	} {
		fd := (&PathDelays{}).ProtoReflect().Descriptor().Fields().ByNumber(f.number)
		if fd == nil || fd.Name() != f.name {
			t.Errorf("PathDelays: field %d is not %s", f.number, f.name)
		}
	}
}

// newReport is what an agent with congestion reporting sends.
func newReport() *ProbeAnalysisReport {
	return &ProbeAnalysisReport{
		AgentId: "agent-a01",
		Summaries: []*PathSummary{{
			SourceGid:         "fe80:0000:0000:0000:0000:0000:0000:0a01",
			SourceTorId:       "tor-a",
			TargetGid:         "fe80:0000:0000:0000:0000:0000:0000:0b01",
			TargetTorId:       "tor-b",
			TargetQpn:         77,
			WindowStartUnixNs: 1_700_000_010_000_000_000,
			WindowDurationMs:  30_000,
			ProbeTotal:        30,
			ProbeSuccess:      28,
			ProbeFailed:       1,
			NetworkRttMinNs:   9_000,
			NetworkRttMaxNs:   400_000,
			NetworkRttP50Ns:   25_000,
			NetworkRttP99Ns:   400_000,
			InvalidRttCount:   1,
			PinglistType:      PinglistType_INTER_TOR,
			Delays: &PathDelays{
				Samples:             29,
				NetworkRttP50Ns:     20_000,
				ResponderDelayP50Ns: 150_000,
				ProberDelayP50Ns:    75_000,
			},
		}},
		RnicCounters: []*RnicCounterDeltas{{
			Gid:               "fe80:0000:0000:0000:0000:0000:0000:0a01",
			TorId:             "tor-a",
			WindowStartUnixNs: 1_700_000_010_000_000_000,
			WindowDurationMs:  30_000,
			TxPauseFrames:     proto.Uint64(0),
			RxPauseFrames:     proto.Uint64(4321),
			OutOfBuffer:       proto.Uint64(7),
		}},
	}
}

// TestOldControllerReadsNewAgentReport: a controller that predates the
// additions decodes a new agent's report, and every field it knows has the
// value the agent sent.
func TestOldControllerReadsNewAgentReport(t *testing.T) {
	old := oldSchema(t)
	sent := newReport()
	wire, err := proto.Marshal(sent)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	got := oldMessage(t, old, "ProbeAnalysisReport")
	if err := proto.Unmarshal(wire, got); err != nil {
		t.Fatalf("the old schema does not decode a new report: %v", err)
	}
	if id := getField(t, got, "agent_id").String(); id != sent.GetAgentId() {
		t.Errorf("agent_id = %q, want %q", id, sent.GetAgentId())
	}
	summaries := getField(t, got, "summaries").List()
	if summaries.Len() != 1 {
		t.Fatalf("summaries = %d, want 1", summaries.Len())
	}
	sum := summaries.Get(0).Message()
	want := sent.GetSummaries()[0]
	for name, v := range map[string]any{
		"source_gid":           want.GetSourceGid(),
		"source_tor_id":        want.GetSourceTorId(),
		"target_gid":           want.GetTargetGid(),
		"target_tor_id":        want.GetTargetTorId(),
		"target_qpn":           want.GetTargetQpn(),
		"window_start_unix_ns": want.GetWindowStartUnixNs(),
		"window_duration_ms":   want.GetWindowDurationMs(),
		"probe_total":          want.GetProbeTotal(),
		"probe_success":        want.GetProbeSuccess(),
		"probe_failed":         want.GetProbeFailed(),
		"network_rtt_min_ns":   want.GetNetworkRttMinNs(),
		"network_rtt_max_ns":   want.GetNetworkRttMaxNs(),
		"network_rtt_p50_ns":   want.GetNetworkRttP50Ns(),
		"network_rtt_p99_ns":   want.GetNetworkRttP99Ns(),
		"invalid_rtt_count":    want.GetInvalidRttCount(),
	} {
		if g := getField(t, sum, name).Interface(); g != v {
			t.Errorf("%s = %v, want %v", name, g, v)
		}
	}
	if g := getField(t, sum, "pinglist_type").Enum(); g != protoreflect.EnumNumber(want.GetPinglistType()) {
		t.Errorf("pinglist_type = %v, want %v", g, want.GetPinglistType())
	}
	// What it does not know is kept as unknown fields, not misread as a
	// field it has.
	if len(got.GetUnknown()) == 0 || len(sum.GetUnknown()) == 0 {
		t.Errorf("the additions are not carried as unknown fields: report %d bytes, summary %d bytes",
			len(got.GetUnknown()), len(sum.GetUnknown()))
	}
	// Discarding them is as good: an old controller only reads.
	strict := oldMessage(t, old, "ProbeAnalysisReport")
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(wire, strict); err != nil {
		t.Fatalf("decode with unknown fields discarded: %v", err)
	}
	if getField(t, strict, "summaries").List().Len() != 1 {
		t.Error("the summary was lost with unknown fields discarded")
	}
}

// TestNewControllerReadsOldAgentReport: a report of an agent that predates
// the additions decodes with no delays and no counters. They are absent,
// not zero.
func TestNewControllerReadsOldAgentReport(t *testing.T) {
	old := oldSchema(t)
	sum := oldMessage(t, old, "PathSummary")
	setField(t, sum, "source_gid", "fe80:0000:0000:0000:0000:0000:0000:0a01")
	setField(t, sum, "source_tor_id", "tor-a")
	setField(t, sum, "target_gid", "fe80:0000:0000:0000:0000:0000:0000:0b01")
	setField(t, sum, "target_tor_id", "tor-b")
	setField(t, sum, "target_qpn", uint32(77))
	setField(t, sum, "window_start_unix_ns", uint64(1_700_000_010_000_000_000))
	setField(t, sum, "window_duration_ms", uint32(30_000))
	setField(t, sum, "probe_total", uint32(30))
	setField(t, sum, "probe_success", uint32(29))
	setField(t, sum, "probe_failed", uint32(1))
	setField(t, sum, "network_rtt_p50_ns", uint64(25_000))
	setField(t, sum, "network_rtt_p99_ns", uint64(400_000))
	setField(t, sum, "pinglist_type", protoreflect.EnumNumber(PinglistType_INTER_TOR))
	report := oldMessage(t, old, "ProbeAnalysisReport")
	setField(t, report, "agent_id", "agent-a01")
	list := report.Mutable(report.Descriptor().Fields().ByName("summaries")).List()
	list.Append(protoreflect.ValueOfMessage(sum))

	wire, err := proto.Marshal(report)
	if err != nil {
		t.Fatalf("marshal the old report: %v", err)
	}
	var got ProbeAnalysisReport
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("the current schema does not decode an old report: %v", err)
	}
	if got.GetAgentId() != "agent-a01" || len(got.GetSummaries()) != 1 {
		t.Fatalf("decoded %q with %d summaries", got.GetAgentId(), len(got.GetSummaries()))
	}
	s := got.GetSummaries()[0]
	if s.GetProbeTotal() != 30 || s.GetProbeFailed() != 1 || s.GetNetworkRttP99Ns() != 400_000 ||
		s.GetPinglistType() != PinglistType_INTER_TOR || s.GetTargetQpn() != 77 {
		t.Errorf("old fields changed on the way: %v", s)
	}
	if s.GetDelays() != nil {
		t.Errorf("delays = %v, want absent", s.GetDelays())
	}
	if len(got.GetRnicCounters()) != 0 {
		t.Errorf("rnic_counters = %v, want none", got.GetRnicCounters())
	}
	if len(got.ProtoReflect().GetUnknown()) != 0 || len(s.ProtoReflect().GetUnknown()) != 0 {
		t.Error("an old report left unknown fields in the current schema")
	}
}

// TestCounterPresenceSurvivesTheWire: a counter that was read as zero stays
// a zero, and a counter that was not read stays absent. The two must never
// be confused: zero says "no pause frames", absent says "not known".
func TestCounterPresenceSurvivesTheWire(t *testing.T) {
	wire, err := proto.Marshal(newReport())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got ProbeAnalysisReport
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	c := got.GetRnicCounters()[0]
	if c.TxPauseFrames == nil || *c.TxPauseFrames != 0 {
		t.Errorf("tx_pause_frames = %v, want a present zero", c.TxPauseFrames)
	}
	if c.RxPauseFrames == nil || *c.RxPauseFrames != 4321 {
		t.Errorf("rx_pause_frames = %v, want 4321", c.RxPauseFrames)
	}
	if c.OutOfBuffer == nil || *c.OutOfBuffer != 7 {
		t.Errorf("out_of_buffer = %v, want 7", c.OutOfBuffer)
	}
	if c.NpCnpSent != nil || c.RpCnpHandled != nil {
		t.Errorf("np_cnp_sent = %v, rp_cnp_handled = %v, want both absent", c.NpCnpSent, c.RpCnpHandled)
	}
	// An empty message has no counter at all.
	var empty RnicCounterDeltas
	if err := proto.Unmarshal(nil, &empty); err != nil {
		t.Fatal(err)
	}
	if empty.TxPauseFrames != nil || empty.RxPauseFrames != nil || empty.NpCnpSent != nil ||
		empty.RpCnpHandled != nil || empty.OutOfBuffer != nil {
		t.Errorf("an empty message has counters: %v", &empty)
	}
}

// TestRegistrationResponseAcrossVersions: an old agent decodes a new
// controller's response, and a new agent reads congestion_reports = false
// from an old controller's response, which makes it send nothing new.
func TestRegistrationResponseAcrossVersions(t *testing.T) {
	old := oldSchema(t)

	wire, err := proto.Marshal(&AgentRegistrationResponse{
		Success:              true,
		Message:              "ok",
		PerRnicTorId:         true,
		PerRnicPlaneId:       true,
		ServicePathSummaries: true,
		CongestionReports:    true,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	oldResp := oldMessage(t, old, "AgentRegistrationResponse")
	if err := proto.Unmarshal(wire, oldResp); err != nil {
		t.Fatalf("an old agent does not decode a new response: %v", err)
	}
	for _, name := range []string{"success", "per_rnic_tor_id", "per_rnic_plane_id", "service_path_summaries"} {
		if !getField(t, oldResp, name).Bool() {
			t.Errorf("%s = false in the old agent's view, want true", name)
		}
	}
	if getField(t, oldResp, "message").String() != "ok" {
		t.Errorf("message = %q", getField(t, oldResp, "message").String())
	}

	setField(t, oldResp, "success", true)
	oldResp.SetUnknown(nil)
	wire, err = proto.Marshal(oldResp)
	if err != nil {
		t.Fatalf("marshal the old response: %v", err)
	}
	var got AgentRegistrationResponse
	if err := proto.Unmarshal(wire, &got); err != nil {
		t.Fatalf("a new agent does not decode an old response: %v", err)
	}
	if !got.GetSuccess() || !got.GetServicePathSummaries() {
		t.Errorf("old fields changed on the way: %v", &got)
	}
	if got.GetCongestionReports() {
		t.Error("congestion_reports = true from a controller that does not know the field")
	}
}

// TestReportRoundTripsThroughTheOtherVersion: a process of the old schema
// that only passes a report on (decode, encode) does not drop or change what
// a new agent sent.
func TestReportRoundTripsThroughTheOtherVersion(t *testing.T) {
	old := oldSchema(t)
	sent := newReport()
	wire, err := proto.Marshal(sent)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	via := oldMessage(t, old, "ProbeAnalysisReport")
	if err := proto.Unmarshal(wire, via); err != nil {
		t.Fatalf("unmarshal into the old schema: %v", err)
	}
	again, err := proto.Marshal(via)
	if err != nil {
		t.Fatalf("marshal from the old schema: %v", err)
	}
	var got ProbeAnalysisReport
	if err := proto.Unmarshal(again, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(sent, &got) {
		t.Errorf("the report changed on its way through the old schema:\n got %v\nwant %v", &got, sent)
	}
}
