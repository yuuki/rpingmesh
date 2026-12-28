package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/yuuki/rpingmesh/internal/controller/pinglist"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newTestService wraps NewControllerService with a fixed, valid ECMP config so
// the request-handling tests need not care about Eq.(1) flow-label sizing.
func newTestService(reg registryClient) *ControllerService {
	return NewControllerService(reg, pinglist.ECMPConfig{
		PathsAssumed:        16,
		CoverageProbability: 0.9,
		MaxFlowLabels:       64,
	}, pinglist.DefaultInterTorSampleSize, 0)
}

// fakeRegistry implements registryClient without any real rqlite backend,
// so that ControllerService's RegisterAgent/GetPinglist request handling
// (validation, error mapping) can be unit tested in isolation.
type fakeRegistry struct {
	registerErr     error
	registerSkipped []string
	registerCalls   int
	lastAgentID     string
	lastAgentIP     string
	lastRnics       []*controller_agent.RnicInfo

	torMeshRnics  []*controller_agent.RnicInfo
	torMeshErr    error
	interTorRnics []*controller_agent.RnicInfo
	interTorErr   error

	// lastTorMeshTorID / lastInterTorExcludeTorID capture the ToR argument
	// forwarded into the registry so tests can assert canonicalization.
	lastTorMeshTorID         string
	lastInterTorExcludeTorID string
}

func (f *fakeRegistry) RegisterRNICs(_ context.Context, agentID, agentIP string, rnics []*controller_agent.RnicInfo) ([]string, error) {
	f.registerCalls++
	f.lastAgentID = agentID
	f.lastAgentIP = agentIP
	f.lastRnics = rnics
	return f.registerSkipped, f.registerErr
}

func (f *fakeRegistry) GetRNICsByToR(_ context.Context, torID string) ([]*controller_agent.RnicInfo, error) {
	f.lastTorMeshTorID = torID
	return f.torMeshRnics, f.torMeshErr
}

func (f *fakeRegistry) GetActiveRNICsInOtherToRs(_ context.Context, excludeTorID string) ([]*controller_agent.RnicInfo, error) {
	f.lastInterTorExcludeTorID = excludeTorID
	return f.interTorRnics, f.interTorErr
}

// GetRNICByGID reports the requester as unregistered (nil) so the
// service-level tests exercise the GID self-exclusion fallback; the same-host
// and plane filtering itself is covered by the pinglist package's unit tests.
func (f *fakeRegistry) GetRNICByGID(_ context.Context, _ string) (*controller_agent.RnicInfo, error) {
	return nil, nil
}

func (f *fakeRegistry) GetRNICsByGIDs(_ context.Context, _ []string) (map[string]*controller_agent.RnicInfo, error) {
	return nil, nil
}

func statusCode(t *testing.T, err error) codes.Code {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("expected a gRPC status error, got: %v", err)
	}
	return st.Code()
}

func TestRegisterAgent_MissingAgentID(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	_, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		TorId: "tor-1",
	})
	if err == nil {
		t.Fatal("expected an error for missing agent_id, got nil")
	}
	if got := statusCode(t, err); got != codes.InvalidArgument {
		t.Errorf("status code = %v, want %v", got, codes.InvalidArgument)
	}
}

func TestRegisterAgent_EmptyTorID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		torID string
	}{
		{"empty", ""},
		{"whitespace only", "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeRegistry{}
			svc := newTestService(fake)

			resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
				AgentId:  "agent-1",
				Hostname: "host-1",
				TorId:    tc.torID,
				Rnics:    []*controller_agent.RnicInfo{{Gid: "fe80::1"}},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !resp.GetSuccess() {
				t.Errorf("resp.Success = false, want true; message: %s", resp.GetMessage())
			}
			if len(fake.lastRnics) != 1 {
				t.Fatalf("registered %d RNICs, want 1", len(fake.lastRnics))
			}
			if got := fake.lastRnics[0].GetTorId(); got != "" {
				t.Errorf("RNIC TorId = %q, want empty storage key", got)
			}
		})
	}
}

func TestRegisterAgent_ReservedTorID(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	_, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId: "agent-1",
		TorId:   " unspecified ",
		Rnics:   []*controller_agent.RnicInfo{{Gid: "fe80::1"}},
	})
	if err == nil {
		t.Fatal("expected an error for reserved tor_id, got nil")
	}
	if got := statusCode(t, err); got != codes.InvalidArgument {
		t.Errorf("status code = %v, want %v", got, codes.InvalidArgument)
	}
}

func TestRegisterAgent_RegistryFailure(t *testing.T) {
	fake := &fakeRegistry{registerErr: errors.New("write failed")}
	svc := newTestService(fake)

	resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId: "agent-1",
		TorId:   "tor-1",
		Rnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::1"},
			{Gid: "fe80::2"},
		},
	})

	if err == nil {
		t.Fatal("expected an error when the registry fails, got nil")
	}
	if got := statusCode(t, err); got != codes.Internal {
		t.Errorf("status code = %v, want %v", got, codes.Internal)
	}
	if resp == nil {
		t.Fatal("expected a non-nil response even on failure")
	}
	if resp.GetSuccess() {
		t.Error("resp.Success = true, want false on registry failure")
	}
	if fake.registerCalls != 1 {
		t.Errorf("registerCalls = %d, want 1 (all RNICs registered in a single call)", fake.registerCalls)
	}
}

func TestRegisterAgent_Success(t *testing.T) {
	fake := &fakeRegistry{}
	svc := newTestService(fake)

	resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId:  "agent-1",
		AgentIp:  "10.0.0.1",
		Hostname: "host-1",
		TorId:    "tor-1",
		Rnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::1"},
			{Gid: "fe80::2"},
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.GetSuccess() {
		t.Errorf("resp.Success = false, want true; message: %s", resp.GetMessage())
	}
	if !resp.GetPerRnicTorId() {
		t.Error("resp.PerRnicTorId = false, want true (agents rely on it to keep per-device ToRs)")
	}
	if fake.registerCalls != 1 {
		t.Errorf("registerCalls = %d, want 1", fake.registerCalls)
	}
	if fake.lastAgentID != "agent-1" || fake.lastAgentIP != "10.0.0.1" {
		t.Errorf("registry received agentID=%q agentIP=%q, want agent-1/10.0.0.1", fake.lastAgentID, fake.lastAgentIP)
	}
	// Hostname and tor_id from the top-level request must be propagated to
	// every RNIC before registration.
	for _, rnic := range fake.lastRnics {
		if rnic.GetHostName() != "host-1" || rnic.GetTorId() != "tor-1" {
			t.Errorf("rnic %s: hostname=%q torID=%q, want host-1/tor-1", rnic.GetGid(), rnic.GetHostName(), rnic.GetTorId())
		}
	}
}

func TestGetPinglist_MissingAgentID(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	_, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
		RequesterGid: "fe80::1",
	})
	if err == nil {
		t.Fatal("expected an error for missing agent_id, got nil")
	}
	if got := statusCode(t, err); got != codes.InvalidArgument {
		t.Errorf("status code = %v, want %v", got, codes.InvalidArgument)
	}
}

func TestGetPinglist_MissingRequesterGID(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	_, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
		AgentId: "agent-1",
	})
	if err == nil {
		t.Fatal("expected an error for missing requester_gid, got nil")
	}
	if got := statusCode(t, err); got != codes.InvalidArgument {
		t.Errorf("status code = %v, want %v", got, codes.InvalidArgument)
	}
}

func TestGetPinglist_UnknownType(t *testing.T) {
	svc := newTestService(&fakeRegistry{})

	_, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
		AgentId:      "agent-1",
		RequesterGid: "fe80::1",
		Type:         controller_agent.PinglistType(999),
	})
	if err == nil {
		t.Fatal("expected an error for an unknown pinglist type, got nil")
	}
	if got := statusCode(t, err); got != codes.InvalidArgument {
		t.Errorf("status code = %v, want %v", got, codes.InvalidArgument)
	}
}

func TestGetPinglist_TorMeshSuccess(t *testing.T) {
	fake := &fakeRegistry{
		torMeshRnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::ff"}, // excluded from results (self)
			{Gid: "fe80::2", TorId: "tor-1"},
		},
	}
	svc := newTestService(fake)

	resp, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
		AgentId:      "agent-1",
		RequesterGid: "fe80::ff",
		TorId:        "tor-1",
		Type:         controller_agent.PinglistType_TOR_MESH,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.GetTargets()) != 1 {
		t.Fatalf("got %d targets, want 1 (requester's own RNIC excluded)", len(resp.GetTargets()))
	}
	if resp.GetTargets()[0].GetTargetGid() != "fe80::2" {
		t.Errorf("target GID = %q, want fe80::2", resp.GetTargets()[0].GetTargetGid())
	}
}

func TestGetPinglist_RegistryFailure(t *testing.T) {
	fake := &fakeRegistry{torMeshErr: errors.New("query failed")}
	svc := newTestService(fake)

	_, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
		AgentId:      "agent-1",
		RequesterGid: "fe80::1",
		TorId:        "tor-1",
		Type:         controller_agent.PinglistType_TOR_MESH,
	})
	if err == nil {
		t.Fatal("expected an error when the registry fails, got nil")
	}
	if got := statusCode(t, err); got != codes.Internal {
		t.Errorf("status code = %v, want %v", got, codes.Internal)
	}
}

func TestGetPinglist_CanonicalizesEmptyTorID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		torID string
		ptype controller_agent.PinglistType
	}{
		{"empty tor mesh", "", controller_agent.PinglistType_TOR_MESH},
		{"whitespace tor mesh", "  ", controller_agent.PinglistType_TOR_MESH},
		{"empty inter tor", "", controller_agent.PinglistType_INTER_TOR},
		{"whitespace inter tor", "  ", controller_agent.PinglistType_INTER_TOR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeRegistry{}
			svc := newTestService(fake)

			_, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
				AgentId:      "agent-1",
				RequesterGid: "fe80::1",
				TorId:        tc.torID,
				Type:         tc.ptype,
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			switch tc.ptype {
			case controller_agent.PinglistType_TOR_MESH:
				if fake.lastTorMeshTorID != "" {
					t.Errorf("GetRNICsByToR torID = %q, want empty", fake.lastTorMeshTorID)
				}
			case controller_agent.PinglistType_INTER_TOR:
				if fake.lastInterTorExcludeTorID != "" {
					t.Errorf("GetActiveRNICsInOtherToRs excludeTorID = %q, want empty", fake.lastInterTorExcludeTorID)
				}
			}
		})
	}
}

// TestRegisterAgent_PerRnicTorID verifies that an RNIC's own tor_id (sent by
// agents with per-device ToRs on rail-optimized hosts) is kept, while RNICs
// without one fall back to the request-wide tor_id.
func TestRegisterAgent_PerRnicTorID(t *testing.T) {
	fake := &fakeRegistry{}
	svc := newTestService(fake)

	_, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId:  "agent-1",
		Hostname: "host-1",
		TorId:    "host-tor",
		Rnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::1", TorId: "leaf-a"},
			{Gid: "fe80::2", TorId: " leaf-b "},
			{Gid: "fe80::3"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := map[string]string{"fe80::1": "leaf-a", "fe80::2": "leaf-b", "fe80::3": "host-tor"}
	for _, rnic := range fake.lastRnics {
		if rnic.GetTorId() != want[rnic.GetGid()] {
			t.Errorf("rnic %s: torID=%q, want %q", rnic.GetGid(), rnic.GetTorId(), want[rnic.GetGid()])
		}
		if rnic.GetHostName() != "host-1" {
			t.Errorf("rnic %s: hostname=%q, want host-1", rnic.GetGid(), rnic.GetHostName())
		}
	}
}

func TestRegisterAgent_PerRnicReservedTorID(t *testing.T) {
	fake := &fakeRegistry{}
	svc := newTestService(fake)

	_, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId: "agent-1",
		Rnics:   []*controller_agent.RnicInfo{{Gid: "fe80::1", TorId: "unspecified"}},
	})
	if code := statusCode(t, err); code != codes.InvalidArgument {
		t.Errorf("code = %v, want InvalidArgument", code)
	}
	if fake.registerCalls != 0 {
		t.Errorf("registerCalls = %d, want 0", fake.registerCalls)
	}
}

func TestRegisterAgent_StoresPerRnicPlane(t *testing.T) {
	fake := &fakeRegistry{}
	svc := newTestService(fake)

	resp, err := svc.RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId:  "agent-1",
		Hostname: "host-1",
		TorId:    "tor-1",
		Rnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::1", PlaneId: " rail0 "},
			{Gid: "fe80::2", PlaneId: "rail1"},
			{Gid: "fe80::3"}, // older agent / no plane configured
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.GetPerRnicPlaneId() {
		t.Error("resp.PerRnicPlaneId = false, want true (agents use it to detect plane support)")
	}
	if !resp.GetServicePathSummaries() {
		t.Error("resp.ServicePathSummaries = false, want true (agents report service summaries only when set)")
	}
	for i, want := range []string{"rail0", "rail1", ""} {
		if got := fake.lastRnics[i].GetPlaneId(); got != want {
			t.Errorf("rnic %d plane = %q, want %q (trimmed, no request-wide fallback)", i, got, want)
		}
	}
}

// TestGetPinglist_ForwardsRequestPlane checks that the request's plane_id
// restricts inter-ToR targets when the requester is not in the registry.
func TestGetPinglist_ForwardsRequestPlane(t *testing.T) {
	fake := &fakeRegistry{
		interTorRnics: []*controller_agent.RnicInfo{
			{Gid: "fe80::a0", TorId: "tor-2", PlaneId: "rail0"},
			{Gid: "fe80::a1", TorId: "tor-3", PlaneId: "rail1"},
		},
	}
	svc := newTestService(fake)

	for plane, want := range map[string]int{"": 2, " rail1 ": 1} {
		resp, err := svc.GetPinglist(context.Background(), &controller_agent.PinglistRequest{
			AgentId:      "agent-1",
			RequesterGid: "fe80::ff",
			TorId:        "tor-1",
			PlaneId:      plane,
			Type:         controller_agent.PinglistType_INTER_TOR,
		})
		if err != nil {
			t.Fatalf("plane %q: unexpected error: %v", plane, err)
		}
		if got := len(resp.GetTargets()); got != want {
			t.Errorf("plane %q: got %d targets, want %d", plane, got, want)
		}
		if plane != "" && resp.GetTargets()[0].GetTargetGid() != "fe80::a1" {
			t.Errorf("plane %q: target = %s, want fe80::a1", plane, resp.GetTargets()[0].GetTargetGid())
		}
	}
}

// TestRegisterAgent_KeepsGIDSpelling states what the service does today: any
// spelling of a GID is accepted and passed on as it is, although the registry's
// key is the text. Agents send one spelling, but a client with another one gets
// a second row for the same RNIC; see Findings in specs/CONTROLLER.md.
func TestRegisterAgent_KeepsGIDSpelling(t *testing.T) {
	reg := &fakeRegistry{}
	const spelling = "FE80:0:0:0:0:0:0:1"
	if _, err := newTestService(reg).RegisterAgent(context.Background(), &controller_agent.AgentRegistrationRequest{
		AgentId: "agent-1", Rnics: []*controller_agent.RnicInfo{{Gid: spelling, Qpn: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := reg.lastRnics[0].GetGid(); got != spelling {
		t.Errorf("registered GID = %q, want %q", got, spelling)
	}
}
