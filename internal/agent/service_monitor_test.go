package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/yuuki/rpingmesh/internal/agent/servicetrace"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeEventSource stands in for the eBPF tracer: Emit delivers an event to
// the handler Start installed.
type fakeEventSource struct {
	mu      sync.Mutex
	handle  func(servicetrace.Event)
	closed  bool
	stats   servicetrace.Stats
	started int
}

func (f *fakeEventSource) Start(_ context.Context, handle func(servicetrace.Event)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handle = handle
	f.started++
}

func (f *fakeEventSource) Stats() servicetrace.Stats { return f.stats }

func (f *fakeEventSource) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeEventSource) Emit(ev servicetrace.Event) {
	f.mu.Lock()
	h := f.handle
	f.mu.Unlock()
	if h != nil {
		h(ev)
	}
}

// fakeResolver answers GetTargetRnicInfo from a map and records the calls.
type fakeResolver struct {
	mu      sync.Mutex
	targets map[string]*controller_agent.PingTarget
	err     error
	calls   [][]string
}

func (f *fakeResolver) GetTargetRnicInfo(_ context.Context, _, requesterGID string, gids []string) ([]*controller_agent.PingTarget, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{requesterGID}, gids...))
	if f.err != nil {
		return nil, f.err
	}
	var out []*controller_agent.PingTarget
	for _, gid := range gids {
		if t := f.targets[gid]; t != nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeResolver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeServiceProber records every UpdateServiceTargets call.
type fakeServiceProber struct {
	mu       sync.Mutex
	updates  [][]*controller_agent.PingTarget
	services map[*controller_agent.PingTarget][]string
}

func (f *fakeServiceProber) UpdateServiceTargets(targets []*controller_agent.PingTarget, services map[*controller_agent.PingTarget][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, targets)
	f.services = services
}

func (f *fakeServiceProber) last() ([]*controller_agent.PingTarget, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updates) == 0 {
		return nil, 0
	}
	return f.updates[len(f.updates)-1], len(f.updates)
}

const (
	testUverbsDev = uint32(0xe7000c0) // 231:192
	localGIDStr   = "0000:0000:0000:0000:0000:ffff:0a00:0001"
)

var (
	remoteGID, _ = probe.ParseGID("0000:0000:0000:0000:0000:ffff:0a00:0002")
	remoteGIDStr = probe.FormatGID(remoteGID)
)

// newTestServiceMonitor builds a monitor for one device "mlx5_0" whose uverbs
// node is 231:192 in a fake sysfs, with a short debounce.
func newTestServiceMonitor(t *testing.T, resolver *fakeResolver, source *fakeEventSource, prober *fakeServiceProber) *ServiceMonitor {
	t.Helper()
	root := t.TempDir()
	for path, content := range map[string]string{
		"class/infiniband_verbs/uverbs0/dev":        "231:192\n",
		"class/infiniband_verbs/uverbs0/ibdev":      "mlx5_0\n",
		"class/infiniband/mlx5_0/ports/1/gids/3":    localGIDStr + "\n",
		"class/infiniband/mlx5_0/ports/1/gids/1":    "0000:0000:0000:0000:0000:ffff:c0a8:0001\n",
		"class/infiniband_verbs/uverbs1/dev":        "231:193\n",
		"class/infiniband_verbs/uverbs1/ibdev":      "mlx5_9\n",
		"class/infiniband/mlx5_9/ports/1/gids/3":    "0000:0000:0000:0000:0000:ffff:0a00:0009\n",
		"class/infiniband_verbs/abi_version/ignore": "",
	} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := NewServiceMonitor(resolver, source, "agent-a", []ServiceDevice{{
		Name: "mlx5_0", GID: localGIDStr, IPAddr: "10.0.0.1", Port: 1, GIDIndex: 3, Prober: prober,
	}}, 300)
	m.recoverQPs = func(_ context.Context, _ map[uint32]string, qps []servicetrace.QPResource) ([]servicetrace.QPResource, error) {
		return qps, nil
	}
	m.snapshotQPs = func(context.Context, map[uint32]string) ([]servicetrace.QPResource, error) { return nil, nil }
	m.sysfsRoot = root
	// A fake /proc in which the traced process (pid 7) exists.
	m.procRoot = filepath.Join(root, "proc")
	if err := os.MkdirAll(filepath.Join(m.procRoot, "7"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.debounce = 10 * time.Millisecond
	m.logger = zerolog.Nop()
	return m
}

func createRC(ctx uint64, dev, handle, qpn uint32) servicetrace.Event {
	return servicetrace.Event{Kind: servicetrace.KindQPCreate, Context: ctx, Dev: dev, QPHandle: handle, QPNum: qpn, QPType: servicetrace.QPTypeRC, PID: 7, Comm: "app"}
}

func connectTo(ctx uint64, handle, destQPN, flowLabel uint32, dgid [16]byte, sgidIndex uint8) servicetrace.Event {
	return servicetrace.Event{
		Kind: servicetrace.KindQPModify, Context: ctx, QPHandle: handle,
		AttrMask: servicetrace.AttrMaskState | servicetrace.AttrMaskAV | servicetrace.AttrMaskDestQPN,
		QPState:  servicetrace.QPStateRTR, DGID: dgid, DestQPNum: destQPN, FlowLabel: flowLabel, SGIDIndex: sgidIndex, DestPortNum: 1,
	}
}

func waitForUpdate(t *testing.T, prober *fakeServiceProber, after int) []*controller_agent.PingTarget {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		targets, n := prober.last()
		if n > after {
			return targets
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no service target update after %d updates", after)
	return nil
}

// TestServiceMonitor_ConnectionBecomesTarget drives the monitor end to end:
// a traced RC connection is resolved through the controller and pushed to the
// device's prober as a SERVICE_TRACING target carrying the flow's effective
// label; destroying the QP clears it.
func TestServiceMonitor_ConnectionBecomesTarget(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77, TargetTorId: "tor-b", TargetHostname: "host-b"},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()
	if source.started != 1 {
		t.Fatalf("tracer started %d times, want 1", source.started)
	}

	source.Emit(createRC(0x1000, testUverbsDev, 1, 0x100))
	source.Emit(connectTo(0x1000, 1, 0x200, 0, remoteGID, 3))
	// A second QP to the same remote with an explicit label: a second flow.
	source.Emit(createRC(0x1000, testUverbsDev, 2, 0x101))
	source.Emit(connectTo(0x1000, 2, 0x201, 0xabc, remoteGID, 3))

	targets := waitForUpdate(t, prober, 0)
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2: %v", len(targets), targets)
	}
	wantLabels := map[uint32]bool{servicetrace.CalcFlowLabel(0x100, 0x200): true, 0xabc: true}
	for _, tg := range targets {
		if tg.GetTargetGid() != remoteGIDStr || tg.GetTargetQpn() != 77 || tg.GetTargetTorId() != "tor-b" {
			t.Errorf("unexpected target identity: %v", tg)
		}
		if tg.GetPinglistType() != controller_agent.PinglistType_SERVICE_TRACING || tg.GetFlowLabelCount() != 1 || tg.GetSampled() {
			t.Errorf("unexpected target shape: %v", tg)
		}
		if !wantLabels[tg.GetFlowLabel()] {
			t.Errorf("unexpected flow label %#x", tg.GetFlowLabel())
		}
		delete(wantLabels, tg.GetFlowLabel())
	}
	if resolver.callCount() != 1 {
		t.Errorf("resolver called %d times, want 1 (both flows share one remote)", resolver.callCount())
	}
	if calls := resolver.calls; calls[0][0] != localGIDStr || calls[0][1] != remoteGIDStr {
		t.Errorf("resolver request = %v", calls[0])
	}

	stats := m.Stats()
	if !stats.Active || len(stats.Devices) != 1 || stats.Devices[0].Connections != 2 ||
		stats.Devices[0].FlowsProbed != 2 || stats.Devices[0].FlowsUnresolved != 0 || stats.Connects != 2 {
		t.Errorf("stats = %+v", stats)
	}

	// Destroying one QP leaves one flow; closing the context leaves none.
	_, n := prober.last()
	source.Emit(servicetrace.Event{Kind: servicetrace.KindQPDestroy, Context: 0x1000, QPHandle: 2})
	targets = waitForUpdate(t, prober, n)
	if len(targets) != 1 || targets[0].GetFlowLabel() != servicetrace.CalcFlowLabel(0x100, 0x200) {
		t.Fatalf("after destroy: %v", targets)
	}
	_, n = prober.last()
	source.Emit(servicetrace.Event{Kind: servicetrace.KindContextClose, Context: 0x1000})
	if targets = waitForUpdate(t, prober, n); len(targets) != 0 {
		t.Fatalf("after context close: %v", targets)
	}

	m.Stop()
	if !source.closed {
		t.Error("Stop must close the tracer")
	}
	if st := m.Stats(); st.Active {
		t.Error("Stats must report inactive after Stop")
	}
}

// TestServiceMonitor_UnresolvedRetriedOnRefresh verifies that a remote the
// controller does not know yields no target, is counted as unresolved, and is
// asked again on a full refresh.
func TestServiceMonitor_UnresolvedRetriedOnRefresh(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.loadDeviceNumbers()
	ctx := context.Background()

	m.handleEvent(createRC(0x1000, testUverbsDev, 1, 0x100))
	m.handleEvent(connectTo(0x1000, 1, 0x200, 0, remoteGID, 3))
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 0 {
		t.Fatalf("unresolved remote produced targets: %v", targets)
	}
	if st := m.Stats(); st.Devices[0].FlowsUnresolved != 1 || st.Devices[0].FlowsProbed != 0 {
		t.Errorf("stats = %+v", st.Devices[0])
	}

	// A debounced rebuild within the retry window does not ask again.
	m.rebuild(ctx, false)
	if resolver.callCount() != 1 {
		t.Fatalf("resolver called %d times, want 1 (negative answer cached)", resolver.callCount())
	}

	// The peer's agent registers; a full refresh asks again and succeeds.
	resolver.mu.Lock()
	resolver.targets[remoteGIDStr] = &controller_agent.PingTarget{TargetGid: remoteGIDStr, TargetQpn: 5}
	resolver.mu.Unlock()
	m.rebuild(ctx, true)
	targets, _ := prober.last()
	if len(targets) != 1 || targets[0].GetTargetQpn() != 5 {
		t.Fatalf("after refresh: %v", targets)
	}

	// Once the negative answer is older than the retry window, even an
	// event-driven rebuild asks again.
	delete(resolver.targets, remoteGIDStr)
	m.rebuild(ctx, true)
	m.nowFn = func() time.Time { return time.Now().Add(2 * serviceUnresolvedRetry) }
	before := resolver.callCount()
	m.rebuild(ctx, false)
	if resolver.callCount() != before+1 {
		t.Errorf("stale negative answer was not retried")
	}
}

// TestServiceMonitor_UnresolvedRetryTimer verifies that an unresolved remote
// is asked for again after the retry period without any new connection
// event, once the peer's agent has registered.
func TestServiceMonitor_UnresolvedRetryTimer(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.unresolvedRetry = 30 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()

	source.Emit(createRC(0x1000, testUverbsDev, 1, 0x100))
	source.Emit(connectTo(0x1000, 1, 0x200, 0, remoteGID, 3))
	targets := waitForUpdate(t, prober, 0)
	if len(targets) != 0 {
		t.Fatalf("unresolved remote produced targets: %v", targets)
	}
	_, n := prober.last()

	// The peer registers; nothing else happens on this host.
	resolver.mu.Lock()
	resolver.targets[remoteGIDStr] = &controller_agent.PingTarget{TargetGid: remoteGIDStr, TargetQpn: 5}
	resolver.mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if targets, m := prober.last(); m > n && len(targets) == 1 && targets[0].GetTargetQpn() == 5 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the retry timer did not resolve the remote; resolver calls: %v", resolver.calls)
}

// TestServiceMonitor_ReapsExitedProcesses verifies that the connections of a
// process whose close event was lost are dropped once the process is gone.
func TestServiceMonitor_ReapsExitedProcesses(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.loadDeviceNumbers()
	ctx := context.Background()

	m.handleEvent(createRC(0x1000, testUverbsDev, 1, 0x100))
	m.handleEvent(connectTo(0x1000, 1, 0x200, 0, remoteGID, 3))
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 1 {
		t.Fatalf("initial: %v", targets)
	}

	// The process exits but its context-close event is lost.
	if err := os.Remove(filepath.Join(m.procRoot, "7")); err != nil {
		t.Fatal(err)
	}
	source.stats.RingBufferDropped = 1
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 0 {
		t.Fatalf("after the process exited: %v", targets)
	}
	if st := m.Stats(); st.ContextCloses != 1 || st.Devices[0].Connections != 0 {
		t.Errorf("stats = %+v", st)
	}
}

// TestServiceMonitor_ResolverErrors verifies that a failing controller keeps
// the previous targets and that an Unimplemented answer is reported once.
func TestServiceMonitor_ResolverErrors(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.loadDeviceNumbers()
	ctx := context.Background()

	m.handleEvent(createRC(0x1000, testUverbsDev, 1, 0x100))
	m.handleEvent(connectTo(0x1000, 1, 0x200, 0, remoteGID, 3))
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 1 {
		t.Fatalf("initial resolution: %v", targets)
	}

	resolver.mu.Lock()
	resolver.err = errors.New("controller unreachable")
	resolver.mu.Unlock()
	m.rebuild(ctx, true)
	if targets, _ := prober.last(); len(targets) != 1 {
		t.Fatalf("a failed refresh must keep the previous targets, got %v", targets)
	}

	resolver.mu.Lock()
	resolver.err = status.Error(codes.Unimplemented, "unknown method")
	resolver.mu.Unlock()
	m.rebuild(ctx, true)
	m.rebuild(ctx, true)
	if !m.unimplementedWarned {
		t.Error("an Unimplemented answer must be recorded")
	}
	if targets, _ := prober.last(); len(targets) != 1 {
		t.Fatalf("an Unimplemented answer must keep the cached targets, got %v", targets)
	}
}

// TestServiceMonitor_IgnoresOtherDevices verifies that connections on RDMA
// devices the agent does not probe from (an excluded device) are ignored.
func TestServiceMonitor_IgnoresOtherDevices(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	ctx := context.Background()

	// uverbs1 (mlx5_9) is not a monitored device; 231:250 is no node at all.
	m.handleEvent(createRC(0x2000, servicetrace.MakeDev(231, 193), 1, 0x100))
	m.handleEvent(connectTo(0x2000, 1, 0x200, 0, remoteGID, 3))
	m.handleEvent(createRC(0x3000, servicetrace.MakeDev(231, 250), 1, 0x100))
	m.handleEvent(connectTo(0x3000, 1, 0x200, 0, remoteGID, 3))
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 0 {
		t.Fatalf("connections on other devices produced targets: %v", targets)
	}
	if resolver.callCount() != 0 {
		t.Errorf("resolver called %d times for other devices' connections", resolver.callCount())
	}
	if m.otherDeviceConns != 2 {
		t.Errorf("otherDeviceConns = %d, want 2", m.otherDeviceConns)
	}
}

// TestServiceMonitor_SourceGIDMismatchWarnsOnce verifies the source-GID
// check reads the flow's GID from sysfs and records each index once.
func TestServiceMonitor_SourceGIDMismatchWarnsOnce(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.loadDeviceNumbers()
	ctx := context.Background()

	// GID index 1 is another address (192.168.0.1): a different source.
	m.handleEvent(createRC(0x1000, testUverbsDev, 1, 0x100))
	m.handleEvent(connectTo(0x1000, 1, 0x200, 0, remoteGID, 1))
	m.rebuild(ctx, false)
	d := m.devices["mlx5_0"]
	if !d.warnedSGID[1] || d.warnedSGID[3] {
		t.Errorf("warnedSGID = %v, want only index 1", d.warnedSGID)
	}
	// The flow is still probed: the mismatch is a warning, not a filter.
	if targets, _ := prober.last(); len(targets) != 1 {
		t.Fatalf("mismatched source GID must still be probed, got %v", targets)
	}
}

func TestServiceMonitorSnapshotsExistingQPs(t *testing.T) {
	source := &fakeEventSource{}
	m := newTestServiceMonitor(t, &fakeResolver{}, source, &fakeServiceProber{})
	m.refreshInterval = 20 * time.Millisecond
	calls := 0 // accessed only on the monitor goroutine
	m.snapshotQPs = func(_ context.Context, devices map[uint32]string) ([]servicetrace.QPResource, error) {
		source.mu.Lock()
		started := source.started
		source.mu.Unlock()
		if started != 1 || len(devices) != 1 || devices[testUverbsDev] != "mlx5_0" {
			t.Errorf("snapshot before event consumption or with wrong devices: started=%d devices=%v", started, devices)
		}
		calls++
		if calls == 1 {
			return []servicetrace.QPResource{{Dev: testUverbsDev, LocalQPN: 0x100, RemoteQPN: 0x200, QPType: servicetrace.QPTypeRC, QPState: servicetrace.QPStateRTS, PID: 7}}, nil
		}
		if calls == 2 {
			return nil, errors.New("dump failed")
		}
		return nil, nil
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	deadline := time.Now().Add(time.Second)
	for m.Stats().UnboundQPs["mlx5_0"] != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s := m.Stats(); s.UnboundQPs["mlx5_0"] != 1 || len(m.table.Connections()) != 0 || s.Creates != 0 {
		t.Fatalf("startup snapshot: %+v", s)
	}
	for m.Stats().UnboundQPs["mlx5_0"] != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s := m.Stats(); s.UnboundQPs["mlx5_0"] != 0 {
		t.Fatalf("periodic refresh did not drop stale QP: %+v", s)
	}
}

func TestServiceMonitorSnapshotFailurePreservesInventory(t *testing.T) {
	m := newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	m.loadDeviceNumbers()
	m.table.ReconcileQPs([]servicetrace.QPResource{{Dev: testUverbsDev, LocalQPN: 1, QPType: servicetrace.QPTypeRC, PID: 7}})
	m.snapshotQPs = func(context.Context, map[uint32]string) ([]servicetrace.QPResource, error) {
		return nil, errors.New("dump interrupted")
	}
	m.refreshQPs(context.Background())
	if m.table.QPCount() != 1 || m.Stats().UnboundQPs["mlx5_0"] != 1 {
		t.Fatal("failed dump erased inventory")
	}
}

func TestServiceMonitorStopCancelsSnapshot(t *testing.T) {
	m := newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	started := make(chan struct{})
	m.snapshotQPs = func(ctx context.Context, _ map[uint32]string) ([]servicetrace.QPResource, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("snapshot did not start")
	}
	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel the snapshot")
	}
}

func TestServiceMonitorRecoveredQPBecomesTarget(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77, TargetTorId: "tor-b"},
	}}
	source, prober := &fakeEventSource{}, &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	qp := servicetrace.QPResource{Dev: testUverbsDev, LocalQPN: 0x100, RemoteQPN: 0x200, QPType: servicetrace.QPTypeRC, QPState: servicetrace.QPStateRTS, Port: 1, PID: 7}
	m.snapshotQPs = func(context.Context, map[uint32]string) ([]servicetrace.QPResource, error) {
		return []servicetrace.QPResource{qp}, nil
	}
	m.recoverQPs = func(_ context.Context, _ map[uint32]string, qps []servicetrace.QPResource) ([]servicetrace.QPResource, error) {
		qps[0].Recovered = &servicetrace.Connection{Dev: qp.Dev, LocalQPN: qp.LocalQPN, RemoteQPN: qp.RemoteQPN, QPType: qp.QPType, PID: qp.PID, RemoteGID: remoteGID, FlowLabel: 0x12345, SGIDIndex: 3, Port: 1, FromSnapshot: true}
		return qps, nil
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	targets := waitForUpdate(t, prober, 0)
	if len(targets) != 1 || targets[0].GetFlowLabel() != 0x12345 || targets[0].GetTargetQpn() != 77 || targets[0].GetPinglistType() != controller_agent.PinglistType_SERVICE_TRACING {
		t.Fatalf("recovered target = %v", targets)
	}
	if s := m.Stats(); s.Devices[0].Connections != 1 || s.UnboundQPs["mlx5_0"] != 0 || s.Connects != 0 {
		t.Fatalf("recovered connection stats = %+v", s)
	}
}

func TestServiceMonitorRecoveryDoesNotStallLifecycleRemoval(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 77},
	}}
	source, prober := &fakeEventSource{}, &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	qp := servicetrace.QPResource{Dev: testUverbsDev, LocalQPN: 0x100, QPType: servicetrace.QPTypeRC, PID: 7, Recovered: &servicetrace.Connection{Dev: testUverbsDev, LocalQPN: 0x100, RemoteQPN: 0x200, QPType: servicetrace.QPTypeRC, PID: 7, RemoteGID: remoteGID, SGIDIndex: 3, Port: 1}}
	m.table.ReconcileQPs([]servicetrace.QPResource{qp})
	m.loadDeviceNumbers()
	m.rebuild(context.Background(), false)
	_, before := prober.last()
	started := make(chan struct{})
	m.snapshotQPs = func(context.Context, map[uint32]string) ([]servicetrace.QPResource, error) {
		return []servicetrace.QPResource{qp}, nil
	}
	m.recoverQPs = func(ctx context.Context, _ map[uint32]string, _ []servicetrace.QPResource) ([]servicetrace.QPResource, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("recovery did not start")
	}
	source.Emit(servicetrace.Event{Kind: servicetrace.KindQPDestroy, Dev: testUverbsDev, Context: 0x1000, QPHandle: 99, PID: 7})
	if targets := waitForUpdate(t, prober, before); len(targets) != 0 {
		t.Fatalf("stalled recovery kept invalidated targets: %v", targets)
	}
}

func TestServiceMonitorResolvesNetlinkOwnerThreadGroup(t *testing.T) {
	m := newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	dir := filepath.Join(m.procRoot, "1001")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\tworker\nTgid:\t7\nPid:\t1001\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := m.processTGID(1001); got != 7 {
		t.Fatalf("owner TGID = %d", got)
	}
	if got := m.processTGID(9999); got != 0 {
		t.Fatalf("unknown owner TGID = %d", got)
	}
}

// TestServiceMonitor_RequestResolve verifies that a request to resolve a
// remote again picks up the new responder queue pair number of a peer whose
// agent restarted, without waiting for the refresh interval, that the old
// target stays in use while the controller cannot be asked, and that a
// request the monitor has no target for costs no controller call.
func TestServiceMonitor_RequestResolve(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 5},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.loadDeviceNumbers()
	ctx := context.Background()

	m.handleEvent(createRC(0x1000, testUverbsDev, 1, 0x100))
	m.handleEvent(connectTo(0x1000, 1, 0x200, 0x12345, remoteGID, 3))
	m.rebuild(ctx, false)
	if targets, _ := prober.last(); len(targets) != 1 || targets[0].GetTargetQpn() != 5 {
		t.Fatalf("initial targets: %v", targets)
	}
	qpn := func() uint32 {
		targets, _ := prober.last()
		if len(targets) != 1 {
			t.Fatalf("targets: %v", targets)
		}
		return targets[0].GetTargetQpn()
	}

	// The peer's agent restarts: its responder has a new queue pair number.
	resolver.mu.Lock()
	resolver.targets[remoteGIDStr] = &controller_agent.PingTarget{TargetGid: remoteGIDStr, TargetQpn: 9}
	resolver.mu.Unlock()

	// Without a request, an event-driven rebuild keeps the cached answer.
	m.rebuild(ctx, false)
	if resolver.callCount() != 1 || qpn() != 5 {
		t.Fatalf("a rebuild without a request asked the controller (%d calls) or changed the target (QPN %d)", resolver.callCount(), qpn())
	}

	// Requests the monitor has no target for: another device, another
	// remote, and a remote the controller did not know. The last one has a
	// cache entry without a target, which is asked for again at its own
	// pace (serviceUnresolvedRetry), not at every request.
	other, _ := probe.ParseGID("0000:0000:0000:0000:0000:ffff:0a00:0077")
	unknown, _ := probe.ParseGID("0000:0000:0000:0000:0000:ffff:0a00:0088")
	m.handleEvent(createRC(0x1000, testUverbsDev, 2, 0x101))
	m.handleEvent(connectTo(0x1000, 2, 0x201, 0x54321, unknown, 3))
	m.rebuild(ctx, false)
	callsBefore := resolver.callCount()
	m.RequestResolve("mlx5_7", remoteGID)
	m.RequestResolve("mlx5_0", other)
	m.RequestResolve("mlx5_0", unknown)
	if m.markRequestedResolves() {
		t.Error("requests for an unknown device, an unknown remote and an unresolved remote marked a target")
	}
	m.rebuild(ctx, false)
	if got := resolver.callCount(); got != callsBefore {
		t.Errorf("a request for a remote without a target cost %d controller calls", got-callsBefore)
	}
	m.handleEvent(servicetrace.Event{Kind: servicetrace.KindQPDestroy, Context: 0x1000, QPHandle: 2})
	m.rebuild(ctx, false)
	baseline := resolver.callCount()

	// The controller cannot be reached: the old target stays, and the
	// request stays open.
	resolver.mu.Lock()
	resolver.err = errors.New("controller unreachable")
	resolver.mu.Unlock()
	m.RequestResolve("mlx5_0", remoteGID)
	m.RequestResolve("mlx5_0", remoteGID) // the same request twice is one
	if !m.markRequestedResolves() {
		t.Fatal("the request marked no target")
	}
	m.rebuild(ctx, false)
	if resolver.callCount() != baseline+1 || qpn() != 5 {
		t.Fatalf("after a failed resolution: %d calls more, QPN %d; want 1 call and the old QPN 5", resolver.callCount()-baseline, qpn())
	}

	// The next rebuild of any kind asks again and gets the new number.
	resolver.mu.Lock()
	resolver.err = nil
	resolver.mu.Unlock()
	m.rebuild(ctx, false)
	if resolver.callCount() != baseline+2 || qpn() != 9 {
		t.Fatalf("after the resolution: %d calls more, QPN %d; want 2 calls and the new QPN 9", resolver.callCount()-baseline, qpn())
	}
	resolver.mu.Lock()
	last := resolver.calls[len(resolver.calls)-1]
	resolver.mu.Unlock()
	if len(last) != 2 || last[1] != remoteGIDStr {
		t.Errorf("the requested resolution asked for %v, want only %s", last[1:], remoteGIDStr)
	}

	// The answer closed the request.
	m.rebuild(ctx, false)
	if resolver.callCount() != baseline+2 {
		t.Errorf("a rebuild after the answer asked the controller again (%d calls more)", resolver.callCount()-baseline)
	}
}

// TestServiceMonitor_RequestResolveLoop verifies that the running monitor
// serves a request shortly after it was made, and several requests with one
// controller call.
func TestServiceMonitor_RequestResolveLoop(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 5},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.resolveDelay = 300 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()

	source.Emit(createRC(0x1000, testUverbsDev, 1, 0x100))
	source.Emit(connectTo(0x1000, 1, 0x200, 0x12345, remoteGID, 3))
	if targets := waitForUpdate(t, prober, 0); len(targets) != 1 || targets[0].GetTargetQpn() != 5 {
		t.Fatalf("initial targets: %v", targets)
	}
	calls := resolver.callCount()

	resolver.mu.Lock()
	resolver.targets[remoteGIDStr] = &controller_agent.PingTarget{TargetGid: remoteGIDStr, TargetQpn: 9}
	resolver.mu.Unlock()
	asked := time.Now()
	for i := 0; i < 5; i++ {
		m.RequestResolve("mlx5_0", remoteGID)
		time.Sleep(10 * time.Millisecond)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if targets, _ := prober.last(); len(targets) == 1 && targets[0].GetTargetQpn() == 9 {
			// The requests are collected for the delay, so that several of
			// them cost one controller call and the calls stay apart.
			if waited := time.Since(asked); waited < m.resolveDelay*8/10 {
				t.Errorf("the request was served after %v, want the delay of %v first", waited, m.resolveDelay)
			}
			time.Sleep(2 * m.resolveDelay)
			if got := resolver.callCount(); got != calls+1 {
				t.Errorf("five requests cost %d controller calls, want 1", got-calls)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the request was not served; resolver calls: %v", resolver.calls)
}

// TestServiceMonitor_RequestResolveCollectsForTwoSeconds pins the time the
// monitor collects requests before it asks the controller. The documents
// promise at most one controller call per two seconds for any number of
// requests, and path healing sends one request per destination when a
// fabric fault hits many destinations in the same window.
func TestServiceMonitor_RequestResolveCollectsForTwoSeconds(t *testing.T) {
	m := newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	if m.resolveDelay != 2*time.Second {
		t.Errorf("a new monitor collects requests for %v, want 2s", m.resolveDelay)
	}
}

// TestServiceMonitor_RequestResolveWithoutTargetIsFree verifies that the
// running monitor does nothing for a request it has no target for: no
// controller call and no update of the prober's targets.
func TestServiceMonitor_RequestResolveWithoutTargetIsFree(t *testing.T) {
	resolver := &fakeResolver{targets: map[string]*controller_agent.PingTarget{
		remoteGIDStr: {TargetGid: remoteGIDStr, TargetQpn: 5},
	}}
	source := &fakeEventSource{}
	prober := &fakeServiceProber{}
	m := newTestServiceMonitor(t, resolver, source, prober)
	m.resolveDelay = 50 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()

	source.Emit(createRC(0x1000, testUverbsDev, 1, 0x100))
	source.Emit(connectTo(0x1000, 1, 0x200, 0x12345, remoteGID, 3))
	waitForUpdate(t, prober, 0)
	time.Sleep(10 * m.debounce) // let the rebuilds of the two events finish
	_, updates := prober.last()
	calls := resolver.callCount()

	other, _ := probe.ParseGID("0000:0000:0000:0000:0000:ffff:0a00:0077")
	m.RequestResolve("mlx5_0", other)     // a remote without a flow
	m.RequestResolve("mlx5_7", remoteGID) // a device the monitor does not have
	time.Sleep(6 * m.resolveDelay)
	if _, n := prober.last(); n != updates {
		t.Errorf("requests without a target updated the prober's targets %d times", n-updates)
	}
	if got := resolver.callCount(); got != calls {
		t.Errorf("requests without a target cost %d controller calls", got-calls)
	}

	// The loop still serves a request that has a target.
	resolver.mu.Lock()
	resolver.targets[remoteGIDStr] = &controller_agent.PingTarget{TargetGid: remoteGIDStr, TargetQpn: 9}
	resolver.mu.Unlock()
	m.RequestResolve("mlx5_0", remoteGID)
	if targets := waitForUpdate(t, prober, updates); len(targets) != 1 || targets[0].GetTargetQpn() != 9 {
		t.Errorf("targets after a request with a target: %v, want the new QPN 9", targets)
	}
}

// TestServiceMonitor_RequestResolveIsBounded verifies that the remotes that
// wait for a requested resolution are bounded.
func TestServiceMonitor_RequestResolveIsBounded(t *testing.T) {
	m := newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	for i := 0; i < serviceResolveRequestMax+100; i++ {
		var gid [16]byte
		gid[0], gid[14], gid[15] = 0xfe, byte(i>>8), byte(i)
		m.RequestResolve("mlx5_0", gid)
	}
	m.resolveMu.Lock()
	waiting, count := len(m.resolveWanted["mlx5_0"]), m.resolveCount
	m.resolveMu.Unlock()
	if waiting != serviceResolveRequestMax || count != serviceResolveRequestMax {
		t.Errorf("%d remotes wait (count %d), want the bound %d", waiting, count, serviceResolveRequestMax)
	}
	m.markRequestedResolves()
	m.resolveMu.Lock()
	waiting, count = len(m.resolveWanted["mlx5_0"]), m.resolveCount
	m.resolveMu.Unlock()
	if waiting != 0 || count != 0 {
		t.Errorf("after the requests were taken: %d remotes wait (count %d)", waiting, count)
	}
}
