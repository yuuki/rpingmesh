// Tests for the agent's wiring of the opt-in path healing: disabled it adds
// nothing, enabled it feeds the engine from the results fan-in, hands the
// engine's candidate labels to the prober, keeps candidate results away from
// the metrics and the analysis reports, and serves the advisory on the
// socket.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
	"github.com/yuuki/rpingmesh/internal/config"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/internal/telemetry"
	"github.com/yuuki/rpingmesh/internal/testutil/otelmetrics"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// healingSocketPath returns a socket path in a directory that satisfies the
// publisher's ownership rule.
func healingSocketPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "path-healing.sock")
}

// healingTestAgent builds an agent with one fake RNIC whose prober stamps
// results as the real one does, and the default path healing settings.
func healingTestAgent(t *testing.T) (*Agent, *Prober) {
	t.Helper()
	const gid = "fe80::a01"
	p := fakeProber(4096)
	p.sourceGID, _ = probe.ParseGID(gid)
	p.sourceRdmaDevice = "mlx5_0"
	p.SetSourceTorID("tor-a")
	a := newTestAgent([]*rdmabridge.Device{fakeDevice("mlx5_0", gid)}, []*Prober{p})

	defaults, err := config.LoadAgentConfig("", nil)
	if err != nil {
		t.Fatal(err)
	}
	defaults.AgentID, defaults.TorID = a.cfg.AgentID, a.cfg.TorID
	defaults.PathHealingSocketPath = healingSocketPath(t)
	a.cfg = defaults
	return a, p
}

// TestPathHealing_DisabledChangesNothing: with path_healing_enabled false
// (the default) the agent creates nothing for path healing: no engine, no
// goroutine, no socket, no log line, no candidate pass, and the results
// fan-in delivers exactly what it delivered before.
func TestPathHealing_DisabledChangesNothing(t *testing.T) {
	a, p := healingTestAgent(t)
	if a.cfg.PathHealingEnabled {
		t.Fatal("path healing is enabled by default")
	}
	var logs bytes.Buffer
	a.logger = zerolog.New(&logs)
	goroutines := runtime.NumGoroutine()

	a.createPathHealing(context.Background())

	if a.healing.Load() != nil {
		t.Error("an engine was created")
	}
	if logs.Len() != 0 {
		t.Errorf("createPathHealing logged while disabled: %s", logs.String())
	}
	if n := runtime.NumGoroutine(); n != goroutines {
		t.Errorf("goroutines went from %d to %d", goroutines, n)
	}
	if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
		t.Errorf("a socket file exists (err %v)", err)
	}
	if p.healingEnabled || len(p.newPasses()) != 3 {
		t.Errorf("the prober has %d passes, want the usual 3", len(p.newPasses()))
	}

	// The fan-in: every result reaches the metrics and the analysis branch.
	a.cfg.AnalysisReportEnabled = true
	a.metricsResultsActive = true
	a.createResultsFanIn()
	stopFanInAtCleanup(t, a, []*Prober{p})
	p.emitResult(&probe.ProbeResult{SequenceNum: 1})
	p.emitResult(&probe.ProbeResult{SequenceNum: 2, PinglistType: probe.PinglistServiceTracing})
	a.servicePathSummaries.Store(true)
	for want := uint64(1); want <= 2; want++ {
		select {
		case r := <-a.results:
			if r.SequenceNum != want {
				t.Fatalf("metrics branch got result %d, want %d", r.SequenceNum, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("result %d did not reach the metrics branch", want)
		}
	}
	select {
	case <-a.analysisResults:
	case <-time.After(5 * time.Second):
		t.Fatal("no result reached the analysis branch")
	}
}

// TestPathHealing_SocketFailureKeepsAgentRunning: when the socket cannot be
// created, the agent logs why and runs without path healing.
func TestPathHealing_SocketFailureKeepsAgentRunning(t *testing.T) {
	a, p := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	a.cfg.PathHealingSocketPath = filepath.Join(filepath.Dir(a.cfg.PathHealingSocketPath), "missing", "s.sock")
	a.serviceMonitor = newTestServiceMonitor(t, &fakeResolver{}, &fakeEventSource{}, &fakeServiceProber{})
	var logs bytes.Buffer
	a.logger = zerolog.New(&logs)
	goroutines := runtime.NumGoroutine()

	a.createPathHealing(context.Background())

	if a.healing.Load() != nil {
		t.Fatal("path healing started without a socket")
	}
	if n := runtime.NumGoroutine(); n != goroutines {
		t.Errorf("goroutines went from %d to %d", goroutines, n)
	}
	if !bytes.Contains(logs.Bytes(), []byte("continuing without it")) {
		t.Errorf("log = %s, want the reason and that the agent continues", logs.String())
	}
	if p.healingEnabled {
		t.Error("the candidate pass was enabled although path healing did not start")
	}
}

func TestPathHealingEngineConfig(t *testing.T) {
	a, _ := healingTestAgent(t)
	cfg := pathHealingEngineConfig(a.cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the default keys map to an invalid engine configuration: %v", err)
	}
	// 30 s ACK wait + 10 s sweep period + 1 s send timeout, plus the margin.
	if cfg.Settle != 45*time.Second || maxResultDelay != 41*time.Second {
		t.Errorf("settle = %v, max result delay = %v; want 45s and 41s", cfg.Settle, maxResultDelay)
	}
	if cfg.Window != 10*time.Second || cfg.DegradedWindows != 3 || cfg.MaxCandidatePaths != 100 {
		t.Errorf("engine configuration = %+v", cfg)
	}
	a.cfg.PathHealingDegradedRTTNs, a.cfg.PathHealingCandidateLabels = 0, 0
	cfg = pathHealingEngineConfig(a.cfg)
	if err := cfg.Validate(); err != nil || cfg.HealthyRTT != 0 || cfg.MaxCandidatePaths != 0 {
		t.Errorf("with RTT and candidates off: %+v, err %v", cfg, err)
	}
}

// TestPathHealing_EndToEnd runs the agent's wiring with a real consumer on
// the real socket. The test plays the RDMA side of the prober: it emits the
// results of a traced flow whose path drops every probe, and of the
// candidate targets the engine hands to the prober.
func TestPathHealing_EndToEnd(t *testing.T) {
	a, p := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	a.cfg.PathHealingSocketMode = "0600"
	a.cfg.AnalysisReportEnabled = true
	a.metricsResultsActive = true

	// The agent's keys allow no window below 5 s; a fast engine keeps the
	// test short. Everything else is the production wiring.
	h, err := a.newPathHealing(pathheal.Config{
		Window: 200 * time.Millisecond, Settle: 300 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour,
		CandidateLabels: 3, MaxCandidatePaths: 3, MaxPaths: 64,
	})
	if err != nil {
		t.Fatalf("newPathHealing: %v", err)
	}
	a.healing.Store(h)
	t.Cleanup(h.stop)
	if info, err := os.Lstat(a.cfg.PathHealingSocketPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v, err %v; want mode 0600", info, err)
	}
	if !p.healingEnabled || len(p.newPasses()) != 4 {
		t.Fatalf("the prober has %d passes, want 4 with the candidate pass", len(p.newPasses()))
	}

	a.createResultsFanIn()
	stopFanInAtCleanup(t, a, []*Prober{p})
	h.service.SetAdvanceInterval(20 * time.Millisecond)
	h.service.Start(context.Background())

	// Drain the metrics and analysis branches, as their consumers do, and
	// record what arrives there.
	var metricsResults, analysisResults, leaked atomic.Int64
	drainDone := make(chan struct{})
	var drains sync.WaitGroup
	for _, ch := range []struct {
		c <-chan *probe.ProbeResult
		n *atomic.Int64
	}{{a.results, &metricsResults}, {a.analysisResults, &analysisResults}} {
		drains.Add(1)
		go func() {
			defer drains.Done()
			for {
				select {
				case r := <-ch.c:
					if r == nil {
						return
					}
					ch.n.Add(1)
					if r.HealingCandidate {
						leaked.Add(1)
					}
				case <-drainDone:
					return
				}
			}
		}()
	}
	a.servicePathSummaries.Store(true)

	conn, err := net.Dial("unix", a.cfg.PathHealingSocketPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, pathheal.MaxLineBytes)
	next := func() pathheal.Message {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		msg, err := pathheal.Decode(line)
		if err != nil {
			t.Fatalf("Decode(%q): %v", line, err)
		}
		return msg
	}
	if msg := next(); msg.Type != pathheal.TypeHello || msg.Hello.AgentID != "agent-1" || msg.Hello.DegradedWindows != 2 {
		t.Fatalf("first message = %+v", msg)
	}

	// The prober's RDMA side.
	const flowLabel = 0x12345
	dstGID, _ := probe.ParseGID("fe80::b01")
	flow := &controller_agent.PingTarget{
		TargetGid: "fe80::b01", TargetQpn: 777, TargetTorId: "tor-b", TargetHostname: "node-b001", TargetIp: "192.0.2.10",
		FlowLabel: flowLabel, FlowLabelCount: 1, PinglistType: controller_agent.PinglistType_SERVICE_TRACING,
	}
	var candidateTargets atomic.Int64
	stop := make(chan struct{})
	var proberDone sync.WaitGroup
	proberDone.Add(1)
	go func() {
		defer proberDone.Done()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		seq := uint64(0)
		emit := func(target *controller_agent.PingTarget, candidate, lost bool) {
			seq++
			r := &probe.ProbeResult{SentAt: time.Now(), HealingCandidate: candidate}
			fillTargetMetadata(r, seq, target.GetFlowLabel(), target)
			if lost {
				r.FailureReason = probe.FailureTimeout
			} else {
				r.Success = true
				r.T1, r.T2, r.T3, r.T4, r.T5, r.T6 = 1000, 2000, 10_000, 10_500, 10_500, 11_500
			}
			p.emitResult(r)
		}
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			emit(flow, false, true) // the flow's path drops every probe
			p.targetsMu.RLock()
			candidates := p.healingTargets
			p.targetsMu.RUnlock()
			candidateTargets.Store(int64(len(candidates)))
			for _, c := range candidates {
				if c.GetTargetGid() != probe.FormatGID(dstGID) || c.GetTargetQpn() != 777 || c.GetFlowLabelCount() != 1 ||
					c.GetPinglistType() != controller_agent.PinglistType_SERVICE_TRACING || c.GetFlowLabel() == flowLabel {
					t.Errorf("candidate target %+v does not address the flow's remote RNIC with one other label", c)
				}
				emit(c, true, false)
			}
		}
	}()

	msg := next()
	close(stop)
	proberDone.Wait()
	adv := msg.Advisory
	if msg.Type != pathheal.TypeAdvisory || adv.Advice != pathheal.AdviceSteer || adv.Flow.FlowLabel != flowLabel {
		t.Fatalf("consumer got %+v, want an advisory to steer flow %#x", msg, flowLabel)
	}
	if adv.Source.RdmaDevice != "mlx5_0" || adv.Source.Tor != "tor-a" || adv.Destination.Tor != "tor-b" ||
		adv.Destination.Hostname != "node-b001" || adv.Destination.IP != "192.0.2.10" {
		t.Errorf("endpoints = %+v / %+v", adv.Source, adv.Destination)
	}
	if len(adv.Alternates) < 2 {
		t.Errorf("alternates = %+v, want at least two", adv.Alternates)
	}
	for _, alt := range adv.Alternates {
		if alt.Origin != pathheal.OriginCandidate {
			t.Errorf("alternate %+v, want a candidate label", alt)
		}
	}

	// Candidate results went to the engine alone.
	close(drainDone)
	drains.Wait()
	if leaked.Load() != 0 {
		t.Errorf("%d candidate results reached the metrics or analysis branch", leaked.Load())
	}
	if metricsResults.Load() == 0 || analysisResults.Load() == 0 {
		t.Errorf("service results: %d on the metrics branch, %d on the analysis branch; want both", metricsResults.Load(), analysisResults.Load())
	}

	// The metrics sample reflects it.
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := h.sample()
		var steers uint64
		for _, a := range s.Advisories {
			if a.Outcome == pathheal.AdviceSteer && a.RdmaDevice == "mlx5_0" && a.SourceTor == "tor-a" && a.TargetTor == "tor-b" {
				steers = a.Count
			}
		}
		if s.Active && s.Consumers == 1 && steers == 1 && s.EventsDelivered == 1 && len(s.Devices) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics sample = %+v", s)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Stopping closes the consumer's connection and removes the socket.
	h.stop()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := reader.ReadBytes('\n'); err == nil {
		t.Error("the consumer's connection stayed open after stop")
	}
	if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after stop (err %v)", err)
	}
	if h.sample().Active {
		t.Error("the sample reports path healing active after stop")
	}
	if !h.service.Offer(&probe.ProbeResult{}) && h.service.InputDropped() == 0 {
		t.Error("Offer after stop neither queued nor counted")
	}
	_ = candidateTargets.Load()
}

// recordingResolver records the requests to resolve a remote again.
type recordingResolver struct {
	mu       sync.Mutex
	requests []string
}

func (r *recordingResolver) RequestResolve(device string, remoteGID [16]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, device+" "+probe.FormatGID(remoteGID))
}

func (r *recordingResolver) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...)
}

// TestPathHealing_AsksToResolveASilentDestination: when no probe toward the
// destination of a traced flow is answered, which is what a restart of the
// peer's agent looks like, the engine's request to resolve the destination
// again reaches the service monitor with the name of the local device.
func TestPathHealing_AsksToResolveASilentDestination(t *testing.T) {
	a, p := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	h, err := a.newPathHealing(pathheal.Config{
		Window: 200 * time.Millisecond, Settle: 300 * time.Millisecond,
		DegradedWindows: 2, MinProbes: 3, LossRatio: 0.1,
		MinHealthyAlternates: 2, Cooldown: time.Hour,
		CandidateLabels: 3, MaxCandidatePaths: 3, MaxPaths: 64,
	})
	if err != nil {
		t.Fatalf("newPathHealing: %v", err)
	}
	a.healing.Store(h)
	t.Cleanup(h.stop)
	resolver := &recordingResolver{}
	h.resolver = resolver

	a.createResultsFanIn()
	stopFanInAtCleanup(t, a, []*Prober{p})
	h.service.SetAdvanceInterval(20 * time.Millisecond)
	h.service.Start(context.Background())

	flow := &controller_agent.PingTarget{
		TargetGid: "fe80::b01", TargetQpn: 777, TargetTorId: "tor-b",
		FlowLabel: 0x12345, FlowLabelCount: 1, PinglistType: controller_agent.PinglistType_SERVICE_TRACING,
	}
	dstGID, _ := probe.ParseGID("fe80::b01")
	want := "mlx5_0 " + probe.FormatGID(dstGID)
	deadline := time.Now().Add(30 * time.Second)
	for seq := uint64(1); ; seq++ {
		r := &probe.ProbeResult{SentAt: time.Now(), FailureReason: probe.FailureTimeout}
		fillTargetMetadata(r, seq, flow.GetFlowLabel(), flow)
		p.emitResult(r)
		if got := resolver.snapshot(); len(got) > 0 {
			if got[0] != want {
				t.Errorf("request = %q, want %q", got[0], want)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine did not ask to resolve a destination that answers nothing")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPathHealing_NotActiveWithoutServiceTracing: path healing judges the
// probes along traced flows. When the eBPF tracer could not start there are
// none, and the agent must not look as if it gave advice: no engine, no
// socket (so no consumer gets a hello), no candidate pass, and a log line
// that says why.
func TestPathHealing_NotActiveWithoutServiceTracing(t *testing.T) {
	a, p := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	var logs bytes.Buffer
	a.logger = zerolog.New(&logs)
	goroutines := runtime.NumGoroutine()

	a.createPathHealing(context.Background()) // a.serviceMonitor is nil

	if a.healing.Load() != nil {
		t.Fatal("path healing started without service tracing")
	}
	if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
		t.Errorf("a socket file exists (err %v)", err)
	}
	if n := runtime.NumGoroutine(); n != goroutines {
		t.Errorf("goroutines went from %d to %d", goroutines, n)
	}
	if p.healingEnabled || len(p.newPasses()) != 3 {
		t.Errorf("the prober has %d passes, want the usual 3", len(p.newPasses()))
	}
	if !bytes.Contains(logs.Bytes(), []byte("service tracing does not run")) {
		t.Errorf("log = %s, want the reason", logs.String())
	}
}

// fakeTracer is an eBPF tracer that attaches to nothing.
type fakeTracer struct {
	fakeEventSource
	kernelULP int
}

func (f *fakeTracer) EnableKernelULP() error {
	f.kernelULP++
	return nil
}

// TestCreateServiceTracing_PathHealingFollowsTheTracer runs the agent's own
// creation and stop steps: path healing is created with service tracing,
// runs from then on, is wired to the service monitor, and ends with Stop.
// When the tracer cannot start, neither runs.
func TestCreateServiceTracing_PathHealingFollowsTheTracer(t *testing.T) {
	t.Run("tracer starts", func(t *testing.T) {
		a, p := healingTestAgent(t)
		a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
		a.cfg.ServiceTracingKernelULPEnabled = true
		tracer := &fakeTracer{}
		a.openTracer = func() (serviceTracer, error) { return tracer, nil }
		a.createResultsFanIn()

		a.createServiceTracing(context.Background())

		h := a.healing.Load()
		if a.serviceMonitor == nil || h == nil {
			t.Fatalf("service monitor %v, path healing %v; want both", a.serviceMonitor, h)
		}
		if tracer.kernelULP != 1 {
			t.Errorf("kernel ULP tracing was enabled %d times, want once", tracer.kernelULP)
		}
		if h.resolver != serviceResolveRequester(a.serviceMonitor) {
			t.Error("the engine's requests to resolve a destination do not go to the service monitor")
		}
		if !h.sample().Active || !p.healingEnabled {
			t.Error("path healing is not active, or the prober has no candidate pass")
		}
		conn, err := net.Dial("unix", a.cfg.PathHealingSocketPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		// The engine runs: a result that the fan-in passes on shows up in
		// its statistics, which it publishes at every step.
		r := &probe.ProbeResult{SentAt: time.Now(), Success: true}
		fillTargetMetadata(r, 1, 0x12345, &controller_agent.PingTarget{
			TargetGid: "fe80::b01", TargetQpn: 777, FlowLabel: 0x12345, FlowLabelCount: 1,
			PinglistType: controller_agent.PinglistType_SERVICE_TRACING,
		})
		p.emitResult(r)
		deadline := time.Now().Add(15 * time.Second)
		for len(h.service.Stats().Devices) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the engine never took a step: it was not started")
			}
			time.Sleep(20 * time.Millisecond)
		}

		a.Stop(context.Background())

		if h.sample().Active {
			t.Error("path healing is active after Stop")
		}
		if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
			t.Errorf("the socket file exists after Stop (err %v)", err)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Errorf("the consumer's connection was not closed by Stop: %v", err)
		}
	})

	t.Run("tracer cannot start", func(t *testing.T) {
		a, p := healingTestAgent(t)
		a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
		a.openTracer = func() (serviceTracer, error) { return nil, errors.New("no BTF") }
		var logs bytes.Buffer
		a.logger = zerolog.New(&logs)

		a.createServiceTracing(context.Background())

		if a.serviceMonitor != nil || a.healing.Load() != nil {
			t.Fatalf("service monitor %v, path healing %v; want neither", a.serviceMonitor, a.healing.Load())
		}
		if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
			t.Errorf("a socket file exists (err %v)", err)
		}
		if p.healingEnabled {
			t.Error("the prober has a candidate pass")
		}
		for _, want := range []string{"the eBPF tracer could not start", "Path healing is enabled but service tracing does not run"} {
			if !bytes.Contains(logs.Bytes(), []byte(want)) {
				t.Errorf("log lacks %q: %s", want, logs.String())
			}
		}
	})

	t.Run("service tracing off", func(t *testing.T) {
		a, _ := healingTestAgent(t)
		a.openTracer = func() (serviceTracer, error) {
			t.Error("the tracer was opened although service tracing is off")
			return nil, errors.New("off")
		}
		a.createServiceTracing(context.Background())
		if a.serviceMonitor != nil || a.healing.Load() != nil {
			t.Error("something was created although service tracing is off")
		}
	})

	t.Run("path healing off", func(t *testing.T) {
		a, p := healingTestAgent(t)
		a.cfg.ServiceTracingEnabled = true
		a.openTracer = func() (serviceTracer, error) { return &fakeTracer{}, nil }
		a.createServiceTracing(context.Background())
		if a.serviceMonitor == nil {
			t.Fatal("no service monitor")
		}
		if a.healing.Load() != nil || p.healingEnabled {
			t.Error("path healing was created although it is off")
		}
		if _, err := os.Lstat(a.cfg.PathHealingSocketPath); !os.IsNotExist(err) {
			t.Errorf("a socket file exists (err %v)", err)
		}
	})
}

// TestMetricsCollectorOptions_PathHealing: the path healing instruments
// exist exactly when the feature is enabled, so a disabled feature exports
// no series.
func TestMetricsCollectorOptions_PathHealing(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		a, _ := healingTestAgent(t)
		a.cfg.PathHealingEnabled = enabled
		provider, reader := otelmetrics.NewManualProvider(t)
		mc, err := telemetry.NewMetricsCollectorWithProvider(provider, metricsCollectorOptions(a.cfg)...)
		if err != nil {
			t.Fatal(err)
		}
		err = mc.RegisterPathHealingCallback(func() telemetry.PathHealingSample {
			return telemetry.PathHealingSample{Active: true}
		})
		if (err == nil) != enabled {
			t.Errorf("path_healing_enabled %v: registering the callback returned %v", enabled, err)
		}
		exported := otelmetrics.Find(otelmetrics.Collect(t, reader), "rpingmesh.agent.path_healing_active") != nil
		if exported != enabled {
			t.Errorf("path_healing_enabled %v: rpingmesh.agent.path_healing_active exported = %v", enabled, exported)
		}
	}
}

// TestPathHealing_EveryKeyReachesTheEngineAndTheProber sets every key that
// shapes the decision to a value that is not its default and checks what
// the engine, the prober and a consumer are given. A key that is not passed
// on would leave the agent deciding on a value the operator did not choose.
func TestPathHealing_EveryKeyReachesTheEngineAndTheProber(t *testing.T) {
	a, p := healingTestAgent(t)
	c := a.cfg
	c.PathHealingEnabled, c.ServiceTracingEnabled = true, true
	c.PathHealingSocketMode = "0640"
	c.PathHealingWindowSec = 20
	c.PathHealingDegradedWindows = 4
	c.PathHealingMinProbesPerWindow = 8
	c.PathHealingLossRatioThreshold = 0.25
	c.PathHealingDegradedRTTNs = 900_000
	c.PathHealingHealthyRTTNs = 300_000
	c.PathHealingMinHealthyAlternates = 3
	c.PathHealingCooldownSec = 777
	c.PathHealingCandidateLabels = 6
	c.PathHealingCandidateProbeRatePerSecond = 48
	c.PathHealingMaxPaths = 12345
	if err := c.Validate(); err != nil {
		t.Fatalf("the test's configuration is invalid: %v", err)
	}

	engineCfg := pathHealingEngineConfig(c)
	want := pathheal.Config{
		Window: 20 * time.Second, Settle: 45 * time.Second, DegradedWindows: 4, MinProbes: 8,
		LossRatio: 0.25, DegradedRTT: 900 * time.Microsecond, HealthyRTT: 300 * time.Microsecond,
		MinHealthyAlternates: 3, Cooldown: 777 * time.Second, CandidateLabels: 6,
		MaxCandidatePaths: 60, // 48 probes/s for the pass interval of 1.25 s
		MaxPaths:          12345,
	}
	if engineCfg != want {
		t.Errorf("engine configuration = %+v\nwant %+v", engineCfg, want)
	}

	h, err := a.newPathHealing(engineCfg)
	if err != nil {
		t.Fatalf("newPathHealing: %v", err)
	}
	t.Cleanup(h.stop)

	// The prober: the configured aggregate rate, and a pass interval that
	// gives every candidate twice the probes a window needs.
	p.rateMu.Lock()
	pps := p.healingRate.pps
	p.rateMu.Unlock()
	if pps != 48 || p.healingInterval != 1250*time.Millisecond || !p.healingEnabled {
		t.Errorf("prober: candidate rate %v, interval %v, enabled %v; want 48, 1.25s, true", pps, p.healingInterval, p.healingEnabled)
	}
	gid, _ := probe.ParseGID("fe80::a01")
	if h.probers[gid] != p || h.devices[gid] != "mlx5_0" {
		t.Errorf("local RNIC %v: prober %v, device %q", gid, h.probers[gid], h.devices[gid])
	}

	// The socket and the hello a consumer gets.
	if info, err := os.Lstat(c.PathHealingSocketPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("socket: %v, err %v; want mode 0640", info, err)
	}
	conn, err := net.Dial("unix", c.PathHealingSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	msg, err := pathheal.Decode(line)
	if err != nil || msg.Hello == nil {
		t.Fatalf("first message %q: %v", line, err)
	}
	if hello := msg.Hello; hello.AgentID != "agent-1" || hello.WindowMs != 20_000 || hello.DegradedWindows != 4 || hello.CooldownMs != 777_000 {
		t.Errorf("hello = %+v", hello)
	}
}

// TestPathHealing_NoCandidatePassWithoutCandidates: with
// path_healing_candidate_labels 0 the prober keeps its three passes.
func TestPathHealing_NoCandidatePassWithoutCandidates(t *testing.T) {
	a, p := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	a.cfg.PathHealingCandidateLabels, a.cfg.PathHealingCandidateProbeRatePerSecond = 0, 0
	h, err := a.newPathHealing(pathHealingEngineConfig(a.cfg))
	if err != nil {
		t.Fatalf("newPathHealing: %v", err)
	}
	t.Cleanup(h.stop)
	if p.healingEnabled || len(p.newPasses()) != 3 {
		t.Errorf("the prober has %d passes, want the usual 3", len(p.newPasses()))
	}
}

// TestPathHealing_SampleCountsDrops: the metrics sample reports what was
// lost on the way, results before the engine and advisories before a
// consumer. A loss that is not counted looks like a quiet network.
func TestPathHealing_SampleCountsDrops(t *testing.T) {
	a, _ := healingTestAgent(t)
	a.cfg.PathHealingEnabled, a.cfg.ServiceTracingEnabled = true, true
	h, err := a.newPathHealing(pathHealingEngineConfig(a.cfg))
	if err != nil {
		t.Fatalf("newPathHealing: %v", err)
	}
	t.Cleanup(h.stop)

	// The engine is not running, so its input queue fills and overflows.
	for i := 0; i < 5000; i++ {
		h.service.Offer(&probe.ProbeResult{SequenceNum: uint64(i)})
	}
	if s := h.sample(); s.ResultsQueueFull == 0 || s.ResultsQueueFull != h.service.InputDropped() {
		t.Errorf("sample reports %d results dropped at the full queue, the service counted %d", s.ResultsQueueFull, h.service.InputDropped())
	}

	// A consumer that connects and never reads: its queue fills.
	conn, err := net.Dial("unix", a.cfg.PathHealingSocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	for h.sample().Consumers != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the consumer was not admitted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	line := append(bytes.Repeat([]byte("x"), 1000), '\n')
	for i := 0; i < 5000; i++ {
		h.publisher.Publish(line)
	}
	if s := h.sample(); s.EventsDropped == 0 || s.EventsDropped != h.publisher.Stats().Dropped {
		t.Errorf("sample reports %d events dropped for the consumer, the publisher counted %d", s.EventsDropped, h.publisher.Stats().Dropped)
	}
}
