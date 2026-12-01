package agent

import (
	"context"
	"sort"
	"sync/atomic"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
	"github.com/yuuki/rpingmesh/internal/config"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/telemetry"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// healingSettleMargin is added to the prober's worst-case result delay
// (maxResultDelay) to get the time after which the path healing engine
// treats a window's results as complete. The margin covers the hops from
// the prober to the engine (two buffered channels) and lets the first probe
// of the following window report as well, which the engine uses to see that
// the window's last probe is not missing.
const healingSettleMargin = 4 * time.Second

// pathHealing is the agent's opt-in ECMP path healing advice (issue #146,
// docs/design/ecmp-path-healing.md): the engine that judges the paths of the
// traced service flows and the Unix socket its advisories are served on.
type pathHealing struct {
	service   *pathheal.Service
	publisher *pathheal.Publisher
	// probers maps the GID of each local RNIC to its prober, which probes
	// the candidate labels the engine asks for, and devices maps it to the
	// RDMA device name, by which the service monitor knows the RNIC.
	probers map[[16]byte]*Prober
	devices map[[16]byte]string
	// resolver resolves a destination again when the engine asks for it;
	// the service monitor in the agent.
	resolver serviceResolveRequester
	// active is true from creation to stop; it feeds
	// rpingmesh.agent.path_healing_active.
	active atomic.Bool
}

// serviceResolveRequester is the part of the service monitor path healing
// uses: a non-blocking request to resolve a remote RNIC's responder again.
type serviceResolveRequester interface {
	RequestResolve(device string, remoteGID [16]byte)
}

// pathHealingEngineConfig maps the path_healing_* keys onto the engine's
// settings. cfg is assumed valid (config.AgentConfig.Validate).
func pathHealingEngineConfig(cfg *config.AgentConfig) pathheal.Config {
	c := pathheal.Config{
		Window:               time.Duration(cfg.PathHealingWindowSec) * time.Second,
		Settle:               maxResultDelay + healingSettleMargin,
		DegradedWindows:      cfg.PathHealingDegradedWindows,
		MinProbes:            cfg.PathHealingMinProbesPerWindow,
		LossRatio:            cfg.PathHealingLossRatioThreshold,
		DegradedRTT:          time.Duration(cfg.PathHealingDegradedRTTNs),
		HealthyRTT:           time.Duration(cfg.PathHealingHealthyRTTNs),
		MinHealthyAlternates: cfg.PathHealingMinHealthyAlternates,
		Cooldown:             time.Duration(cfg.PathHealingCooldownSec) * time.Second,
		CandidateLabels:      cfg.PathHealingCandidateLabels,
		MaxCandidatePaths:    cfg.PathHealingMaxCandidatePaths(),
		MaxPaths:             cfg.PathHealingMaxPaths,
	}
	if c.DegradedRTT == 0 {
		c.HealthyRTT = 0 // the RTT criterion is off
	}
	if c.CandidateLabels == 0 {
		c.MaxCandidatePaths = 0
	}
	return c
}

// createPathHealing creates the path healing engine and its event socket
// and starts the engine, if path healing is enabled. Disabled, it does
// nothing at all: no goroutine, no socket, no metric instrument, no log
// line, and the probers keep the three passes they always had.
//
// Path healing judges the probes along traced flows. When service tracing
// does not run (its eBPF tracer could not start), there are none: an engine
// and a socket would report "active" and greet every consumer with a hello
// and then never say anything. So it does not start then. A socket that
// cannot be created (the systemd drop-in that provides its directory is
// missing, the directory is writable by others, the path is in use) has
// the same effect. Both are logged and the agent continues without path
// healing, the way it continues without service tracing;
// rpingmesh.agent.path_healing_active then reports 0.
//
// It must run after the probers, the metrics collector and the service
// monitor exist. The engine runs from here until Stop or until ctx is done,
// like the socket, which accepts consumers from its creation; it sees
// results once the probers are started.
func (a *Agent) createPathHealing(ctx context.Context) {
	if !a.cfg.PathHealingEnabled {
		return
	}
	inactive := func() telemetry.PathHealingSample { return telemetry.PathHealingSample{} }
	if a.serviceMonitor == nil {
		a.logger.Warn().
			Msg("Path healing is enabled but service tracing does not run, so there are no flows to judge; continuing without it")
		a.registerPathHealingMetrics(inactive)
		return
	}
	healing, err := a.newPathHealing(pathHealingEngineConfig(a.cfg))
	if err != nil {
		a.logger.Warn().Err(err).
			Str("socket_path", a.cfg.PathHealingSocketPath).
			Msg("Path healing is enabled but could not start; continuing without it")
		a.registerPathHealingMetrics(inactive)
		return
	}
	// The engine asks the service monitor to resolve a destination again
	// when its responder stops answering (a peer agent that restarted).
	healing.resolver = a.serviceMonitor
	a.healing.Store(healing)
	healing.service.Start(ctx)
	a.registerPathHealingMetrics(healing.sample)
	a.logger.Info().
		Str("socket_path", a.cfg.PathHealingSocketPath).
		Str("socket_mode", a.cfg.PathHealingSocketMode).
		Uint32("window_sec", a.cfg.PathHealingWindowSec).
		Int("degraded_windows", a.cfg.PathHealingDegradedWindows).
		Int("candidate_labels", a.cfg.PathHealingCandidateLabels).
		Msg("Path healing started: advisories for degraded service flows are served on the socket")
}

// newPathHealing builds the engine with engineCfg, opens the event socket
// and enables the candidate pass of every prober. It does not start the
// engine.
func (a *Agent) newPathHealing(engineCfg pathheal.Config) (*pathHealing, error) {
	engine, err := pathheal.New(engineCfg, time.Now())
	if err != nil {
		return nil, err
	}
	publisher, err := pathheal.Listen(a.cfg.PathHealingSocketPath, a.cfg.PathHealingSocketFileMode(), pathheal.Hello{
		AgentID:         a.cfg.AgentID,
		WindowMs:        engineCfg.Window.Milliseconds(),
		DegradedWindows: engineCfg.DegradedWindows,
		CooldownMs:      engineCfg.Cooldown.Milliseconds(),
	})
	if err != nil {
		return nil, err
	}

	h := &pathHealing{
		publisher: publisher,
		probers:   make(map[[16]byte]*Prober, len(a.rnics)),
		devices:   make(map[[16]byte]string, len(a.rnics)),
	}
	for _, r := range a.rnics {
		if r.prober == nil || r.dev == nil {
			continue
		}
		// The engine names a local RNIC by the source GID of its results,
		// which the prober parsed from the same string.
		gid, err := probe.ParseGID(r.dev.Info.GID)
		if err != nil {
			continue
		}
		h.probers[gid] = r.prober
		h.devices[gid] = r.dev.Info.DeviceName
		if engineCfg.CandidateLabels > 0 {
			r.prober.SetHealingProbeRate(float64(a.cfg.PathHealingCandidateProbeRatePerSecond), a.cfg.PathHealingCandidateInterval())
		}
	}
	h.service = pathheal.NewService(engine, publisher, h.setCandidates)
	h.service.SetResolveSink(h.requestResolve)
	h.active.Store(true)
	return h, nil
}

// requestResolve passes the engine's requests to resolve a destination
// again on to the service monitor. It runs on the engine goroutine and does
// not block.
func (h *pathHealing) requestResolve(requests []pathheal.ResolveRequest) {
	if h.resolver == nil {
		return
	}
	for _, r := range requests {
		if device, ok := h.devices[r.SourceGID]; ok {
			h.resolver.RequestResolve(device, r.TargetGID)
		}
	}
}

// setCandidates hands the candidate labels of one local RNIC to its prober.
// It runs on the engine goroutine and only swaps the prober's target list.
func (h *pathHealing) setCandidates(sourceGID [16]byte, candidates []pathheal.Candidate) {
	prober := h.probers[sourceGID]
	if prober == nil {
		return
	}
	targets := make([]*controller_agent.PingTarget, 0, len(candidates))
	for _, c := range candidates {
		targets = append(targets, &controller_agent.PingTarget{
			TargetGid:        probe.FormatGID(c.TargetGID),
			TargetQpn:        c.TargetQPN,
			TargetIp:         c.TargetIP,
			TargetHostname:   c.TargetHostname,
			TargetTorId:      c.TargetTorID,
			TargetDeviceName: c.TargetRdmaDevice,
			TargetNetdev:     c.TargetNetdev,
			// One label, and only it: the probe must take the path that
			// label hashes to.
			FlowLabel:      c.FlowLabel,
			FlowLabelCount: 1,
			PinglistType:   controller_agent.PinglistType_SERVICE_TRACING,
		})
	}
	prober.UpdateHealingTargets(targets)
}

// stop ends the engine goroutine and closes the event socket. The results
// fan-in may still offer results afterwards; they are dropped.
func (h *pathHealing) stop() {
	h.service.Stop()
	h.publisher.Close()
	h.active.Store(false)
}

// sample is the reading of the path healing metrics.
func (h *pathHealing) sample() telemetry.PathHealingSample {
	stats := h.service.Stats()
	pub := h.publisher.Stats()
	s := telemetry.PathHealingSample{
		Active:           h.active.Load(),
		Consumers:        pub.Consumers,
		EventsDelivered:  pub.Delivered,
		EventsDropped:    pub.Dropped,
		EventsUnconsumed: pub.Unconsumed,
		ResultsQueueFull: h.service.InputDropped(),
		ResultsLate:      stats.ResultsLate,
		ResultsUnusable:  stats.ResultsUnusable,
	}
	for name, d := range stats.Devices {
		s.Devices = append(s.Devices, telemetry.PathHealingDevice{
			RdmaDevice: name, Paths: d.Paths, Flows: d.Flows, FlowsDegraded: d.FlowsDegraded,
			CandidateLabels: d.CandidatePaths, WindowsEvaluated: d.WindowsEvaluated,
			WindowsIncomplete: d.WindowsIncomplete, ResultsUntracked: d.ResultsUntracked,
		})
	}
	sort.Slice(s.Devices, func(i, j int) bool { return s.Devices[i].RdmaDevice < s.Devices[j].RdmaDevice })
	for key, n := range stats.Advisories {
		s.Advisories = append(s.Advisories, telemetry.PathHealingAdvisories{
			RdmaDevice: key.Device, SourceTor: key.SourceTor, TargetTor: key.TargetTor, Outcome: key.Outcome, Count: n,
		})
	}
	return s
}

// registerPathHealingMetrics wires the path healing instruments to read,
// when metrics are enabled.
func (a *Agent) registerPathHealingMetrics(read func() telemetry.PathHealingSample) {
	if a.metrics == nil {
		return
	}
	if err := a.metrics.RegisterPathHealingCallback(read); err != nil {
		a.logger.Warn().Err(err).Msg("Failed to register path healing metric callback")
	}
}
