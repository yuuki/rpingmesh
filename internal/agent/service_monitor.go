package agent

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/yuuki/rpingmesh/internal/agent/servicetrace"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/telemetry"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	// serviceRebuildDebounce coalesces a burst of connection events (a job
	// start opens thousands of QPs within a second) into one target rebuild
	// and one controller round trip.
	serviceRebuildDebounce = 1 * time.Second

	// serviceResolveBatch bounds the GIDs sent per GetTargetRnicInfo call;
	// it stays below the controller's MaxTargetRnicInfoGIDs.
	serviceResolveBatch = 1024

	// serviceUnresolvedRetry is how soon a GID the controller did not know
	// is asked for again, so a peer whose agent registers after the flow
	// opened is picked up well before the next full refresh.
	serviceUnresolvedRetry = 60 * time.Second

	// serviceResolveRequestDelay collects the requests of RequestResolve
	// for this long before the remotes are resolved again, so that several
	// requests cost one controller round trip and the round trips are at
	// least this far apart.
	serviceResolveRequestDelay = 2 * time.Second

	// serviceResolveRequestMax bounds the remotes that wait for a requested
	// resolution. Requests beyond it are dropped; the refresh interval
	// resolves every remote anyway.
	serviceResolveRequestMax = 4096
)

// serviceTargetResolver is the subset of the controller client the service
// monitor uses, declared here so tests can inject a fake.
type serviceTargetResolver interface {
	GetTargetRnicInfo(ctx context.Context, agentID, requesterGID string, targetGIDs []string) ([]*controller_agent.PingTarget, error)
}

// serviceEventSource is the tracer as the monitor sees it; satisfied by
// *servicetrace.Tracer and by test fakes.
type serviceEventSource interface {
	Start(ctx context.Context, handle func(servicetrace.Event))
	Stats() servicetrace.Stats
	Close() error
}

// serviceProber receives the SERVICE_TRACING targets of one device.
type serviceProber interface {
	UpdateServiceTargets(targets []*controller_agent.PingTarget, services map[*controller_agent.PingTarget][]string)
}

// ServiceDevice is one local RNIC the service monitor builds targets for:
// the device the traced applications open and the prober that probes from
// the agent's queue on it.
type ServiceDevice struct {
	Name string
	// GID is the agent's probing GID on the device (canonical string), sent
	// as requester_gid; IPAddr is its address, compared with the source GID
	// of the traced flows. Port and GIDIndex are the probing port and GID
	// table index.
	GID      string
	IPAddr   string
	Port     uint8
	GIDIndex uint8
	Prober   serviceProber
}

// serviceFlowKey identifies one service flow of a local RNIC: the 5-tuple
// minus the local address, which the device fixes. The flow label stands in
// for the UDP source port it determines.
type serviceFlowKey struct {
	remoteGID [16]byte
	flowLabel uint32
}

// resolvedTarget is the controller's answer for one remote GID; a nil target
// means the GID is not registered (no agent on that RNIC).
type resolvedTarget struct {
	target     *controller_agent.PingTarget
	resolvedAt time.Time
	// stale is set by a request to resolve the GID again (RequestResolve).
	// The target stays in use until the controller's next answer for it.
	stale bool
}

type serviceDeviceState struct {
	ServiceDevice
	// cache holds the resolved targets by remote GID string. Owned by the
	// monitor goroutine.
	cache map[string]*resolvedTarget
	// warnedSGID records the source GID indexes already checked against the
	// probing GID, so each mismatch is reported once.
	warnedSGID map[uint8]bool
	// Last rebuild's counts, for the metrics callback. Guarded by statsMu.
	connections, flowsProbed, flowsUnresolved int
	services                                  []telemetry.ServiceTracingDevice
}

// ServiceMonitor turns the tracer's QP lifecycle events into SERVICE_TRACING
// probe targets (paper section 4.2.2): it folds the events into a connection
// table, groups the live connections of each local RNIC into flows (remote
// GID and effective flow label), asks the controller for the responder QPN
// and ToR of each remote GID, and pushes one target per flow, stamped with
// the flow's label, to the device's prober. Targets are rebuilt shortly
// after the connection set changes and re-resolved on every refresh
// interval, since a peer agent that restarts gets a new responder QPN.
type ServiceMonitor struct {
	lifecycle
	agentID     string
	resolver    serviceTargetResolver
	source      serviceEventSource
	table       *servicetrace.Table
	snapshotQPs func(context.Context, map[uint32]string) ([]servicetrace.QPResource, error)
	recoverQPs  func(context.Context, map[uint32]string, []servicetrace.QPResource) ([]servicetrace.QPResource, error)

	devices map[string]*serviceDeviceState
	// devNumbers maps the uverbs device number of Event.Dev to the RDMA
	// device name, read from sysfs and re-read on an unknown number (a
	// device that appeared after startup). Publication is guarded by statsMu.
	devNumbers map[uint32]string
	sysfsRoot  string

	refreshInterval time.Duration
	debounce        time.Duration
	// unresolvedRetry is how long a negative or failed resolution is kept
	// before the remote is asked for again; a rebuild that left flows
	// unresolved arms a timer for it, so the retry does not depend on
	// further connection events.
	unresolvedRetry time.Duration
	// changed is signalled (non-blockingly) by the event handler when the
	// connection set changed; capacity 1 coalesces bursts.
	changed chan struct{}

	// resolveWanted holds the remote GIDs, per device name, that
	// RequestResolve asked to resolve again; resolveNow tells the rebuild
	// loop that there are some, and resolveDelay paces it.
	resolveMu     sync.Mutex
	resolveWanted map[string]map[[16]byte]struct{}
	resolveCount  int
	resolveNow    chan struct{}
	resolveDelay  time.Duration

	// procRoot is where process directories are looked up to reap the
	// contexts of exited processes (see servicetrace.Table.ReapContexts).
	procRoot        string
	serviceMapping  map[string]string
	resolveServices func(string, map[string]string, map[uint64]bool) map[uint64]string

	nowFn func() time.Time

	statsMu             sync.Mutex
	active              bool
	otherDeviceConns    uint64
	unimplementedWarned bool
	// lastDropped is the tracer's drop count at the previous rebuild, to
	// warn once per increase.
	lastDropped uint64

	logger zerolog.Logger
}

// NewServiceMonitor creates a monitor for the given devices. refreshIntervalSec
// is the full re-resolution period (the pinglist update interval);
// serviceRebuildDebounce paces event-driven rebuilds.
func NewServiceMonitor(
	resolver serviceTargetResolver,
	source serviceEventSource,
	agentID string,
	devices []ServiceDevice,
	refreshIntervalSec uint32,
) *ServiceMonitor {
	interval := time.Duration(refreshIntervalSec) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	m := &ServiceMonitor{
		agentID:         agentID,
		resolver:        resolver,
		source:          source,
		table:           servicetrace.NewTable(),
		snapshotQPs:     servicetrace.SnapshotQPs,
		recoverQPs:      servicetrace.RecoverQPs,
		devices:         make(map[string]*serviceDeviceState, len(devices)),
		devNumbers:      make(map[uint32]string),
		sysfsRoot:       servicetrace.DefaultSysfsRoot,
		procRoot:        "/proc",
		resolveServices: servicetrace.ResolveServices,
		refreshInterval: interval,
		debounce:        serviceRebuildDebounce,
		unresolvedRetry: serviceUnresolvedRetry,
		changed:         make(chan struct{}, 1),
		resolveWanted:   make(map[string]map[[16]byte]struct{}),
		resolveNow:      make(chan struct{}, 1),
		resolveDelay:    serviceResolveRequestDelay,
		nowFn:           time.Now,
		logger:          log.With().Str("component", "service_monitor").Logger(),
	}
	for _, d := range devices {
		m.devices[d.Name] = &serviceDeviceState{
			ServiceDevice: d,
			cache:         make(map[string]*resolvedTarget),
			warnedSGID:    make(map[uint8]bool),
		}
	}
	m.stopCh = make(chan struct{})
	return m
}

// Start attaches the event handler to the tracer and launches the rebuild
// loop. It returns nil if already running.
func (m *ServiceMonitor) Start(ctx context.Context) error {
	if !m.lifecycle.start() {
		return nil
	}
	m.loadDeviceNumbers()
	m.source.Start(ctx, m.handleEvent)
	m.statsMu.Lock()
	m.active = true
	m.statsMu.Unlock()
	m.wg.Add(1)
	go m.run(ctx)
	m.logger.Info().
		Int("devices", len(m.devices)).
		Dur("refresh_interval", m.refreshInterval).
		Msg("Service monitor started")
	return nil
}

// Stop ends the rebuild loop, detaches the tracer and clears every device's
// service targets. Safe to call more than once.
func (m *ServiceMonitor) Stop() {
	if !m.lifecycle.stop() {
		return
	}
	if err := m.source.Close(); err != nil {
		m.logger.Warn().Err(err).Msg("Closing the service tracer failed")
	}
	m.statsMu.Lock()
	m.active = false
	m.statsMu.Unlock()
	for _, d := range m.devices {
		d.Prober.UpdateServiceTargets(nil, nil)
	}
	m.logger.Info().Msg("Service monitor stopped")
}

// handleEvent runs on the tracer's reader goroutine: it must stay cheap.
func (m *ServiceMonitor) handleEvent(ev servicetrace.Event) {
	if ev.Source == servicetrace.SourceKernel {
		// Kernel QPs have no uverbs file. Resolve the ib_device name using
		// the published sysfs map; do not do filesystem I/O on the reader.
		found := false
		for dev, name := range m.deviceNumberSnapshot() {
			if name == ev.DeviceName {
				ev.Dev, found = dev, true
				break
			}
		}
		if !found {
			return
		}
	}
	if m.table.Apply(ev) {
		m.signalChanged()
	}
}

func (m *ServiceMonitor) signalChanged() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// RequestResolve asks the monitor to resolve remoteGID, as probed from the
// named local device, again soon instead of at the next refresh interval.
// Path healing calls it when the probes along a traced flow are no longer
// answered by the responder they are sent to: after a restart of the peer's
// agent the responder has a new queue pair number, and until the flow's
// target carries it every service probe to that peer times out.
//
// It never blocks and is safe for concurrent use. The current target stays
// in use until the controller answers. A request for a device or a remote
// the monitor has no target for does nothing.
func (m *ServiceMonitor) RequestResolve(device string, remoteGID [16]byte) {
	m.resolveMu.Lock()
	wanted := m.resolveWanted[device]
	_, known := wanted[remoteGID]
	if !known && m.resolveCount < serviceResolveRequestMax {
		if wanted == nil {
			wanted = make(map[[16]byte]struct{})
			m.resolveWanted[device] = wanted
		}
		wanted[remoteGID] = struct{}{}
		m.resolveCount++
	}
	m.resolveMu.Unlock()
	select {
	case m.resolveNow <- struct{}{}:
	default:
	}
}

// markRequestedResolves marks the cached targets of the remotes that
// RequestResolve named as stale, so that the next rebuild asks the
// controller for them, and reports whether there is any.
func (m *ServiceMonitor) markRequestedResolves() bool {
	m.resolveMu.Lock()
	wanted := m.resolveWanted
	m.resolveWanted = make(map[string]map[[16]byte]struct{})
	m.resolveCount = 0
	m.resolveMu.Unlock()

	marked := false
	for device, gids := range wanted {
		d := m.devices[device]
		if d == nil {
			continue
		}
		for gid := range gids {
			if entry := d.cache[probe.FormatGID(gid)]; entry != nil && entry.target != nil {
				entry.stale = true
				marked = true
			}
		}
	}
	return marked
}

// run rebuilds the targets after a debounced change signal, on every refresh
// interval, while some flows are unresolved after every retry period, and
// shortly after a request to resolve a remote again.
func (m *ServiceMonitor) run(ctx context.Context) {
	defer m.wg.Done()
	// Stop must interrupt a snapshot or controller RPC as well as the
	// timer loop. Cancelling the child context also releases this watcher.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-m.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	// Snapshot/firmware reads must not stall lifecycle-driven target
	// removal. Only one refresh runs per monitor, joined on shutdown.
	refreshDone := make(chan struct{}, 1)
	refreshBusy := false
	startRefresh := func() {
		if refreshBusy || ctx.Err() != nil {
			return
		}
		refreshBusy = true
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.refreshQPs(ctx)
			refreshDone <- struct{}{}
		}()
	}
	startRefresh()

	ticker := time.NewTicker(m.refreshInterval)
	defer ticker.Stop()

	debounce := time.NewTimer(time.Hour)
	debounce.Stop()
	pending := false

	retry := time.NewTimer(time.Hour)
	retry.Stop()
	armRetry := func(unresolved bool) {
		retry.Stop()
		if unresolved {
			retry.Reset(m.unresolvedRetry)
		}
	}

	resolveTimer := time.NewTimer(time.Hour)
	resolveTimer.Stop()
	resolvePending := false

	for {
		select {
		case <-m.stopCh:
			return
		case <-ctx.Done():
			return
		case <-m.changed:
			if !pending {
				pending = true
				debounce.Reset(m.debounce)
			}
		case <-debounce.C:
			pending = false
			if m.table.SnapshotDirty() {
				startRefresh()
			}
			armRetry(m.rebuild(ctx, false))
		case <-retry.C:
			armRetry(m.rebuild(ctx, false))
		case <-m.resolveNow:
			if !resolvePending {
				resolvePending = true
				resolveTimer.Reset(m.resolveDelay)
			}
		case <-resolveTimer.C:
			resolvePending = false
			if m.markRequestedResolves() {
				armRetry(m.rebuild(ctx, false))
			}
		case <-ticker.C:
			startRefresh()
			armRetry(m.rebuild(ctx, true))
		case <-refreshDone:
			refreshBusy = false
			if m.table.SnapshotDirty() {
				m.signalChanged()
			}
		}
	}
}

// processAlive reports whether pid still exists, by its /proc entry. The
// tracer reports pids of the initial pid namespace, the one the agent runs
// in as a host service.
func (m *ServiceMonitor) processAlive(pid uint32) bool {
	_, err := os.Stat(filepath.Join(m.procRoot, strconv.FormatUint(uint64(pid), 10)))
	return err == nil
}

// Netlink reports an owner task ID. Resolve its thread group while it is
// visible; absence stays unknown rather than being treated as a TGID.
func (m *ServiceMonitor) processTGID(pid uint32) uint32 {
	data, err := os.ReadFile(filepath.Join(m.procRoot, strconv.FormatUint(uint64(pid), 10), "status"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "Tgid:" {
			id, err := strconv.ParseUint(fields[1], 10, 32)
			if err == nil {
				return uint32(id)
			}
		}
	}
	return 0
}

// reconcile repairs what lost events may have left behind before a rebuild:
// it warns when the tracer dropped events since the last rebuild, and drops
// the contexts of processes that no longer exist, whose close event is the
// one a drop can lose for good (a lost create or destroy is bounded by the
// process's lifetime for the same reason).
func (m *ServiceMonitor) reconcile() {
	if dropped := m.source.Stats().RingBufferDropped; dropped > m.lastDropped {
		m.logger.Warn().
			Uint64("dropped_total", dropped).
			Uint64("dropped_since_last_rebuild", dropped-m.lastDropped).
			Msg("The service tracer dropped events (ring buffer full); connections of exited processes are reaped, " +
				"kernel removals are reconciled with netlink, but lost user lifecycle events may persist until process exit")
		m.lastDropped = dropped
	}
	if removed, _ := m.table.ReapContexts(m.processAlive); removed > 0 {
		m.logger.Info().
			Int("contexts", removed).
			Msg("Dropped traced contexts whose process no longer exists (their close event was lost)")
	}
}

// loadDeviceNumbers (re)reads the uverbs device number table from sysfs.
func (m *ServiceMonitor) loadDeviceNumbers() {
	devs, err := servicetrace.UverbsDevices(m.sysfsRoot)
	if err != nil {
		m.logger.Warn().Err(err).Msg("Cannot list uverbs devices in sysfs; traced connections cannot be attributed to RDMA devices")
		return
	}
	m.statsMu.Lock()
	m.devNumbers = devs
	m.statsMu.Unlock()
}

// refreshQPs runs outside the event reader. A failed or interrupted dump
// leaves the last successful inventory intact and never disables tracing.
func (m *ServiceMonitor) refreshQPs(ctx context.Context) {
	m.loadDeviceNumbers()
	devices := make(map[uint32]string)
	for dev, name := range m.deviceNumberSnapshot() {
		if _, ok := m.devices[name]; ok {
			devices[dev] = name
		}
	}
	generation := m.table.EventGeneration()
	qps, err := m.snapshotQPs(ctx, devices)
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Warn().Err(err).Msg("Cannot snapshot existing QPs through RDMA netlink; live service tracing continues")
		}
		return
	}
	qps = m.table.UntracedQPs(qps)
	owners := make(map[uint32]uint32)
	for i := range qps {
		pid := qps[i].PID
		if _, seen := owners[pid]; pid != 0 && !seen {
			owners[pid] = m.processTGID(pid)
		}
		qps[i].OwnerTGID = owners[pid]
	}
	if len(qps) > 0 {
		recovered, err := m.recoverQPs(ctx, devices, qps)
		if err != nil && ctx.Err() == nil {
			m.logger.Warn().Err(err).Msg("Some existing QPs lack a supported raw address vector; keeping them unbound")
		}
		if recovered != nil {
			qps = recovered
		}
	}
	if ctx.Err() != nil {
		return
	}
	changed, accepted := m.table.ReconcileQPsIfCurrent(qps, generation, devices)
	if changed || !accepted {
		m.signalChanged()
	}
	m.logger.Debug().Int("unbound_qps", len(m.table.UnboundQPs())).
		Bool("accepted", accepted).Msg("Refreshed existing QPs and supported driver address vectors")
}

// Device maps are immutable after publication. Readers can retain a map
// while the background refresh publishes a new sysfs snapshot.
func (m *ServiceMonitor) deviceNumberSnapshot() map[uint32]string {
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	return m.devNumbers
}

// connectionsByDevice groups the live connections by monitored RDMA device
// and counts those on other devices (not opened by the agent, or unknown).
// A device number it has not seen makes it re-read sysfs once, for a device
// that appeared after startup.
func (m *ServiceMonitor) connectionsByDevice() (map[string][]servicetrace.Connection, uint64) {
	perDevice := make(map[string][]servicetrace.Connection)
	var other uint64
	rescanned := false
	devNumbers := m.deviceNumberSnapshot()
	for _, c := range m.table.Connections() {
		name, ok := devNumbers[c.Dev]
		if !ok && !rescanned {
			rescanned = true
			m.loadDeviceNumbers()
			devNumbers = m.deviceNumberSnapshot()
			name, ok = devNumbers[c.Dev]
		}
		if !ok || m.devices[name] == nil {
			other++
			continue
		}
		perDevice[name] = append(perDevice[name], c)
	}
	return perDevice, other
}

// rebuild reconciles the table, groups the live connections into flows per
// device, resolves their remote GIDs (all of them when resolveAll, else only
// the unknown ones) and pushes the resulting targets to each device's
// prober. It reports whether any flow is left unresolved, so the caller can
// schedule a retry.
func (m *ServiceMonitor) rebuild(ctx context.Context, resolveAll bool) (unresolvedLeft bool) {
	m.reconcile()
	perDevice, other := m.connectionsByDevice()
	var services map[uint64]string
	if len(m.serviceMapping) > 0 {
		wanted := make(map[uint64]bool)
		for _, conns := range perDevice {
			for _, c := range conns {
				if c.CgroupID != 0 {
					wanted[c.CgroupID] = true
				}
			}
		}
		services = m.resolveServices("/sys/fs/cgroup", m.serviceMapping, wanted)
	}
	for name, d := range m.devices {
		if m.rebuildDevice(ctx, d, perDevice[name], services, resolveAll) > 0 {
			unresolvedLeft = true
		}
	}

	m.statsMu.Lock()
	m.otherDeviceConns = other
	m.statsMu.Unlock()
	if other > 0 {
		m.logger.Debug().
			Uint64("connections", other).
			Msg("Traced connections on RDMA devices the agent does not probe from; ignored")
	}
	return unresolvedLeft
}

// rebuildDevice turns one device's connections into flows and targets and
// returns the number of flows left unresolved.
func (m *ServiceMonitor) rebuildDevice(ctx context.Context, d *serviceDeviceState, conns []servicetrace.Connection, services map[uint64]string, resolveAll bool) int {
	flows := make(map[serviceFlowKey]int)
	flowServices := make(map[serviceFlowKey]map[string]bool)
	counts := make(map[string]*telemetry.ServiceTracingDevice)
	for _, c := range conns {
		m.checkSourceGID(d, c)
		key := serviceFlowKey{remoteGID: c.RemoteGID, flowLabel: c.EffectiveFlowLabel()}
		flows[key]++
		if len(m.serviceMapping) > 0 {
			label := services[c.CgroupID]
			if label == "" {
				label = probe.UnspecifiedServiceLabel
			}
			if flowServices[key] == nil {
				flowServices[key] = make(map[string]bool)
			}
			flowServices[key][label] = true
			if counts[label] == nil {
				counts[label] = &telemetry.ServiceTracingDevice{RdmaDevice: d.Name, Service: label}
			}
			counts[label].Connections++
		}
	}
	targets, unresolved := m.resolveFlows(ctx, d, flows, resolveAll)
	var targetServices map[*controller_agent.PingTarget][]string
	if len(flowServices) > 0 {
		targetServices = make(map[*controller_agent.PingTarget][]string, len(targets))
	}
	for key, labels := range flowServices {
		entry := d.cache[probe.FormatGID(key.remoteGID)]
		for label := range labels {
			if entry != nil && entry.target != nil {
				counts[label].FlowsProbed++
			} else {
				counts[label].FlowsUnresolved++
			}
		}
	}
	for _, target := range targets {
		if len(flowServices) == 0 {
			break
		}
		gid, _ := probe.ParseGID(target.GetTargetGid())
		for label := range flowServices[serviceFlowKey{remoteGID: gid, flowLabel: target.GetFlowLabel()}] {
			targetServices[target] = append(targetServices[target], label)
		}
		sort.Strings(targetServices[target])
	}
	d.Prober.UpdateServiceTargets(targets, targetServices)

	m.statsMu.Lock()
	d.connections = len(conns)
	d.flowsProbed = len(targets)
	d.flowsUnresolved = unresolved
	d.services = nil
	for _, count := range counts {
		d.services = append(d.services, *count)
	}
	sort.Slice(d.services, func(i, j int) bool { return d.services[i].Service < d.services[j].Service })
	m.statsMu.Unlock()

	m.logger.Info().
		Str("device", d.Name).
		Int("connections", len(conns)).
		Int("flows", len(flows)).
		Int("probed", len(targets)).
		Int("unresolved", unresolved).
		Bool("resolve_all", resolveAll).
		Msg("Rebuilt service tracing targets")
	return unresolved
}

// resolveFlows returns one SERVICE_TRACING target per flow whose remote GID
// the controller resolved, plus the number of flows left unresolved. The
// device's cache keeps earlier answers; GIDs with no answer, with a
// negative answer older than serviceUnresolvedRetry, or marked stale by a
// request to resolve them again are asked again, and every GID is asked when
// resolveAll is set.
func (m *ServiceMonitor) resolveFlows(ctx context.Context, d *serviceDeviceState, flows map[serviceFlowKey]int, resolveAll bool) ([]*controller_agent.PingTarget, int) {
	now := m.nowFn()
	wanted := make(map[string]struct{}, len(flows))
	var ask []string
	for key := range flows {
		gid := probe.FormatGID(key.remoteGID)
		if _, seen := wanted[gid]; seen {
			continue
		}
		wanted[gid] = struct{}{}
		entry := d.cache[gid]
		switch {
		case resolveAll, entry == nil, entry.stale:
			ask = append(ask, gid)
		case entry.target == nil && now.Sub(entry.resolvedAt) >= m.unresolvedRetry:
			ask = append(ask, gid)
		}
	}
	for gid := range d.cache {
		if _, ok := wanted[gid]; !ok {
			delete(d.cache, gid)
		}
	}
	sort.Strings(ask)
	m.resolve(ctx, d, ask, now)

	targets := make([]*controller_agent.PingTarget, 0, len(flows))
	unresolved := 0
	for key := range flows {
		entry := d.cache[probe.FormatGID(key.remoteGID)]
		if entry == nil || entry.target == nil {
			unresolved++
			continue
		}
		t := proto.Clone(entry.target).(*controller_agent.PingTarget)
		// The flow's own label, and only it: the probe must take the flow's
		// path, not an ECMP sample.
		t.FlowLabel = key.flowLabel
		t.FlowLabelSeed = 0
		t.FlowLabelCount = 1
		t.PinglistType = controller_agent.PinglistType_SERVICE_TRACING
		t.Sampled = false
		targets = append(targets, t)
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].GetTargetGid() != targets[j].GetTargetGid() {
			return targets[i].GetTargetGid() < targets[j].GetTargetGid()
		}
		return targets[i].GetFlowLabel() < targets[j].GetFlowLabel()
	})
	return targets, unresolved
}

// resolve asks the controller for gids in batches and records every answer,
// including the absence of one, in the device's cache. A failed batch leaves
// its GIDs as they were, to be asked again on the next rebuild.
func (m *ServiceMonitor) resolve(ctx context.Context, d *serviceDeviceState, gids []string, now time.Time) {
	for len(gids) > 0 {
		n := min(len(gids), serviceResolveBatch)
		batch := gids[:n]
		gids = gids[n:]

		resolved, err := m.resolver.GetTargetRnicInfo(ctx, m.agentID, d.GID, batch)
		if err != nil {
			if status.Code(err) == codes.Unimplemented {
				m.warnUnimplemented(err)
				return
			}
			m.logger.Warn().Err(err).
				Str("device", d.Name).
				Int("gids", len(batch)).
				Msg("Resolving service tracing targets failed; keeping the previous targets")
			return
		}
		byGID := make(map[string]*controller_agent.PingTarget, len(resolved))
		for _, t := range resolved {
			if t != nil {
				byGID[t.GetTargetGid()] = t
			}
		}
		for _, gid := range batch {
			d.cache[gid] = &resolvedTarget{target: byGID[gid], resolvedAt: now}
		}
	}
}

// warnUnimplemented logs once that the controller predates service tracing.
func (m *ServiceMonitor) warnUnimplemented(err error) {
	m.statsMu.Lock()
	warned := m.unimplementedWarned
	m.unimplementedWarned = true
	m.statsMu.Unlock()
	if !warned {
		m.logger.Warn().Err(err).
			Msg("Controller does not implement GetTargetRnicInfo (it predates service tracing); traced flows cannot be probed. Upgrade the controller")
	}
}

// checkSourceGID warns once per device and GID index when a traced flow's
// source GID differs from the agent's probing GID on that device: the probe
// then shares the flow's destination and UDP source port but not its source
// address, so it may hash onto a different path.
func (m *ServiceMonitor) checkSourceGID(d *serviceDeviceState, c servicetrace.Connection) {
	if d.warnedSGID[c.SGIDIndex] {
		return
	}
	d.warnedSGID[c.SGIDIndex] = true
	if c.Port == d.Port && c.SGIDIndex == d.GIDIndex {
		return
	}
	gid, err := servicetrace.PortGID(m.sysfsRoot, d.Name, c.Port, c.SGIDIndex)
	if err != nil {
		m.logger.Debug().Err(err).
			Str("device", d.Name).
			Uint8("port", c.Port).
			Uint8("sgid_index", c.SGIDIndex).
			Msg("Cannot read the source GID of a traced flow")
		return
	}
	ip := probe.GIDToIPv4(gid)
	if ip == d.IPAddr {
		return
	}
	m.logger.Warn().
		Str("device", d.Name).
		Uint8("port", c.Port).
		Uint8("sgid_index", c.SGIDIndex).
		Str("flow_source_ip", ip).
		Uint8("probe_gid_index", d.GIDIndex).
		Str("probe_source_ip", d.IPAddr).
		Str("comm", c.Comm).
		Msg("Traced flows use a different source GID than the agent probes from; " +
			"probes share their destination and UDP source port but not their source address. " +
			"Set gid_index to the index the applications use")
}

// Stats returns the sample for the service tracing metrics.
func (m *ServiceMonitor) Stats() telemetry.ServiceTracingSample {
	counters := m.table.Counters()
	unbound := m.table.UnboundQPs()
	src := m.source.Stats()
	m.statsMu.Lock()
	defer m.statsMu.Unlock()
	s := telemetry.ServiceTracingSample{
		Active:            m.active,
		UnboundQPs:        make(map[string]int, len(m.devices)),
		Creates:           counters.Creates,
		Connects:          counters.Connects,
		Resets:            counters.Resets,
		Destroys:          counters.Destroys,
		ContextCloses:     counters.ContextCloses,
		UnknownQPs:        counters.UnknownQPs,
		RingBufferDropped: src.RingBufferDropped,
		ParseErrors:       src.ParseErrors,
		DecodeErrors:      src.DecodeErrors,
	}
	for name := range m.devices {
		s.UnboundQPs[name] = 0
	}
	for _, qp := range unbound {
		if name := m.devNumbers[qp.Dev]; m.devices[name] != nil {
			s.UnboundQPs[name]++
		}
	}
	names := make([]string, 0, len(m.devices))
	for name := range m.devices {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		d := m.devices[name]
		if len(m.serviceMapping) > 0 {
			s.Devices = append(s.Devices, d.services...)
			continue
		}
		s.Devices = append(s.Devices, telemetry.ServiceTracingDevice{
			RdmaDevice:      name,
			Connections:     d.connections,
			FlowsProbed:     d.flowsProbed,
			FlowsUnresolved: d.flowsUnresolved,
		})
	}
	return s
}
