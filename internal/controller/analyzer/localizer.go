package analyzer

import (
	"context"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Defaults and bounds of the localization settings. The config package
// carries the same defaults (pinned equal by a test there).
const (
	// DefaultLocalizationWindows is the default evidence span, in closed
	// windows. With the agents' default 30 s window it is two minutes: long
	// enough to pool the probes a sub-percent loss needs, short enough that
	// a repaired fault leaves the findings within minutes.
	DefaultLocalizationWindows = 4
	// MaxLocalizationWindows is the longest evidence span: one bit per
	// window records which windows had events.
	MaxLocalizationWindows = 64
	// DefaultLocalizationBaselineLossRatio is the default loss ratio of a
	// healthy path, 1/20 of the default loss SLO.
	DefaultLocalizationBaselineLossRatio = 0.001
	// DefaultLocalizationMinConfidence is the default model score a suspect
	// needs to be reported as localized.
	DefaultLocalizationMinConfidence = 0.95
	// DefaultLocalizationMaxPathsPerWindow is the default cap on the paths
	// kept per window: 200 000 paths cover about 10 000 RNICs that each probe
	// 20 targets.
	DefaultLocalizationMaxPathsPerWindow = 200_000

	// localizationTick is the longest interval at which the localizer checks for newly closed
	// windows. An evaluation runs only when the evidence span changed.
	localizationTick = 5 * time.Second
)

// LocalizationConfig holds the settings of the Phase 2 localizer.
type LocalizationConfig struct {
	// Topology holds the fabric facts above the ToRs. nil states none: the
	// localizer then names RNICs, hosts, ToRs and ToR uplinks, and reports
	// anything broader as not localizable.
	Topology *Topology
	// Windows is the evidence span: the number of most recent closed windows
	// pooled per evaluation. Values outside [1, MaxLocalizationWindows] are
	// replaced by DefaultLocalizationWindows.
	Windows int
	// BaselineLossRatio is the loss ratio of a healthy path. A component is
	// suspected only for loss in excess of it. Values outside (0, 1) are
	// replaced by DefaultLocalizationBaselineLossRatio.
	BaselineLossRatio float64
	// MinConfidence is the relative model score a single suspect needs to
	// be reported as localized; below it the finding lists the candidates.
	// Values outside [0.5, 1) are replaced by
	// DefaultLocalizationMinConfidence.
	MinConfidence float64
	// MaxPathsPerWindow caps the paths kept per window. Values below 1 are
	// replaced by DefaultLocalizationMaxPathsPerWindow.
	MaxPathsPerWindow int
	// VerifySource reports whether the RNIC sourceGID is registered to the
	// agent agentID. When set, the summaries of a report whose source RNIC
	// it does not confirm are left out of the evidence (they still reach
	// the per-path SLO detection). The controller sets it to its record of
	// the registrations it served. nil accepts every reporter; the store
	// then only keeps an RNIC with the agent that first reported it.
	VerifySource func(agentID, sourceGID string) bool
	// TargetQPN returns the expected responder queue at the window start,
	// or zero if the registration cannot establish it.
	TargetQPN func(gid string, startNs uint64) uint32
	// SourcesUnrecorded reports whether the record behind VerifySource is
	// full, so that agents which registered lately are missing from it.
	// While it is, a summary that VerifySource does not confirm is counted
	// as refused for the reason "unrecorded" and not "foreign": its
	// reporter may hold the RNIC. nil means the record is never full.
	SourcesUnrecorded func() bool
}

func (c LocalizationConfig) withDefaults() LocalizationConfig {
	if c.Windows < 1 || c.Windows > MaxLocalizationWindows {
		c.Windows = DefaultLocalizationWindows
	}
	if !(c.BaselineLossRatio > 0 && c.BaselineLossRatio < 1) {
		c.BaselineLossRatio = DefaultLocalizationBaselineLossRatio
	}
	if !(c.MinConfidence >= 0.5 && c.MinConfidence < 1) {
		c.MinConfidence = DefaultLocalizationMinConfidence
	}
	if c.MaxPathsPerWindow < 1 {
		c.MaxPathsPerWindow = DefaultLocalizationMaxPathsPerWindow
	}
	return c
}

// windowVersion identifies the evidence of one window at one evaluation.
type windowVersion struct {
	startNs uint64
	durNs   uint64
	version uint64
}

// localizer is the Phase 2 engine: it keeps the evidence of recent windows,
// runs the tomography whenever the span of closed windows changes, and
// publishes the findings to logs and metrics.
type localizer struct {
	cfg     LocalizationConfig
	metrics *Metrics
	logger  zerolog.Logger
	// now is the clock that decides which windows are closed (time.Now;
	// injectable in tests).
	now func() time.Time

	// mu guards store. An evaluation holds it only while it copies the span
	// out of the store, not while it solves.
	mu    sync.Mutex
	store *evidenceStore

	// evalMu serializes evaluations and guards the fields below it.
	evalMu sync.Mutex
	// lastSpan is the evidence the previous evaluation ran on, and
	// lastRestarts the store's restartVersion at that time.
	lastSpan     []windowVersion
	lastRestarts uint64
	// open holds the findings of the previous evaluation by key, to log a
	// finding when it appears and when it clears.
	open map[string]Finding
	// unlistedTors, droppedPaths and mixedWindows are what the previous
	// evaluation saw of the conditions that weaken the evidence, so that
	// each is logged when it changes and not on every evaluation.
	unlistedTors int
	droppedPaths uint64
	mixedWindows bool
	unanswering  int
	// refusalLogAt and refusalLogged are when logRefusals last warned, and
	// the counters it reported then.
	refusalLogAt  time.Time
	refusalLogged evidenceStats

	// findings is the result of the latest evaluation, read by the metric
	// callbacks.
	findings atomic.Pointer[[]Finding]
}

func newLocalizer(cfg LocalizationConfig, metrics *Metrics) *localizer {
	cfg = cfg.withDefaults()
	l := &localizer{
		cfg:     cfg,
		metrics: metrics,
		logger:  log.With().Str("component", "localizer").Logger(),
		now:     time.Now,
		store:   newEvidenceStore(cfg.Windows, cfg.MaxPathsPerWindow),
		open:    make(map[string]Finding),
	}
	if err := metrics.registerLocalization(l.currentFindings); err != nil {
		l.logger.Warn().Err(err).Msg("Failed to register localization metrics; continuing with log-only findings")
	}
	return l
}

// currentFindings returns the findings of the latest evaluation. The slice
// must not be modified.
func (l *localizer) currentFindings() []Finding {
	if p := l.findings.Load(); p != nil {
		return *p
	}
	return nil
}

// observe folds the cluster-network summaries of one report into the
// evidence store. The lookups in the registrations run before the store's
// lock is taken.
func (l *localizer) observe(ctx context.Context, agentID string, summaries []*controller_agent.PathSummary) {
	nowNs := uint64(l.now().UnixNano())
	sources := l.verifySources(agentID, summaries)
	stale := l.staleTargets(summaries, sources)

	dropped := 0
	l.mu.Lock()
	before := l.store.stats
	for i, s := range summaries {
		switch {
		case s == nil:
		case stale != nil && stale[i]:
			l.store.stats.staleQPN++
		case sources.refuse(s.GetSourceGid()):
			l.store.stats.countRefusedSource(s, sources.unrecorded)
		case l.store.observe(agentID, s, nowNs):
			dropped++
		}
	}
	after := l.store.stats
	l.mu.Unlock()
	l.metrics.recordDroppedPaths(ctx, dropped)
	l.recordRefusals(ctx, before, after)
}

// sourceCheck is the outcome of VerifySource for the source RNICs of one
// report.
type sourceCheck struct {
	// verified holds the answer by source GID; nil accepts every source.
	verified map[string]bool
	// unrecorded: a source was not confirmed while the record of
	// registrations is full, so the reporter's may be missing from it.
	unrecorded bool
}

// refuse reports whether the summaries of the RNIC gid are no evidence.
func (c sourceCheck) refuse(gid string) bool {
	return c.verified != nil && !c.verified[gid]
}

// verifySources asks VerifySource about every source RNIC of a report. An
// agent's summaries name few of them: each is verified once per report.
func (l *localizer) verifySources(agentID string, summaries []*controller_agent.PathSummary) sourceCheck {
	if l.cfg.VerifySource == nil {
		return sourceCheck{}
	}
	verified := make(map[string]bool, 4)
	unconfirmed := false
	for _, s := range summaries {
		if s == nil {
			continue
		}
		src := s.GetSourceGid()
		if _, done := verified[src]; !done {
			verified[src] = l.cfg.VerifySource(agentID, src)
			unconfirmed = unconfirmed || !verified[src]
		}
	}
	return sourceCheck{
		verified:   verified,
		unrecorded: unconfirmed && l.cfg.SourcesUnrecorded != nil && l.cfg.SourcesUnrecorded(),
	}
}

// staleTargets marks, by index, the summaries whose probes went to another
// queue than the one the target has registered. It returns nil when there
// are none.
func (l *localizer) staleTargets(summaries []*controller_agent.PathSummary, sources sourceCheck) []bool {
	if l.cfg.TargetQPN == nil {
		return nil
	}
	var stale []bool
	for i, s := range summaries {
		if s == nil || s.GetPinglistType() == controller_agent.PinglistType_SERVICE_TRACING || sources.refuse(s.GetSourceGid()) {
			continue
		}
		qpn := l.cfg.TargetQPN(s.GetTargetGid(), s.GetWindowStartUnixNs())
		if qpn == 0 || qpn == s.GetTargetQpn() {
			continue
		}
		if stale == nil {
			stale = make([]bool, len(summaries))
		}
		stale[i] = true
	}
	return stale
}

// recordRefusals adds what the store refused between two readings of its
// counters to the metrics.
func (l *localizer) recordRefusals(ctx context.Context, before, after evidenceStats) {
	l.metrics.recordRefused(ctx, RefusedStaleQPN, after.staleQPN-before.staleQPN)
	l.metrics.recordRefused(ctx, RefusedForeign, after.foreign-before.foreign)
	l.metrics.recordRefused(ctx, RefusedUnrecorded, after.unrecorded-before.unrecorded)
	l.metrics.recordRefused(ctx, RefusedImplausible, after.implausible-before.implausible)
	l.metrics.recordRefused(ctx, RefusedOutOfRange, after.outOfRange-before.outOfRange)
	l.metrics.recordRefused(ctx, RefusedUnattributable, after.unattributable-before.unattributable)
}

// responderChanged tells the localizer that the responders of the given
// RNICs changed (see evidenceStore.responderChanged).
func (l *localizer) responderChanged(gids []string, since, at time.Time) {
	if len(gids) == 0 {
		return
	}
	l.mu.Lock()
	l.store.responderChanged(gids, uint64(max(since.UnixNano(), 0)), uint64(max(at.UnixNano(), 0)))
	l.mu.Unlock()
}

// refusalLogInterval is the least time between two warnings about refused
// summaries.
const refusalLogInterval = time.Minute

// logRefusals warns that summaries were refused as evidence since the last
// warning, at most once per refusalLogInterval. It does not depend on an
// evaluation: when every summary is refused (a proxy sends the agents'
// registrations and their reports to different controllers), there is no
// evidence and no evaluation runs, and this line is the only sign in the
// log that fault localization is on and reports nothing.
func (l *localizer) logRefusals() {
	now := l.now()
	l.mu.Lock()
	stats := l.store.stats
	l.mu.Unlock()

	l.evalMu.Lock()
	defer l.evalMu.Unlock()
	last := l.refusalLogged
	if stats.refused() == last.refused() || (!l.refusalLogAt.IsZero() && now.Sub(l.refusalLogAt) < refusalLogInterval) {
		return
	}
	l.refusalLogAt, l.refusalLogged = now, stats
	accepted := stats.accepted - last.accepted
	ev := l.logger.Warn().
		Uint64("foreign", stats.foreign-last.foreign).
		Uint64("stale_qpn", stats.staleQPN-last.staleQPN).
		Uint64("unrecorded", stats.unrecorded-last.unrecorded).
		Uint64("implausible", stats.implausible-last.implausible).
		Uint64("out_of_range", stats.outOfRange-last.outOfRange).
		Uint64("unattributable", stats.unattributable-last.unattributable).
		Uint64("accepted", accepted)
	if accepted == 0 {
		ev.Msg("Every path summary since the last report of this kind was refused as localization evidence: fault localization has no evidence and reports nothing. foreign: the source RNIC is not registered to the reporting agent with this controller process (after a controller restart until the agents register again, or for good when a proxy sends registrations and reports to different controllers), or another agent reports it; unrecorded: the same while the controller's record of registrations is full, so the reporter may be an agent that could not be recorded; implausible: more probes than the window has milliseconds; out_of_range: a window that is too old, in the future or not aligned to its length; unattributable: no GID or ToR; stale_qpn: target queue mismatch")
		return
	}
	ev.Msg("Path summaries were refused as localization evidence (foreign: the source RNIC is not registered to the reporting agent with this controller process, or another agent reports it; unrecorded: the same while the controller's record of registrations is full, so the reporter may be an agent that could not be recorded; implausible: more probes than the window has milliseconds; out_of_range: a window that is too old, in the future or not aligned to its length; unattributable: no GID or ToR; stale_qpn: target queue mismatch)")
}

// run evaluates on every tick until ctx is cancelled.
func (l *localizer) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.evaluateRecovering(ctx)
			l.logRefusals()
			l.mu.Lock()
			d := time.Duration(l.store.windowNs)
			l.mu.Unlock()
			ticker.Reset(max(time.Second, min(d, localizationTick)))
		case <-ctx.Done():
			return
		}
	}
}

// evaluateRecovering runs one evaluation and survives a panic in it. Fault
// localization is an optional reading of the evidence: a defect in the
// inference must not stop the controller, which also registers agents and
// hands out pinglists. The findings are withdrawn, because the evaluation
// that would have replaced them did not finish, and the span that failed is
// not evaluated again (evaluate has already recorded it).
func (l *localizer) evaluateRecovering(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			var none []Finding
			l.findings.Store(&none)
			l.logger.Error().
				Interface("panic", r).
				Bytes("stack", debug.Stack()).
				Msg("Fault localization failed on this evidence span; its findings are withdrawn until the next span")
		}
	}()
	l.evaluate(ctx)
}

// evaluate runs the tomography on the current evidence span, unless the
// span is the one the previous evaluation ran on. It reports whether it ran.
func (l *localizer) evaluate(ctx context.Context) bool {
	l.evalMu.Lock()
	defer l.evalMu.Unlock()

	started := time.Now()
	nowNs := uint64(l.now().UnixNano())

	l.mu.Lock()
	l.store.prune(nowNs)
	windows, otherPaths := l.store.span(nowNs)
	versions := make([]windowVersion, len(windows))
	for i, w := range windows {
		versions[i] = windowVersion{startNs: w.startNs, durNs: w.durNs, version: w.version}
	}
	if sameSpan(versions, l.lastSpan) && l.store.restartVersion == l.lastRestarts {
		l.mu.Unlock()
		return false
	}
	l.lastRestarts = l.store.restartVersion
	// Only the copy is made under the lock that Ingest takes; pooling the
	// windows and solving are not.
	snapshots := make([]*windowSnapshot, len(windows))
	for i, w := range windows {
		snapshots[i] = w.snapshot(l.store.agents, l.store.restarts)
	}
	stats := l.store.stats
	l.mu.Unlock()
	l.lastSpan = versions
	sp := buildSpan(snapshots, l.cfg.Topology)

	findings := localize(sp,
		solverParams{baseline: l.cfg.BaselineLossRatio, minConfidence: l.cfg.MinConfidence, spanWindows: l.cfg.Windows},
	)
	l.findings.Store(&findings)
	l.metrics.recordLocalizationRun(ctx)
	l.logTransitions(findings)
	l.logWeakEvidence(sp, stats, otherPaths)

	l.logger.Debug().
		Int("windows", sp.windows).
		Int("paths", len(sp.paths)).
		Int("rnics", len(sp.rnics)).
		Int("tors", len(sp.tors)).
		Int("findings", len(findings)).
		Uint64("unattributable_summaries", stats.unattributable).
		Uint64("out_of_range_summaries", stats.outOfRange).
		Uint64("implausible_summaries", stats.implausible).
		Uint64("foreign_summaries", stats.foreign).
		Uint64("dropped_paths", stats.dropped).
		Int("other_window_length_paths", otherPaths).
		Int("restarted_responder_paths", sp.restartedPaths).
		Int("unanswering_rnics", sp.unanswering).
		Dur("duration", time.Since(started)).
		Msg("Localization evaluated")
	return true
}

// maxUnlistedTorsLogged bounds the ToR IDs one warning lists.
const maxUnlistedTorsLogged = 8

// logWeakEvidence warns about the conditions under which findings are
// coarser than they could be: ToRs that report but that the topology file
// does not state facts for (a typo in the file, or a new rack), paths that
// were dropped because a window reached its cap, and agents that report
// windows of another length than most. Each is logged when it changes.
func (l *localizer) logWeakEvidence(sp *span, stats evidenceStats, otherPaths int) {
	if mixed := otherPaths > 0; mixed != l.mixedWindows {
		l.mixedWindows = mixed
		if mixed {
			l.logger.Warn().
				Int("paths", otherPaths).
				Msg("Agents report windows of different lengths; only the windows of the most common length are used for fault localization (set the same analysis_window_sec on all agents)")
		}
	}
	if l.cfg.Topology != nil {
		var unlisted []string
		for i := range sp.tors {
			if !sp.tors[i].known() {
				unlisted = append(unlisted, sp.tors[i].name)
			}
		}
		if len(unlisted) != l.unlistedTors {
			l.unlistedTors = len(unlisted)
			if len(unlisted) > 0 {
				sort.Strings(unlisted)
				l.logger.Warn().
					Strs("tors", unlisted[:min(len(unlisted), maxUnlistedTorsLogged)]).
					Int("tor_count", len(unlisted)).
					Msg("ToRs report paths but have no rail or spine group in the topology file; faults above them are not localizable")
			}
		}
	}
	if stats.dropped != l.droppedPaths {
		l.logger.Warn().
			Uint64("dropped_paths", stats.dropped-l.droppedPaths).
			Int("max_paths_per_window", l.cfg.MaxPathsPerWindow).
			Msg("Path summaries were left out of the localization evidence: a window reached analyzer_localization_max_paths_per_window or its memory budget, or one agent reported more paths than its share of a window")
		l.droppedPaths = stats.dropped
	}
	if sp.unanswering != l.unanswering {
		l.unanswering = sp.unanswering
		l.logger.Info().
			Int("rnics", sp.unanswering).
			Msg("Probes to these RNICs are lost while their own probes are delivered: their agents restarted or their responders do not answer. The paths to them are left out of fault localization")
	}
}

func sameSpan(a, b []windowVersion) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// logTransitions logs each finding once when it appears and once when it
// clears. A finding is identified by its signal, state and candidate set, so
// a change of the candidates clears one finding and opens another.
func (l *localizer) logTransitions(findings []Finding) {
	current := make(map[string]Finding, len(findings))
	for _, f := range findings {
		key := f.key()
		current[key] = f
		if old, known := l.open[key]; !known {
			logFindingFields(l.logger.Warn(), f).Msg("Fault localization finding")
		} else if silenceChanged(old, f) {
			logFindingFields(l.logger.Warn(), f).Msg("Fault localization responder status changed")
		}
	}
	cleared := make([]string, 0, len(l.open))
	for key := range l.open {
		if _, still := current[key]; !still {
			cleared = append(cleared, key)
		}
	}
	sort.Strings(cleared)
	for _, key := range cleared {
		logFindingFields(l.logger.Info(), l.open[key]).Msg("Fault localization finding cleared")
	}
	l.open = current
}

// Candidate order can change with confidence. Match by component.
func silenceChanged(old, current Finding) bool {
	for _, a := range old.Suspects {
		for _, b := range current.Suspects {
			if a.Component.Silent != b.Component.Silent && a.Component.identity() == b.Component.identity() {
				return true
			}
		}
	}
	return false
}

// logFindingFields adds a finding to a log event. This is where the
// identities that never reach a metric go: the GID of a suspected RNIC and
// the agent of a suspected RNIC or host.
func logFindingFields(ev *zerolog.Event, f Finding) *zerolog.Event {
	top := f.Suspects[0]
	ev = ev.
		Str("kind", f.Signal).
		Str("state", f.State)
	ev = logComponentFields(ev, top.Component).
		Float64("confidence", top.Confidence).
		Float64("excess_ratio", top.ExcessRatio).
		Float64("evidence_nats", top.EvidenceNats).
		Int("paths", top.Paths).
		Int("failed_paths", top.FailedPaths).
		Uint64("trials", top.Trials).
		Uint64("events", top.Events).
		Int("windows", top.Windows)
	if len(f.Suspects) > 1 {
		candidates := zerolog.Arr()
		for _, s := range f.Suspects {
			candidates = candidates.Dict(logComponentFields(zerolog.Dict(), s.Component).
				Float64("confidence", s.Confidence).
				Float64("excess_ratio", s.ExcessRatio))
		}
		ev = ev.Array("candidates", candidates).Bool("candidates_truncated", f.Truncated)
	}
	if f.MemberCount > 0 {
		ev = ev.Strs("members", f.Members).Int("member_count", f.MemberCount)
	}
	return ev
}

func logComponentFields(ev *zerolog.Event, c Component) *zerolog.Event {
	ev = ev.Str("component", c.Kind)
	if c.Kind == ComponentHost || c.Kind == ComponentRNIC {
		ev = ev.Bool("silent", c.Silent)
	}
	for _, f := range []struct{ key, value string }{
		{"tor", c.Tor},
		{"spine_group", c.SpineGroup},
		{"rail", c.Rail},
		{"gid", c.GID},
		{"agent_id", c.AgentID},
	} {
		if f.value != "" {
			ev = ev.Str(f.key, f.value)
		}
	}
	return ev
}

// buildSpan pools the evidence of the span's windows per path and joins it
// with the topology facts and the known agents. Indexes are local to the
// span: a window's RNIC table is translated once, so strings are compared
// per RNIC, not per path. Paths keep the order in which they were first
// reported, so the result does not depend on map iteration.
func buildSpan(windows []*windowSnapshot, topo *Topology) *span {
	// A path keeps one bit per window (spanPath.lossMask): a span never
	// holds more windows than that, whatever the caller passes.
	if len(windows) > MaxLocalizationWindows {
		windows = windows[len(windows)-MaxLocalizationWindows:]
	}
	most := 0
	for _, w := range windows {
		most = max(most, len(w.pathKeys))
	}
	b := &spanBuilder{
		sp: &span{
			windows:    len(windows),
			lossEvents: make([][]spanEvent, len(windows)),
			paths:      make([]spanPath, 0, most),
		},
		topo:     topo,
		rnicIdx:  make(map[string]int32),
		torIdx:   make(map[string]int32),
		groupIdx: make(map[string]int32),
		railIdx:  make(map[string]int32),
		pathIdx:  make(map[pathKey]int32, most),
	}
	// Resolve membership before pooling. A move in either direction
	// invalidates earlier paths, including A -> B -> A round trips.
	for wi, w := range windows {
		b.addRNICs(wi, w)
	}
	for wi, w := range windows {
		b.poolPaths(wi, w)
	}
	b.addHosts()
	return b.sp
}

// spanBuilder is the state of one buildSpan: the span and the indexes of
// its entries by name.
type spanBuilder struct {
	sp   *span
	topo *Topology

	rnicIdx, torIdx, groupIdx, railIdx map[string]int32
	pathIdx                            map[pathKey]int32

	// local is the scratch of poolPaths: the span's index of each RNIC of
	// the window.
	local []int32
}

// intern returns the index of name in names, which it appends to when idx
// does not know the name yet; added reports that.
func intern(idx map[string]int32, names *[]string, name string) (i int32, added bool) {
	if i, ok := idx[name]; ok {
		return i, false
	}
	i = int32(len(*names))
	*names = append(*names, name)
	idx[name] = i
	return i, true
}

// rail returns the index of a rail, -1 when it is not stated.
func (b *spanBuilder) rail(name string) int32 {
	if name == "" {
		return -1
	}
	idx, _ := intern(b.railIdx, &b.sp.rails, name)
	return idx
}

// group returns the index of a spine group on the given rail, -1 when it is
// not stated.
func (b *spanBuilder) group(name string, rail int32) int32 {
	if name == "" {
		return -1
	}
	idx, added := intern(b.groupIdx, &b.sp.groups, name)
	if added {
		b.sp.groupRail = append(b.sp.groupRail, rail)
	}
	return idx
}

// tor returns the index of a ToR, with its topology facts.
func (b *spanBuilder) tor(name string) int32 {
	if idx, ok := b.torIdx[name]; ok {
		return idx
	}
	facts, _ := b.topo.Lookup(name)
	rail := b.rail(facts.Rail)
	idx := int32(len(b.sp.tors))
	b.sp.tors = append(b.sp.tors, spanTor{name: name, group: b.group(facts.SpineGroup, rail), rail: rail})
	b.torIdx[name] = idx
	return idx
}

// addRNICs adds the RNICs of window wi, and records from which window on
// each RNIC has been under its latest ToR.
func (b *spanBuilder) addRNICs(wi int, w *windowSnapshot) {
	sp := b.sp
	for _, r := range w.rnics {
		tor := b.tor(r.tor)
		idx, ok := b.rnicIdx[r.gid]
		if !ok {
			idx = int32(len(sp.rnics))
			sp.rnics = append(sp.rnics, spanRNIC{gid: r.gid, agent: r.agent, tor: tor, host: -1})
			b.rnicIdx[r.gid] = idx
		}
		rnic := &sp.rnics[idx]
		if rnic.tor != tor {
			rnic.tor, rnic.torSince = tor, wi
		}
		if r.agent != "" {
			rnic.agent = r.agent
		}
		if r.torConflict {
			rnic.torSince = wi + 1
		}
	}
}

// poolPaths adds the evidence of window wi to the span's paths.
func (b *spanBuilder) poolPaths(wi int, w *windowSnapshot) {
	sp := b.sp
	b.local = b.local[:0]
	for _, r := range w.rnics {
		b.local = append(b.local, b.rnicIdx[r.gid])
	}
	for i, key := range w.pathKeys {
		// The probes to an RNIC whose responder changed around this
		// window are lost for that reason, whatever the network does.
		if w.rnics[key.dst].restarted {
			sp.restartedPaths++
			continue
		}
		ev := &w.pathEv[i]
		src, dst := b.local[key.src], b.local[key.dst]
		if wi < sp.rnics[src].torSince || wi < sp.rnics[dst].torSince {
			continue
		}
		idx := b.path(src, dst)
		p := &sp.paths[idx]
		if ev.probes > 0 {
			sp.rnics[src].reports = true
		}
		p.probes = saturatingAdd(p.probes, ev.probes)
		p.failed = saturatingAdd(p.failed, ev.failed)
		if ev.failed > 0 {
			p.lossMask |= 1 << uint(wi)
			sp.lossEvents[wi] = append(sp.lossEvents[wi], spanEvent{path: idx, count: ev.failed})
		}
	}
}

// path returns the index of the path between two RNICs of the span.
func (b *spanBuilder) path(src, dst int32) int32 {
	key := pathKey{src: uint32(src), dst: uint32(dst)}
	idx, ok := b.pathIdx[key]
	if !ok {
		idx = int32(len(b.sp.paths))
		b.sp.paths = append(b.sp.paths, spanPath{src: src, dst: dst})
		b.pathIdx[key] = idx
	}
	return idx
}

// addHosts adds a host component for each agent with at least two RNICs:
// with one, the host and the RNIC have the same paths.
func (b *spanBuilder) addHosts() {
	sp := b.sp
	perAgent := make(map[string]int32)
	for i := range sp.rnics {
		if agent := sp.rnics[i].agent; agent != "" {
			perAgent[agent]++
		}
	}
	hostIdx := make(map[string]int32)
	for i := range sp.rnics {
		// No agent is counted under "".
		if agent := sp.rnics[i].agent; perAgent[agent] >= 2 {
			sp.rnics[i].host, _ = intern(hostIdx, &sp.hosts, agent)
		}
	}
}
