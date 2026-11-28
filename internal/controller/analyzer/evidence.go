package analyzer

import (
	"math"
	"sort"

	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// The localizer keeps its own evidence instead of reading the Phase 1 window
// ring: the ring retains whole PathSummary messages under a per-window cap
// sized for SLO detection, while localization needs every path of a window
// and only four numbers of each. The stores are independent, so enabling
// localization changes nothing in Phase 1.

const (
	// closeMarginNs is added to a window's own length to get the grace
	// period after which the window is closed. An agent collects a window on
	// a ticker of one window length that is not aligned to the window
	// boundary, so a window reaches the controller up to one window length
	// after it ends; the margin covers the RPC.
	closeMarginNs = uint64(10_000_000_000)

	// extraRetainedWindows is how many windows the store keeps beyond the
	// evidence span: those still open or waiting for their grace period, and
	// one of slack for clock skew between agents.
	extraRetainedWindows = 6

	// agentTTLNs is how long the store remembers which agent reported an
	// RNIC. It outlives the evidence span on purpose: a host that went down
	// stops reporting, and its RNICs must still be grouped into one host
	// component while other agents keep probing them (until the registry
	// drops them from pinglists, after active_threshold_sec).
	agentTTLNs = uint64(15 * 60 * 1_000_000_000)

	// maxKnownAgentsRNICs bounds the RNIC-to-agent table against a flood of
	// distinct source GIDs.
	maxKnownAgentsRNICs = 1 << 18

	// maxAgentIDLen bounds the agent ID the store keeps per RNIC and per
	// window. It is the limit the controller puts on every free-form field
	// of a registration; a longer ID comes from no registered agent.
	maxAgentIDLen = 255

	// maxPathsPerAgent and maxAgentWindowShare bound the paths one agent
	// may hold in one window: the smaller of maxPathsPerAgent and the share
	// of the window's cap. An agent reports a path per RNIC and target, a
	// few hundred per RNIC, so the bound is far above what an agent sends.
	// It keeps one reporter (a defective agent, or one client) from filling
	// a window before the other agents report.
	maxPathsPerAgent    = 8192
	maxAgentWindowShare = 4

	// The memory a window is accounted for (see windowEvidence.bytes): per
	// path, RNIC, ToR and agent, the fixed part of what the window keeps of
	// it; the strings are added by their length. A window's budget is
	// windowBytesPerPath per path of the cap plus windowBytesFloor, which
	// keeps the budget out of the way of small windows. A fabric with four
	// or more paths per RNIC stays within it up to the path cap.
	pathBytes          = 64
	rnicBytes          = 96
	torBytes           = 72
	agentBytes         = 64
	windowBytesPerPath = 100
	windowBytesFloor   = 1 << 20

	// staleAfterRestartNs is how long after an agent registered a new
	// responder queue pair the probes to its RNIC can still be reported as
	// lost for that reason alone. The agents that probe it send to the old
	// queue pair until they refresh their pinglist: after three timeouts in
	// a row (the ACK timeout of 30 s and a sweep every 10 s) and at most
	// once per 30 s, so up to about 70 s; the last of those probes is
	// reported 40 s later. 150 s leaves room for clocks that differ.
	staleAfterRestartNs = uint64(150 * 1_000_000_000)
)

// pathKey identifies a path within one window by the indexes of its source
// and target RNICs in that window's RNIC table.
type pathKey struct {
	src, dst uint32
}

// pathEvidence is what the localizer keeps of one path in one window.
type pathEvidence struct {
	probes uint32 // probe_total: every probe is one loss trial
	failed uint32 // probe_failed
	// rttProbes: probe_success, the probes whose RTT the window's p99 is
	// taken from. Each is one RTT trial. rttBad: that p99 exceeded the
	// cluster RTT threshold, which is one RTT event.
	rttProbes uint32
	rttBad    bool
}

// windowRNIC is one RNIC seen in a window, as a path's source or target.
type windowRNIC struct {
	gid string
	tor uint32 // index into windowEvidence.tors
	// torFromSource records that tor was stated by the RNIC's own agent (the
	// RNIC was a path's source). It then wins over the ToR a prober copied
	// from its pinglist, which can lag a re-registration.
	torFromSource bool
}

// windowEvidence holds the evidence of one aggregation window. GIDs and ToR
// IDs are interned per window, so a window's memory is released as a whole
// when it is evicted and no table grows with RNIC churn.
type windowEvidence struct {
	startNs uint64
	durNs   uint64

	rnics   []windowRNIC
	rnicIdx map[string]uint32
	tors    []string
	torIdx  map[string]uint32
	// The paths in the order they were first reported: pathIdx maps a path
	// to its position in pathKeys and pathEv. Slices, so that an evaluation
	// copies a window in one move and reads it in a stable order.
	pathIdx  map[pathKey]uint32
	pathKeys []pathKey
	pathEv   []pathEvidence
	// agentPaths counts the paths each agent holds in the window.
	agentPaths map[string]uint32
	// bytes is the memory the window is accounted for: pathBytes per path,
	// rnicBytes, torBytes and agentBytes plus the length of the string per
	// RNIC, ToR and agent. The store adds nothing to a window that would
	// take it over its budget, so that long strings and a distinct RNIC per
	// path cannot make a window several times larger than a real one.
	bytes uint64

	// version changes whenever the window's evidence changes, so an
	// evaluation can tell whether anything arrived since the previous one.
	version uint64
}

// snapshotRNIC is one RNIC of a window snapshot.
type snapshotRNIC struct {
	gid   string
	tor   string
	agent string // agent that reported the RNIC, "" when unknown
	// restarted: the RNIC's responder changed in or shortly before this
	// window (see evidenceStore.responderChanged). The probes sent to it in
	// this window are not evidence.
	restarted bool
}

// restartSpan is the time during which the probes to an RNIC can be lost
// because its responder changed: from the agent's last registration with
// the old responder to staleAfterRestartNs after its registration with the
// new one.
type restartSpan struct {
	fromNs, untilNs uint64
}

// canonicalGID returns one spelling for all spellings of a GID, so that the
// GID of a registration finds the GID of a path summary. A string that is
// no GID is returned as it is.
func canonicalGID(gid string) string {
	if parsed, err := probe.ParseGID(gid); err == nil {
		return probe.FormatGID(parsed)
	}
	return gid
}

// windowSnapshot is a copy of a window's evidence that an evaluation reads
// without holding the store's lock.
type windowSnapshot struct {
	rnics    []snapshotRNIC
	pathKeys []pathKey
	pathEv   []pathEvidence
}

// snapshot copies the window. agents names the agent of each RNIC;
// restarts marks the RNICs whose responder changed around this window.
func (w *windowEvidence) snapshot(agents map[string]agentRecord, restarts map[string]restartSpan) *windowSnapshot {
	snap := &windowSnapshot{
		rnics:    make([]snapshotRNIC, len(w.rnics)),
		pathKeys: append([]pathKey(nil), w.pathKeys...),
		pathEv:   append([]pathEvidence(nil), w.pathEv...),
	}
	for i, r := range w.rnics {
		snap.rnics[i] = snapshotRNIC{gid: r.gid, tor: w.tors[r.tor], agent: agents[r.gid].agentID}
		if len(restarts) == 0 {
			continue
		}
		if span, ok := restarts[canonicalGID(r.gid)]; ok && span.fromNs < w.endNs() && w.startNs < span.untilNs {
			snap.rnics[i].restarted = true
		}
	}
	return snap
}

func (w *windowEvidence) endNs() uint64 { return w.startNs + w.durNs }

// closedAt reports whether the window is closed at nowNs: its end plus the
// grace period has passed, so the agents' reports for it have arrived.
func (w *windowEvidence) closedAt(nowNs uint64) bool {
	return w.endNs()+w.durNs+closeMarginNs <= nowNs
}

// hasPath reports whether the window already holds the path src -> dst.
func (w *windowEvidence) hasPath(src, dst string) bool {
	srcIdx, ok := w.rnicIdx[src]
	if !ok {
		return false
	}
	dstIdx, ok := w.rnicIdx[dst]
	if !ok {
		return false
	}
	_, ok = w.pathIdx[pathKey{src: srcIdx, dst: dstIdx}]
	return ok
}

// newBytes returns what the window would be accounted for in addition, if
// the new path src -> dst of the agent were added to it.
func (w *windowEvidence) newBytes(agentID, src, srcTor, dst, dstTor string) uint64 {
	need := uint64(pathBytes)
	if _, ok := w.rnicIdx[src]; !ok {
		need += rnicBytes + uint64(len(src))
	}
	if _, ok := w.rnicIdx[dst]; !ok {
		need += rnicBytes + uint64(len(dst))
	}
	if _, ok := w.torIdx[srcTor]; !ok {
		need += torBytes + uint64(len(srcTor))
	}
	if _, ok := w.torIdx[dstTor]; !ok && dstTor != srcTor {
		need += torBytes + uint64(len(dstTor))
	}
	if _, ok := w.agentPaths[agentID]; !ok {
		need += agentBytes + uint64(len(agentID))
	}
	return need
}

// path returns the evidence of the path key, adding the path when it is
// new.
func (w *windowEvidence) path(key pathKey) *pathEvidence {
	idx, ok := w.pathIdx[key]
	if !ok {
		idx = uint32(len(w.pathKeys))
		w.pathIdx[key] = idx
		w.pathKeys = append(w.pathKeys, key)
		w.pathEv = append(w.pathEv, pathEvidence{})
	}
	return &w.pathEv[idx]
}

func (w *windowEvidence) internTor(tor string) uint32 {
	if idx, ok := w.torIdx[tor]; ok {
		return idx
	}
	idx := uint32(len(w.tors))
	w.tors = append(w.tors, tor)
	w.torIdx[tor] = idx
	return idx
}

func (w *windowEvidence) internRNIC(gid, tor string, isSource bool) uint32 {
	torID := w.internTor(tor)
	idx, ok := w.rnicIdx[gid]
	if !ok {
		idx = uint32(len(w.rnics))
		w.rnics = append(w.rnics, windowRNIC{gid: gid, tor: torID, torFromSource: isSource})
		w.rnicIdx[gid] = idx
		return idx
	}
	if r := &w.rnics[idx]; isSource || !r.torFromSource {
		r.tor = torID
		r.torFromSource = r.torFromSource || isSource
	}
	return idx
}

// agentRecord remembers the agent that reports an RNIC as a source, and
// when it last did. The RNIC stays with that agent until the record expires
// (agentTTLNs after its last report): a summary in which another agent
// names the RNIC as its source is refused.
type agentRecord struct {
	agentID    string
	lastSeenNs uint64
}

// evidenceStats counts what the store did not keep, for the evaluation log.
type evidenceStats struct {
	// unattributable: summaries without a GID or with an unspecified ToR on
	// either end. They cannot be attributed to a component.
	unattributable uint64
	// outOfRange: summaries of a window too old to enter an evidence span,
	// too far in the future, without a duration, or that does not start on
	// a multiple of its length.
	outOfRange uint64
	// implausible: summaries with more probes than the window has
	// milliseconds. An agent sends at most one probe per millisecond to a
	// target (probe_interval_ms is at least 1).
	implausible uint64
	// foreign: summaries whose source RNIC another agent reports, or whose
	// reporter the controller could not match with the RNIC's registration
	// (LocalizationConfig.VerifySource).
	foreign uint64
	// unrecorded: summaries that would count as foreign, refused while the
	// controller's record of registrations was full: the reporter may be
	// an agent whose registration could not be recorded
	// (LocalizationConfig.SourcesUnrecorded).
	unrecorded uint64
	// dropped: paths not kept because a window reached maxPathsPerWindow or
	// its memory budget, or the reporting agent its share of the window.
	dropped uint64
	// accepted: summaries that became evidence.
	accepted uint64
}

// refused is the number of summaries refused as evidence.
func (s evidenceStats) refused() uint64 {
	return s.unattributable + s.outOfRange + s.implausible + s.foreign + s.unrecorded
}

// evidenceStore keeps the per-window path evidence of the most recent
// windows. It is not safe for concurrent use: the localizer guards it.
type evidenceStore struct {
	spanWindows       int
	maxPathsPerWindow int
	maxPathsPerAgent  int
	maxWindowBytes    uint64
	rttThresholdNs    uint64

	// windows is ascending by startNs, then by durNs: windows of different
	// lengths that start together are kept apart.
	windows []*windowEvidence
	// windowNs is the window length the evidence span is built from: the
	// one that holds the most paths among the retained windows (0 before
	// the first window). Agents are meant to share one analysis_window_sec.
	// When they do not (a misconfigured agent, a rollout of a new value),
	// windows of another length are not pooled with the others, and they
	// are the first to go when the store is full, so that a minority cannot
	// push the majority's evidence out.
	windowNs uint64
	agents   map[string]agentRecord
	stats    evidenceStats

	// restarts holds, by canonical GID, the RNICs whose responder changed
	// recently. restartVersion changes with it, so that an evaluation runs
	// again on the same windows.
	restarts       map[string]restartSpan
	restartVersion uint64
}

// responderChanged notes that the responders of the given RNICs changed:
// their agent registered a new queue pair at atNs, and had last registered
// the old one at sinceNs. The probes sent to them in the windows between
// sinceNs and staleAfterRestartNs after atNs are left out of the evidence:
// they are lost because the probers send to a queue pair that is gone, not
// because of the network.
func (s *evidenceStore) responderChanged(gids []string, sinceNs, atNs uint64) {
	span := restartSpan{fromNs: sinceNs, untilNs: atNs + staleAfterRestartNs}
	for _, gid := range gids {
		key := canonicalGID(gid)
		entry := span
		old, known := s.restarts[key]
		switch {
		case known && old.untilNs >= entry.fromNs:
			// A second change before the first has worn off.
			entry.fromNs = min(old.fromNs, entry.fromNs)
			entry.untilNs = max(old.untilNs, entry.untilNs)
		case !known && len(s.restarts) >= maxKnownAgentsRNICs:
			continue
		}
		s.restarts[key] = entry
	}
	s.restartVersion++
}

func newEvidenceStore(spanWindows, maxPathsPerWindow int, rttThresholdNs uint64) *evidenceStore {
	return &evidenceStore{
		spanWindows:       spanWindows,
		maxPathsPerWindow: maxPathsPerWindow,
		maxPathsPerAgent:  max(1, min(maxPathsPerAgent, maxPathsPerWindow/maxAgentWindowShare)),
		maxWindowBytes:    uint64(maxPathsPerWindow)*windowBytesPerPath + windowBytesFloor,
		rttThresholdNs:    rttThresholdNs,
		agents:            make(map[string]agentRecord),
		restarts:          make(map[string]restartSpan),
	}
}

// observe folds one cluster-network path summary into the evidence of its
// window. Summaries of traced service flows are left out: they are sampled
// along application flows, not by the controller's pinglists, and the paper
// evaluates them per path. It returns true when the summary would have added
// a path to a window that is already at its cap.
func (s *evidenceStore) observe(agentID string, sum *controller_agent.PathSummary, nowNs uint64) (droppedAtCap bool) {
	if sum.GetPinglistType() == controller_agent.PinglistType_SERVICE_TRACING {
		return false
	}
	src, dst := sum.GetSourceGid(), sum.GetTargetGid()
	srcTor := probe.TorMetricLabel(sum.GetSourceTorId())
	dstTor := probe.TorMetricLabel(sum.GetTargetTorId())
	if src == "" || dst == "" || src == dst || len(agentID) > maxAgentIDLen ||
		srcTor == probe.UnspecifiedTorLabel || dstTor == probe.UnspecifiedTorLabel {
		s.stats.unattributable++
		return false
	}
	if sum.GetProbeTotal() == 0 {
		return false
	}

	startNs := sum.GetWindowStartUnixNs()
	durNs := uint64(sum.GetWindowDurationMs()) * 1_000_000
	if !s.inRange(startNs, durNs, nowNs) {
		s.stats.outOfRange++
		return false
	}
	if sum.GetProbeTotal() > sum.GetWindowDurationMs() {
		s.stats.implausible++
		return false
	}
	// An RNIC's paths are stated by one agent. Without this, any reporter
	// could add probes and losses to the paths of another agent's RNIC.
	if rec, known := s.agents[src]; known && rec.agentID != agentID && rec.lastSeenNs+agentTTLNs >= nowNs {
		s.stats.foreign++
		return false
	}

	w := s.window(startNs, durNs)
	if w == nil {
		s.stats.outOfRange++
		return false
	}
	// The caps are checked before anything is interned, so a window at a
	// cap grows no further, whatever the summaries it refuses hold.
	if !w.hasPath(src, dst) {
		if len(w.pathKeys) >= s.maxPathsPerWindow ||
			int(w.agentPaths[agentID]) >= s.maxPathsPerAgent ||
			w.bytes+w.newBytes(agentID, src, srcTor, dst, dstTor) > s.maxWindowBytes {
			s.stats.dropped++
			return true
		}
		w.bytes += w.newBytes(agentID, src, srcTor, dst, dstTor)
		w.agentPaths[agentID]++
	}
	ev := w.path(pathKey{
		src: w.internRNIC(src, srcTor, true),
		dst: w.internRNIC(dst, dstTor, false),
	})

	failed := min(sum.GetProbeFailed(), sum.GetProbeTotal())
	ev.probes = saturatingAdd(ev.probes, sum.GetProbeTotal())
	ev.failed = saturatingAdd(ev.failed, failed)
	if success := min(sum.GetProbeSuccess(), sum.GetProbeTotal()); success > 0 {
		ev.rttProbes = saturatingAdd(ev.rttProbes, success)
		if s.rttThresholdNs > 0 && sum.GetNetworkRttP99Ns() > s.rttThresholdNs {
			ev.rttBad = true
		}
	}
	w.version++
	s.stats.accepted++

	if agentID != "" {
		if _, known := s.agents[src]; known || len(s.agents) < maxKnownAgentsRNICs {
			s.agents[src] = agentRecord{agentID: agentID, lastSeenNs: nowNs}
		}
	}
	return false
}

// inRange reports whether a window can still enter an evidence span: it has
// a duration, starts on a multiple of it, does not start more than one
// window ahead of the controller's clock, and is not older than the span
// plus the retained slack.
//
// Agents align their windows to multiples of the window length
// (probe.PathAggregator), so all agents share the same windows. A window
// that starts elsewhere comes from no agent. Accepting it would let a few
// summaries open windows between the agents' own: they would take the
// places of the agents' windows in the store and put more windows into one
// span than the span is configured to hold.
func (s *evidenceStore) inRange(startNs, durNs, nowNs uint64) bool {
	if durNs == 0 || startNs%durNs != 0 || startNs > math.MaxUint64-2*durNs-closeMarginNs {
		return false
	}
	if startNs > nowNs+durNs {
		return false
	}
	horizon := uint64(s.spanWindows+extraRetainedWindows) * durNs
	return startNs+durNs+horizon >= nowNs
}

// window returns the evidence of the window that starts at startNs and
// lasts durNs, creating it when needed. The number of retained windows is
// capped. When the cap is reached, the oldest window of a length other than
// windowNs is evicted, or else the oldest window; nil is returned for a new
// window that would itself be the one to evict.
func (s *evidenceStore) window(startNs, durNs uint64) *windowEvidence {
	before := func(w *windowEvidence) bool {
		return w.startNs < startNs || (w.startNs == startNs && w.durNs < durNs)
	}
	idx := sort.Search(len(s.windows), func(i int) bool { return !before(s.windows[i]) })
	if idx < len(s.windows) && s.windows[idx].startNs == startNs && s.windows[idx].durNs == durNs {
		return s.windows[idx]
	}
	if s.windowNs == 0 {
		s.windowNs = durNs
	}
	if len(s.windows) >= s.spanWindows+extraRetainedWindows {
		victim := -1
		for i, w := range s.windows {
			if w.durNs != s.windowNs {
				victim = i
				break
			}
		}
		switch {
		case victim >= 0 && durNs != s.windowNs && idx <= victim:
			// The new window is itself the oldest of another length.
			return nil
		case victim < 0 && idx == 0:
			return nil
		case victim < 0:
			victim = 0
		}
		s.windows = append(s.windows[:victim], s.windows[victim+1:]...)
		if victim < idx {
			idx--
		}
	}
	w := &windowEvidence{
		startNs:    startNs,
		durNs:      durNs,
		rnicIdx:    make(map[string]uint32),
		torIdx:     make(map[string]uint32),
		pathIdx:    make(map[pathKey]uint32),
		agentPaths: make(map[string]uint32),
	}
	s.windows = append(s.windows, nil)
	copy(s.windows[idx+1:], s.windows[idx:])
	s.windows[idx] = w
	return w
}

// prune drops the windows that can no longer enter an evidence span and the
// agent records that expired.
func (s *evidenceStore) prune(nowNs uint64) {
	kept := s.windows[:0]
	for _, w := range s.windows {
		if s.inRange(w.startNs, w.durNs, nowNs) {
			kept = append(kept, w)
		}
	}
	for i := len(kept); i < len(s.windows); i++ {
		s.windows[i] = nil
	}
	s.windows = kept

	// The window length that holds the most paths; the longer one on a tie,
	// so the choice does not depend on the order of the windows.
	paths := make(map[uint64]int)
	for _, w := range s.windows {
		paths[w.durNs] += len(w.pathKeys)
	}
	s.windowNs = 0
	for durNs, n := range paths {
		if best := paths[s.windowNs]; s.windowNs == 0 || n > best || (n == best && durNs > s.windowNs) {
			s.windowNs = durNs
		}
	}

	for gid, rec := range s.agents {
		if rec.lastSeenNs+agentTTLNs < nowNs {
			delete(s.agents, gid)
		}
	}
	// A change that no retained window can overlap any more: it ended
	// longer ago than the oldest window the store keeps.
	if s.windowNs > 0 {
		horizon := uint64(s.spanWindows+extraRetainedWindows+1) * s.windowNs
		for gid, span := range s.restarts {
			if span.untilNs+horizon < nowNs {
				delete(s.restarts, gid)
			}
		}
	}
}

// span returns the closed windows that form the evidence span at nowNs,
// oldest first: the windows of the length windowNs that ended within the
// last spanWindows window lengths before the newest closed one's end, and
// never more than spanWindows of them. It is empty when the newest closed
// window is stale (agents stopped reporting), so old evidence does not keep
// a finding alive. otherPaths counts the paths of the closed windows of
// other lengths, which are left out.
func (s *evidenceStore) span(nowNs uint64) (out []*windowEvidence, otherPaths int) {
	var newest *windowEvidence
	for _, w := range s.windows {
		switch {
		case !w.closedAt(nowNs):
		case w.durNs != s.windowNs:
			otherPaths += len(w.pathKeys)
		case newest == nil || w.endNs() > newest.endNs():
			newest = w
		}
	}
	if newest == nil {
		return nil, otherPaths
	}
	// The newest closed window is at most one window length behind the
	// closing horizon while agents report; allow one more for a late batch.
	if newest.endNs()+3*newest.durNs+closeMarginNs < nowNs {
		return nil, otherPaths
	}
	spanNs := uint64(s.spanWindows) * newest.durNs
	for _, w := range s.windows {
		if w.durNs == s.windowNs && w.closedAt(nowNs) && w.endNs()+spanNs > newest.endNs() {
			out = append(out, w)
		}
	}
	// Windows of one length that start on multiples of it do not overlap,
	// so this cut never applies. It is what the solver's per-window masks
	// rely on, so it does not rest on the alignment check alone.
	if len(out) > s.spanWindows {
		out = out[len(out)-s.spanWindows:]
	}
	return out, otherPaths
}

func saturatingAdd(a, b uint32) uint32 {
	if a > math.MaxUint32-b {
		return math.MaxUint32
	}
	return a + b
}
