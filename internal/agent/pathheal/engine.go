package pathheal

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"sort"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
)

const (
	// minLostProbes is the least number of lost probes that makes a window
	// degraded by loss, whatever the ratio: one lost probe is not a pattern.
	minLostProbes = 2

	// maxAdvisoriesPerWindow bounds the advisories of one evaluated window,
	// so a fault that degrades thousands of flows at once cannot overrun a
	// consumer's queue. Flows beyond the bound are decided at the next
	// window.
	maxAdvisoriesPerWindow = 128

	// candidateReleaseWindows is how many evaluated windows a destination
	// keeps its candidate labels after no flow needs them, so one window
	// without a verdict does not restart the evidence.
	candidateReleaseWindows = 2
)

// Config holds the engine's settings. The agent derives it from the
// path_healing_* configuration keys (see Validate for the ranges).
type Config struct {
	// Window is the length of one evaluation window.
	Window time.Duration
	// Settle is how long after a probe was sent its result is certain to
	// have been reported, lost probes included. A window is evaluated only
	// Settle after it ended.
	Settle time.Duration
	// DegradedWindows is the number of consecutive windows a path must be
	// degraded, and its alternates healthy, before an advisory.
	DegradedWindows int
	// MinProbes is the least number of probes a path needs in a window for
	// that window to count at all.
	MinProbes int
	// LossRatio is the share of lost probes from which a window is degraded
	// (with at least minLostProbes lost).
	LossRatio float64
	// DegradedRTT is the network RTT at or above which a probe is slow; a
	// window is degraded when at least half of its probes are slow. Zero
	// disables the RTT criterion, and HealthyRTT with it.
	DegradedRTT time.Duration
	// HealthyRTT is the network RTT no probe of a healthy window exceeds.
	HealthyRTT time.Duration
	// MinHealthyAlternates is the least number of healthy alternates an
	// advisory to steer needs.
	MinHealthyAlternates int
	// Cooldown is the least time between two advisories for one flow, and
	// how long a label that was degraded is not offered as an alternate.
	Cooldown time.Duration
	// CandidateLabels is the number of extra flow labels the engine asks the
	// prober to probe toward a destination whose flow is degraded. Zero
	// disables candidate probing.
	CandidateLabels int
	// MaxCandidatePaths bounds the candidate labels probed at once per local
	// RNIC, so that each still gets MinProbes per window from the candidate
	// probe budget.
	MaxCandidatePaths int
	// MaxPaths bounds the (local RNIC, destination, flow label) paths the
	// engine tracks.
	MaxPaths int
}

// Validate reports the first setting outside its range.
func (c Config) Validate() error {
	switch {
	case c.Window <= 0:
		return fmt.Errorf("window must be positive")
	case c.Settle <= 0:
		return fmt.Errorf("settle must be positive")
	case c.DegradedWindows < 1:
		return fmt.Errorf("degraded windows must be at least 1")
	case c.MinProbes < minLostProbes:
		return fmt.Errorf("min probes must be at least %d", minLostProbes)
	case c.LossRatio <= 0 || c.LossRatio > 1:
		return fmt.Errorf("loss ratio must be in (0, 1]")
	case c.DegradedRTT < 0 || c.HealthyRTT < 0:
		return fmt.Errorf("RTT thresholds must not be negative")
	case c.DegradedRTT > 0 && (c.HealthyRTT <= 0 || c.HealthyRTT > c.DegradedRTT):
		return fmt.Errorf("healthy RTT must be positive and not above the degraded RTT")
	case c.MinHealthyAlternates < 1:
		return fmt.Errorf("min healthy alternates must be at least 1")
	case c.Cooldown < 0:
		return fmt.Errorf("cooldown must not be negative")
	case c.CandidateLabels < 0 || c.MaxCandidatePaths < 0:
		return fmt.Errorf("candidate settings must not be negative")
	case c.MaxCandidatePaths < c.CandidateLabels:
		return fmt.Errorf("max candidate paths must cover the candidate labels of one destination")
	case c.MaxPaths < 1:
		return fmt.Errorf("max paths must be at least 1")
	}
	return nil
}

// Candidate is one flow label the engine asks the agent to probe toward a
// destination RNIC, next to the service flows, to learn whether it is a
// healthy alternate.
type Candidate struct {
	TargetGID        [16]byte
	TargetQPN        uint32
	FlowLabel        uint32
	TargetIP         string
	TargetHostname   string
	TargetTorID      string
	TargetRdmaDevice string
	TargetNetdev     string
}

// Output is what one Advance produced.
type Output struct {
	// Advisories are the events to publish, in a deterministic order.
	Advisories []Advisory
	// Candidates holds, for every local RNIC (by GID) whose candidate set
	// changed, the complete new set; an empty slice clears it.
	Candidates map[[16]byte][]Candidate
}

// verdict is the judgement of one path in one window.
type verdict uint8

const (
	// vUnknown: too few probes, or the window's results are incomplete.
	// Unknown is neither healthy nor degraded.
	vUnknown verdict = iota
	vHealthy
	vDegraded
	// vMixed: enough probes, some loss or slow probes, not degraded.
	vMixed
)

// winStats accumulates the probes of one path sent in one window.
type winStats struct {
	idx int64
	// sent counts the probes that left the host: completed or timed out.
	sent    uint32
	lost    uint32
	sendErr uint32 // failed before or while sending; not evidence of the path
	invalid uint32 // completed, RTT rejected
	valid   uint32
	slow    uint32 // valid, RTT >= DegradedRTT
	notFast uint32 // valid, RTT > HealthyRTT
	rttSum  uint64
	rttMax  uint64
	// service is set when a service-tracing probe was sent in the window:
	// the label was then the label of a traced flow.
	service bool
	// candidate is set when a probe of the candidate pass was sent in it.
	candidate bool
}

// pathState is one (local RNIC, destination RNIC, flow label).
type pathState struct {
	label uint32
	win   []winStats // ring indexed by window index modulo its length

	// trackFrom is the first window whose results are counted: the first
	// window that began after the engine started to track the path. Results
	// of earlier windows may have arrived, and been ignored, before the path
	// existed, so those windows have no statistics and no verdict.
	trackFrom int64
	// lastSeen is the newest window with a result of a traced flow or of a
	// candidate probe. Cluster-monitoring probes do not move it: they go on
	// whether or not the engine wants the path.
	lastSeen     int64
	lastDegraded int64 // newest window judged degraded; -1 for none

	// Streaks of consecutive evaluated windows ending at the newest one.
	healthyStreak  int
	degradedStreak int
	definiteStreak int // windows whose verdict was not unknown

	// State of the traced flow using this label, if any. roundAt is the
	// window that was running (not the one being evaluated) when the flow,
	// degraded and outside its cool-down, began to await a decision (-1
	// when it does not), and decidedAt the time of its last advisory.
	roundAt   int64
	decidedAt time.Time
	services  []string
}

// slot returns the statistics of window idx, or nil when the ring holds
// another window in that position.
func (p *pathState) slot(idx int64) *winStats {
	if idx < 0 {
		return nil
	}
	w := &p.win[idx%int64(len(p.win))]
	if w.idx != idx {
		return nil
	}
	return w
}

// slotForWrite returns the statistics of window idx, resetting the ring
// position when it still holds an older window.
func (p *pathState) slotForWrite(idx int64) *winStats {
	w := &p.win[idx%int64(len(p.win))]
	if w.idx != idx {
		*w = winStats{idx: idx}
	}
	return w
}

// pairState is one destination RNIC as seen from one local RNIC.
type pairState struct {
	dst   [16]byte
	paths map[uint32]*pathState

	// Identity of the destination, from the newest service probe result.
	qpn        uint32
	ip         string
	hostname   string
	tor        string
	rdmaDevice string
	netdev     string

	// candidates are the labels the prober is asked to probe; idleWindows
	// counts the evaluated windows since a flow last needed them, and
	// admittedAt is the window that was running when they were last
	// requested (-1 for never).
	candidates  []uint32
	idleWindows int
	admittedAt  int64
	// suspect is set while a flow of the pair awaits a decision. Only then
	// does a cluster-monitoring probe toward the destination start a path;
	// lastSuspect is the newest evaluated window in which it was set (-1
	// for never), and paths that only cluster-monitoring probes feed are
	// dropped some windows after it.
	suspect     bool
	lastSuspect int64
}

func (p *pairState) isCandidate(label uint32) bool {
	for _, c := range p.candidates {
		if c == label {
			return true
		}
	}
	return false
}

// seqWindow records the probe sequence numbers reported for one window of
// one local RNIC.
type seqWindow struct {
	idx    int64
	n      uint32
	lo, hi uint32
}

// rnicState is one local RNIC, keyed by its GID.
type rnicState struct {
	gid    [16]byte
	device string
	tor    string
	pairs  map[[16]byte]*pairState
	seq    []seqWindow // ring, like pathState.win

	candidatePaths  int
	candidatesDirty bool
}

// Engine is the decision state machine. It is not safe for concurrent use:
// Service calls it from one goroutine.
type Engine struct {
	cfg Config
	// epoch is the start of window 0 and nextEval the next window to
	// evaluate. settleWindows is Settle in windows, rounded up.
	epoch    time.Time
	nextEval int64
	// now is the time of the latest Advance (the epoch before the first).
	// Everything that lets a result start a path changes only in Advance
	// (a destination becomes suspect, a candidate label is admitted, a
	// path's slot is freed), so every result that arrives after now for a
	// window that begins after now finds its path.
	now           time.Time
	settleWindows int64
	ringLen       int64
	cooldownWins  int64

	rnics  map[[16]byte]*rnicState
	nPaths int
	seq    uint64 // advisory sequence number

	stats Stats
}

// New returns an engine whose first window starts at now.
func New(cfg Config, now time.Time) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	settle := int64((cfg.Settle + cfg.Window - 1) / cfg.Window)
	return &Engine{
		cfg:           cfg,
		epoch:         now,
		now:           now,
		settleWindows: settle,
		// A window is written until Settle after it ended and read for
		// DegradedWindows evaluations after that.
		ringLen:      int64(cfg.DegradedWindows) + settle + 2,
		cooldownWins: int64((cfg.Cooldown + cfg.Window - 1) / cfg.Window),
		rnics:        make(map[[16]byte]*rnicState),
		stats:        newStats(),
	}, nil
}

// windowOf returns the index of the window that contains t, or -1 when t is
// before the engine's first window.
func (e *Engine) windowOf(t time.Time) int64 {
	d := t.Sub(e.epoch)
	if d < 0 {
		return -1
	}
	return int64(d / e.cfg.Window)
}

// windowEnd is the instant window idx ends.
func (e *Engine) windowEnd(idx int64) time.Time {
	return e.epoch.Add(time.Duration(idx+1) * e.cfg.Window)
}

// Observe folds one probe result into the window it was sent in. Results
// reach the engine through channels that drop when full and through a
// prober that reports a lost probe only tens of seconds after sending it,
// so the engine never assumes it has seen every result: it records each
// result's sequence number and judges a window only when the sequence shows
// no hole (see complete).
func (e *Engine) Observe(r *probe.ProbeResult) {
	if r == nil || r.SourceGID == ([16]byte{}) {
		return
	}
	idx := e.windowOf(r.SentAt)
	if r.SentAt.IsZero() || idx < 0 {
		e.stats.ResultsUnusable++
		return
	}
	if idx < e.nextEval {
		// The window was already evaluated, necessarily as incomplete.
		e.stats.ResultsLate++
		return
	}
	rn := e.rnic(r)
	rn.observeSeq(idx, uint32(r.SequenceNum))

	label := r.FlowLabel & flowLabelMask
	if label == 0 {
		// A zero label names no path: the driver then derives the UDP source
		// port from the queue pair numbers, which the probe does not share.
		return
	}
	pair := rn.pairs[r.TargetGID]
	service := r.IsServiceTracing() && !r.HealingCandidate
	var path *pathState
	if pair != nil {
		path = pair.paths[label]
	}
	if path == nil {
		// Only here does the kind of a result matter: it decides whether
		// the result may start a path. Once a path exists, every result
		// with its label counts, whenever it arrives. Deciding at arrival
		// whether a result counts would keep the successes, which arrive at
		// once, and drop the timeouts, which arrive half a minute later.
		switch {
		case r.HealingCandidate:
			// A candidate's path is created when the label is admitted (see
			// admitCandidates). Without it the label was withdrawn and its
			// path dropped.
			return
		case service:
			if pair == nil {
				if e.nPaths >= e.cfg.MaxPaths {
					e.stats.device(rn.device).ResultsUntracked++
					return
				}
				pair = e.newPair(rn, r.TargetGID)
			}
		default:
			// A cluster-monitoring probe is evidence only toward a
			// destination with a degraded flow; tracking every pinglist
			// label would spend the path budget on labels no decision reads.
			if pair == nil || !pair.suspect {
				return
			}
		}
		if path = e.newPath(pair, label, idx); path == nil {
			e.stats.device(rn.device).ResultsUntracked++
			return
		}
	}
	if idx < path.trackFrom {
		return // sent before the engine tracked the path: see trackFrom
	}
	if (service || r.HealingCandidate) && idx > path.lastSeen {
		path.lastSeen = idx
	}

	w := path.slotForWrite(idx)
	if service {
		w.service = true
		path.services = r.Services
		if pair.qpn != r.TargetQPN && len(pair.candidates) > 0 {
			rn.candidatesDirty = true // the candidates must follow the new responder
		}
		pair.qpn = r.TargetQPN
		pair.ip, pair.hostname, pair.tor = r.TargetIP, r.TargetHostname, r.TargetTorID
		pair.rdmaDevice, pair.netdev = r.TargetRdmaDevice, r.TargetNetdev
	} else if r.HealingCandidate {
		w.candidate = true
	}
	e.account(w, r)
}

func (e *Engine) newPair(rn *rnicState, dst [16]byte) *pairState {
	pair := &pairState{dst: dst, paths: make(map[uint32]*pathState), admittedAt: -1, lastSuspect: -1}
	rn.pairs[dst] = pair
	return pair
}

// newPath starts tracking a flow label toward pair's destination, or returns
// nil when the path bound is reached. seen is the window of the result or
// decision that started it. The path's statistics begin with the first
// window that starts after the engine's clock: of earlier windows, results
// may have arrived before the path existed.
func (e *Engine) newPath(pair *pairState, label uint32, seen int64) *pathState {
	if e.nPaths >= e.cfg.MaxPaths {
		return nil
	}
	path := &pathState{
		label: label, win: make([]winStats, e.ringLen),
		trackFrom: e.windowOf(e.now) + 1, lastSeen: seen, lastDegraded: -1, roundAt: -1,
	}
	for i := range path.win {
		path.win[i].idx = -1
	}
	pair.paths[label] = path
	e.nPaths++
	return path
}

// account classifies one result into w. Only a timeout is a lost probe: a
// probe that failed before or while it was sent says nothing about the
// path, and a probe that completed with a rejected RTT was not lost.
func (e *Engine) account(w *winStats, r *probe.ProbeResult) {
	if !r.Success {
		if r.FailureReason == probe.FailureTimeout {
			w.sent++
			w.lost++
		} else {
			w.sendErr++
		}
		return
	}
	w.sent++
	rtt := probe.CalculateRTT(r)
	if !rtt.Valid {
		w.invalid++
		return
	}
	w.valid++
	ns := uint64(rtt.NetworkRTT)
	w.rttSum += ns
	if ns > w.rttMax {
		w.rttMax = ns
	}
	if e.cfg.DegradedRTT > 0 {
		if rtt.NetworkRTT >= int64(e.cfg.DegradedRTT) {
			w.slow++
		}
		if rtt.NetworkRTT > int64(e.cfg.HealthyRTT) {
			w.notFast++
		}
	}
}

// rnic returns the state of the local RNIC that sent r, creating it. The
// number of local RNICs bounds the map.
func (e *Engine) rnic(r *probe.ProbeResult) *rnicState {
	rn := e.rnics[r.SourceGID]
	if rn == nil {
		rn = &rnicState{gid: r.SourceGID, pairs: make(map[[16]byte]*pairState), seq: make([]seqWindow, e.ringLen)}
		for i := range rn.seq {
			rn.seq[i].idx = -1
		}
		e.rnics[r.SourceGID] = rn
	}
	if r.SourceRdmaDevice != "" {
		rn.device = r.SourceRdmaDevice
	}
	if r.SourceTorID != "" {
		rn.tor = r.SourceTorID
	}
	return rn
}

// observeSeq records the low 32 bits of a probe's sequence number in the
// window the probe was sent in. A prober numbers its probes consecutively
// in send order, whatever their target, so the numbers of one window are
// one unbroken range when every result arrived. Comparisons are made modulo
// 2^32: the counter wraps after months of probing.
func (rn *rnicState) observeSeq(idx int64, seq uint32) {
	s := &rn.seq[idx%int64(len(rn.seq))]
	if s.idx != idx {
		*s = seqWindow{idx: idx, n: 1, lo: seq, hi: seq}
		return
	}
	s.n++
	if int32(seq-s.lo) < 0 {
		s.lo = seq
	}
	if int32(seq-s.hi) > 0 {
		s.hi = seq
	}
}

func (rn *rnicState) seqWindow(idx int64) *seqWindow {
	if idx < 0 {
		return nil
	}
	s := &rn.seq[idx%int64(len(rn.seq))]
	if s.idx != idx || s.n == 0 {
		return nil
	}
	return s
}

// complete reports whether every probe the RNIC sent in window idx has
// reported its result: the window's sequence numbers form one range without
// a hole, and that range joins the ranges of the nearest earlier and later
// windows that have results. A hole means a result was dropped on the way
// (a full channel) or has not arrived, and a missing result may be a lost
// probe, so every path of the RNIC is unknown in such a window.
//
// It is called Settle after the window ended. By then the probes of the
// window have all reported, and so has the first probe of the next window
// when it was sent within the margin Settle keeps over the prober's
// worst-case report delay; otherwise the window is reported incomplete,
// which is the safe direction.
func (rn *rnicState) complete(idx, horizon int64) bool {
	cur := rn.seqWindow(idx)
	if cur == nil || cur.hi-cur.lo+1 != cur.n {
		return false
	}
	var prev, next *seqWindow
	for i := idx - 1; i >= idx-int64(len(rn.seq)) && prev == nil; i-- {
		prev = rn.seqWindow(i)
	}
	for i := idx + 1; i <= horizon && next == nil; i++ {
		next = rn.seqWindow(i)
	}
	return prev != nil && next != nil && prev.hi+1 == cur.lo && cur.hi+1 == next.lo
}

// Advance evaluates every window that settled by now, in order, and returns
// the advisories and candidate changes that follow.
func (e *Engine) Advance(now time.Time) Output {
	var out Output
	e.now = now
	for !now.Before(e.windowEnd(e.nextEval).Add(e.cfg.Settle)) {
		// After a stall longer than the rings hold, the skipped windows
		// have no data left; evaluating them would only reset streaks, which
		// the first evaluated window does as well.
		if behind := e.windowOf(now) - e.settleWindows - e.nextEval; behind > e.ringLen {
			e.stats.WindowsSkipped += uint64(behind - e.ringLen)
			e.nextEval += behind - e.ringLen
		}
		e.evaluate(e.nextEval, now, &out)
		e.nextEval++
	}
	for gid, rn := range e.rnics {
		if !rn.candidatesDirty {
			continue
		}
		rn.candidatesDirty = false
		if out.Candidates == nil {
			out.Candidates = make(map[[16]byte][]Candidate)
		}
		out.Candidates[gid] = rn.candidateList()
	}
	e.refreshGauges()
	return out
}

// evaluate judges window idx for every local RNIC.
func (e *Engine) evaluate(idx int64, now time.Time, out *Output) {
	budget := maxAdvisoriesPerWindow
	for _, rn := range e.sortedRnics() {
		complete := rn.complete(idx, idx+e.settleWindows+1)
		dev := e.stats.device(rn.device)
		if rn.seqWindow(idx) != nil {
			if complete {
				dev.WindowsEvaluated++
			} else {
				dev.WindowsIncomplete++
			}
		}
		for _, pair := range rn.pairs {
			for _, p := range pair.paths {
				e.judge(p, idx, complete)
			}
		}
		noisy := e.rnicNoisy(rn)
		var waiting []*pairState
		for _, pair := range rn.sortedPairs() {
			if e.evaluatePair(rn, pair, idx, now, noisy, &budget, out) {
				waiting = append(waiting, pair)
			}
		}
		e.admitCandidates(rn, waiting, idx, e.windowOf(now))
		e.expire(rn, idx)
	}
}

// judge sets p's streaks from its verdict in window idx.
func (e *Engine) judge(p *pathState, idx int64, complete bool) {
	switch e.verdict(p.slot(idx), complete) {
	case vHealthy:
		p.healthyStreak++
		p.definiteStreak++
		p.degradedStreak = 0
	case vDegraded:
		p.degradedStreak++
		p.definiteStreak++
		p.healthyStreak = 0
		p.lastDegraded = idx
	case vMixed:
		p.definiteStreak++
		p.healthyStreak, p.degradedStreak = 0, 0
	default:
		p.healthyStreak, p.degradedStreak, p.definiteStreak = 0, 0, 0
	}
}

// verdict judges one path in one window.
//
// Unknown is not healthy: without MinProbes probes, or when the window's
// results are incomplete, there is no verdict. Degraded needs a pattern
// (at least minLostProbes lost and the configured share, or at least half
// of MinProbes or more valid probes slow). Healthy is strict: no probe
// lost, failed, rejected or above HealthyRTT.
func (e *Engine) verdict(w *winStats, complete bool) verdict {
	if w == nil || !complete || int(w.sent) < e.cfg.MinProbes {
		return vUnknown
	}
	if e.lossDegraded(w) || e.rttDegraded(w) {
		return vDegraded
	}
	if w.lost == 0 && w.sendErr == 0 && w.invalid == 0 && w.notFast == 0 {
		return vHealthy
	}
	return vMixed
}

func (e *Engine) lossDegraded(w *winStats) bool {
	return w.lost >= minLostProbes && float64(w.lost) >= e.cfg.LossRatio*float64(w.sent)
}

func (e *Engine) rttDegraded(w *winStats) bool {
	return e.cfg.DegradedRTT > 0 && int(w.valid) >= e.cfg.MinProbes && 2*w.slow >= w.valid
}

// measured reports whether p has a verdict in each of the last
// DegradedWindows windows.
func (e *Engine) measured(p *pathState) bool {
	return p.definiteStreak >= e.cfg.DegradedWindows
}

func (e *Engine) healthy(p *pathState) bool {
	return p.healthyStreak >= e.cfg.DegradedWindows
}

func (e *Engine) degraded(p *pathState) bool {
	return p.degradedStreak >= e.cfg.DegradedWindows
}

// rnicNoisy reports whether, over all destinations of the RNIC, the paths
// with scattered loss or delay outnumber the healthy ones. A fault of one
// ECMP member leaves every path either degraded or healthy; loss on a link
// all paths share (the host's own link, its ToR) scatters over them. The
// destination scope is checked per pair in decide; this scope has the
// larger sample.
func (e *Engine) rnicNoisy(rn *rnicState) bool {
	var healthy, mixed int
	for _, pair := range rn.pairs {
		for _, p := range pair.paths {
			switch {
			case !e.measured(p):
			case e.healthy(p):
				healthy++
			case !e.degraded(p):
				mixed++
			}
		}
	}
	return mixed > healthy
}

// evaluatePair decides the traced flows of one destination after window idx
// and reports whether the destination waits for candidate labels.
func (e *Engine) evaluatePair(rn *rnicState, pair *pairState, idx int64, now time.Time, noisy bool, budget *int, out *Output) bool {
	need := false
	for _, p := range pair.sortedPaths() {
		w := p.slot(idx)
		if w == nil || !w.service || p.degradedStreak == 0 {
			// Not a traced flow in this window, or not degraded in it.
			p.roundAt = -1
			continue
		}
		if !p.decidedAt.IsZero() && now.Sub(p.decidedAt) < e.cfg.Cooldown {
			p.roundAt = -1
			continue // one advisory per flow and cool-down
		}
		if p.roundAt < 0 {
			p.roundAt = e.windowOf(now)
		}
		need = true
		if !e.degraded(p) || *budget == 0 {
			continue
		}
		if adv, ok := e.decide(rn, pair, p, idx, now, noisy); ok {
			out.Advisories = append(out.Advisories, adv)
			p.decidedAt = now
			*budget--
		}
	}
	return e.maintainCandidates(rn, pair, idx, need)
}

// decide returns the advisory for flow p, degraded in each of the last
// DegradedWindows windows up to idx, or false while the evidence about its
// alternates may still arrive.
func (e *Engine) decide(rn *rnicState, pair *pairState, p *pathState, idx int64, now time.Time, noisy bool) (Advisory, bool) {
	sport := UDPSourcePort(p.label)
	ev := Evidence{
		WindowMs: e.cfg.Window.Milliseconds(),
		Windows:  e.cfg.DegradedWindows,
		// The windows are counted on the monotonic clock; subtracting the
		// window's age from the wall clock of now keeps the timestamp right
		// when the wall clock was stepped since the engine started.
		UntilUnixMs: now.Add(-now.Sub(e.windowEnd(idx))).UnixMilli(),
	}
	var alternates []Alternate
	// ports holds the UDP source ports already taken: the flow's own and
	// those of the alternates chosen so far.
	ports := map[uint16]bool{sport: true}
	for _, q := range pair.sortedPaths() {
		if q == p || !e.measured(q) {
			continue
		}
		ev.MeasuredLabels++
		switch {
		case e.degraded(q):
			ev.DegradedLabels++
		case !e.healthy(q):
			ev.MixedLabels++
		default:
			ev.HealthyLabels++
			// A label with the UDP source port of the flow, or of an
			// alternate already chosen, is the same path on a fabric that
			// hashes the 5-tuple: it is no further alternate. A label that
			// was degraded within the cool-down is not offered either:
			// that would send a consumer back to a path it was just told
			// to leave.
			port := UDPSourcePort(q.label)
			if ports[port] || (q.lastDegraded >= 0 && idx-q.lastDegraded <= e.cooldownWins) {
				continue
			}
			ports[port] = true
			alternates = append(alternates, e.alternate(q, idx))
		}
	}

	adv := Advisory{
		Seq:        e.seq + 1,
		TimeUnixMs: now.UnixMilli(),
		Source:     Source{RdmaDevice: rn.device, GID: probe.FormatGID(rn.gid), Tor: probe.TorMetricLabel(rn.tor)},
		Destination: Destination{
			GID: probe.FormatGID(pair.dst), IP: pair.ip, Hostname: pair.hostname, Tor: probe.TorMetricLabel(pair.tor),
		},
		Flow:     e.flow(p, idx),
		Evidence: ev,
	}
	switch {
	case len(alternates) >= e.cfg.MinHealthyAlternates && ev.MixedLabels == 0 && !noisy:
		sort.SliceStable(alternates, func(i, j int) bool {
			if alternates[i].RTTMeanNs != alternates[j].RTTMeanNs {
				return alternates[i].RTTMeanNs < alternates[j].RTTMeanNs
			}
			return alternates[i].FlowLabel < alternates[j].FlowLabel
		})
		if len(alternates) > MaxAlternates {
			alternates = alternates[:MaxAlternates]
		}
		adv.Advice, adv.Reason, adv.Alternates = AdviceSteer, ReasonHealthyAlternates, alternates
	case e.awaitsEvidence(pair, p, idx):
		return Advisory{}, false
	case ev.MixedLabels > 0 || noisy:
		adv.Advice, adv.Reason = AdviceNone, ReasonNotPathSpecific
	case ev.MeasuredLabels == 0:
		adv.Advice, adv.Reason = AdviceNone, ReasonNoAlternateEvidence
	case ev.HealthyLabels == 0:
		adv.Advice, adv.Reason = AdviceNone, ReasonNoHealthyAlternate
	default:
		adv.Advice, adv.Reason = AdviceNone, ReasonTooFewHealthyAlternates
	}
	e.seq++
	e.stats.countAdvisory(rn.device, adv.Source.Tor, adv.Destination.Tor, adv.Advice, adv.Reason)
	return adv, true
}

// awaitsEvidence reports whether the decision about flow p must still wait
// for evidence on its alternates.
//
// Some evidence starts only once a flow is found degraded: the candidate
// labels are requested then, and cluster-monitoring probes toward the
// destination count from then on. A window is evaluated Settle after it
// ended, so "then" is several windows later than the window being
// evaluated. Evidence that starts during window w is complete for the
// DegradedWindows windows after w; one more is allowed. w is the later of
// the window in which the flow began to await a decision and the window in
// which the destination got its candidate labels. A destination that has
// not had its turn at candidate probing waits for it: the turns rotate (see
// admitCandidates), so the wait is bounded by the destinations ahead of it.
func (e *Engine) awaitsEvidence(pair *pairState, p *pathState, idx int64) bool {
	from := p.roundAt
	if e.cfg.CandidateLabels > 0 {
		if len(pair.candidates) == 0 {
			return true
		}
		from = max(from, pair.admittedAt)
	}
	return idx < from+int64(e.cfg.DegradedWindows)+1
}

// sum adds up p's statistics over the DegradedWindows windows ending at idx.
func (e *Engine) sum(p *pathState, idx int64) (total winStats, loss, rtt bool) {
	for i := idx - int64(e.cfg.DegradedWindows) + 1; i <= idx; i++ {
		w := p.slot(i)
		if w == nil {
			continue
		}
		total.sent += w.sent
		total.lost += w.lost
		total.valid += w.valid
		total.rttSum += w.rttSum
		total.rttMax = max(total.rttMax, w.rttMax)
		total.service = total.service || w.service
		total.candidate = total.candidate || w.candidate
		loss = loss || e.lossDegraded(w)
		rtt = rtt || e.rttDegraded(w)
	}
	return total, loss, rtt
}

func mean(sum uint64, n uint32) uint64 {
	if n == 0 {
		return 0
	}
	return sum / uint64(n)
}

func (e *Engine) flow(p *pathState, idx int64) Flow {
	total, loss, rtt := e.sum(p, idx)
	cause := CauseLoss
	switch {
	case loss && rtt:
		cause = CauseLossAndRTT
	case rtt:
		cause = CauseRTT
	}
	return Flow{
		FlowLabel: p.label, UDPSport: UDPSourcePort(p.label), Services: p.services, Cause: cause,
		Probes: total.sent, Lost: total.lost, RTTMeanNs: mean(total.rttSum, total.valid), RTTMaxNs: total.rttMax,
	}
}

// alternate describes healthy path q. Its origin says what the label was
// probed for in the evaluated windows: a traced flow uses it, else the
// engine asked for it, else only cluster-monitoring probes used it.
func (e *Engine) alternate(q *pathState, idx int64) Alternate {
	total, _, _ := e.sum(q, idx)
	origin := OriginPinglist
	switch {
	case total.service:
		origin = OriginServiceFlow
	case total.candidate:
		origin = OriginCandidate
	}
	return Alternate{
		FlowLabel: q.label, UDPSport: UDPSourcePort(q.label), Origin: origin,
		Probes: total.sent, RTTMeanNs: mean(total.rttSum, total.valid), RTTMaxNs: total.rttMax,
	}
}

// maintainCandidates withdraws a destination's candidate labels once no
// flow has needed them for candidateReleaseWindows windows, and reports
// whether the destination has a degraded flow awaiting a decision but no
// candidate labels yet.
func (e *Engine) maintainCandidates(rn *rnicState, pair *pairState, idx int64, need bool) bool {
	pair.suspect = need
	if need {
		pair.lastSuspect = idx
		pair.idleWindows = 0
		return len(pair.candidates) == 0 && e.cfg.CandidateLabels > 0
	}
	if len(pair.candidates) == 0 {
		return false
	}
	if pair.idleWindows++; pair.idleWindows >= candidateReleaseWindows {
		rn.candidatePaths -= len(pair.candidates)
		pair.candidates = nil
		rn.candidatesDirty = true
	}
	return false
}

// admitCandidates gives candidate labels to the waiting destinations while
// the RNIC's candidate budget lasts. Destinations that never had candidates
// come first, then the ones that had them longest ago, so a budget smaller
// than the demand rotates over the destinations instead of serving the same
// ones.
func (e *Engine) admitCandidates(rn *rnicState, waiting []*pairState, idx, running int64) {
	sort.SliceStable(waiting, func(i, j int) bool { return waiting[i].admittedAt < waiting[j].admittedAt })
	for _, pair := range waiting {
		// A candidate that cannot be recorded is not probed: both the probe
		// budget and the path bound must have room for the whole set.
		if rn.candidatePaths+e.cfg.CandidateLabels > e.cfg.MaxCandidatePaths ||
			e.nPaths+e.cfg.CandidateLabels > e.cfg.MaxPaths {
			return
		}
		labels := e.pickCandidates(rn, pair, idx)
		if len(labels) == 0 {
			continue
		}
		// The paths exist before the first probe is sent, so every result
		// of a candidate probe finds its path, the late timeouts included.
		for _, label := range labels {
			e.newPath(pair, label, running)
		}
		pair.candidates = labels
		pair.admittedAt = running
		rn.candidatePaths += len(labels)
		rn.candidatesDirty = true
	}
}

// pickCandidates chooses CandidateLabels flow labels for a destination:
// non-zero, and each with a UDP source port that no tracked label of the
// destination has, so every candidate is a path the agent does not measure
// yet. The choice is a hash of the two RNICs and the window, so it differs
// between episodes and a set that fell on bad paths is not chosen again.
func (e *Engine) pickCandidates(rn *rnicState, pair *pairState, idx int64) []uint32 {
	used := make(map[uint16]bool, len(pair.paths)+e.cfg.CandidateLabels)
	for label := range pair.paths {
		used[UDPSourcePort(label)] = true
	}
	h := fnv.New64a()
	h.Write(rn.gid[:])
	h.Write(pair.dst[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(idx))
	h.Write(b[:])
	state := h.Sum64()

	out := make([]uint32, 0, e.cfg.CandidateLabels)
	for tries := 0; len(out) < e.cfg.CandidateLabels && tries < 64*e.cfg.CandidateLabels; tries++ {
		// splitmix64: a full-period generator, so the labels spread over
		// the 20-bit space.
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		label := uint32(z^(z>>31)) & flowLabelMask
		if label == 0 || used[UDPSourcePort(label)] {
			continue
		}
		used[UDPSourcePort(label)] = true
		out = append(out, label)
	}
	return out
}

// candidateList returns the RNIC's complete candidate set for the prober.
func (rn *rnicState) candidateList() []Candidate {
	out := []Candidate{}
	for _, pair := range rn.sortedPairs() {
		for _, label := range pair.candidates {
			out = append(out, Candidate{
				TargetGID: pair.dst, TargetQPN: pair.qpn, FlowLabel: label,
				TargetIP: pair.ip, TargetHostname: pair.hostname, TargetTorID: pair.tor,
				TargetRdmaDevice: pair.rdmaDevice, TargetNetdev: pair.netdev,
			})
		}
	}
	return out
}

// expire drops the paths of rn that are no longer needed, and the
// destinations left without a path. A path is kept while a traced flow or a
// candidate probe used it within the windows the rings hold, while it is a
// candidate, and, so that cluster-monitoring probes stay evidence for the
// whole decision, for as long after the destination was last suspect. A
// path that was degraded is kept through the cool-down, so that it is not
// offered as an alternate when it is probed again.
//
// Dropping a path drops all of its state. A result that arrives afterwards
// finds no path; if the label is tracked again, its statistics start with a
// later window (see newPath), so no window ever mixes results from before
// and after a gap.
func (e *Engine) expire(rn *rnicState, idx int64) {
	for dst, pair := range rn.pairs {
		suspectLately := pair.lastSuspect >= 0 && idx-pair.lastSuspect < e.ringLen
		for label, p := range pair.paths {
			if idx-p.lastSeen < e.ringLen || suspectLately || pair.isCandidate(label) {
				continue
			}
			if p.lastDegraded >= 0 && idx-p.lastDegraded <= e.cooldownWins {
				continue
			}
			delete(pair.paths, label)
			e.nPaths--
		}
		if len(pair.paths) == 0 && len(pair.candidates) == 0 {
			delete(rn.pairs, dst)
		}
	}
}

func (e *Engine) sortedRnics() []*rnicState {
	out := make([]*rnicState, 0, len(e.rnics))
	for _, rn := range e.rnics {
		out = append(out, rn)
	}
	sort.Slice(out, func(i, j int) bool { return gidLess(out[i].gid, out[j].gid) })
	return out
}

func (rn *rnicState) sortedPairs() []*pairState {
	out := make([]*pairState, 0, len(rn.pairs))
	for _, p := range rn.pairs {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return gidLess(out[i].dst, out[j].dst) })
	return out
}

func (p *pairState) sortedPaths() []*pathState {
	out := make([]*pathState, 0, len(p.paths))
	for _, path := range p.paths {
		out = append(out, path)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].label < out[j].label })
	return out
}

func gidLess(a, b [16]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
