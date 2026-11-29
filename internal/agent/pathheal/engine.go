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

	// turnsBeforeNone is the number of candidate turns (see admitCandidates)
	// a degraded flow goes through without a steer before the engine says
	// "none". One turn is too little: in a fabric with two equal-cost
	// paths, all four candidates of a turn fall on the failed path once in
	// sixteen times.
	turnsBeforeNone = 2

	// maxPathsPerDestination bounds the flow labels tracked toward one
	// destination RNIC, and with it the work one destination costs per
	// window.
	maxPathsPerDestination = 256

	// unjudgedAfter is how long the probes toward a destination must have
	// gone to responder queue pairs that cannot be compared (see
	// comparable) before the destination is counted as unjudged. A restart
	// of the peer's agent does that for one to two minutes, and for up to
	// the pinglist refresh interval (300 s by default) when a request to
	// resolve is not served; longer means that the pinglist and service
	// tracing keep resolving the destination differently.
	unjudgedAfter = 5 * time.Minute

	// maxRememberedPerDestination bounds the paths of one destination that
	// are kept although nothing probes them any more, only because they
	// were degraded lately or are in the cool-down of a steer (see expire).
	// Without it a long cool-down, a flapping application or a rotating
	// pinglist would let such paths pile up to the bound above.
	maxRememberedPerDestination = 32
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

// ResolveRequest asks the agent to resolve the responder of a destination
// RNIC again now, instead of at the next periodic refresh: the probes along
// the traced flows toward it time out and the queue pair they are sent to
// answers nothing, which is what a restart of the destination's agent looks
// like (see comparable).
type ResolveRequest struct {
	SourceGID [16]byte
	TargetGID [16]byte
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
	// Resolve lists the destinations whose responder should be resolved
	// again now (see ResolveRequest).
	Resolve []ResolveRequest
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
	// whether or not the engine wants the path. lastFed is the newest
	// window with a result of any kind.
	lastSeen     int64
	lastFed      int64
	lastDegraded int64 // newest window judged degraded; -1 for none
	// candidateOnly says that the engine made the path for a candidate
	// label and no traced flow has used the label since.
	candidateOnly bool

	// Streaks of consecutive evaluated windows ending at the newest one.
	healthyStreak  int
	degradedStreak int
	definiteStreak int // windows whose verdict was not unknown

	// State of the traced flow using this label, if any. roundAt is the
	// window that was running (not the one being evaluated) when the flow,
	// degraded and outside its cool-down, began to await a decision (-1
	// when it does not). decidedAt starts the cool-down: it is the time the
	// flow was last advised to steer, or the time this label was last
	// offered to a flow as an alternate. noneAt is the time of the flow's
	// last "none" advisory, which starts no cool-down.
	roundAt   int64
	decidedAt time.Time
	noneAt    time.Time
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

	// Identity of the destination, from the service probe that was sent
	// last (at identityAt).
	identityAt time.Time
	qpn        uint32
	ip         string
	hostname   string
	tor        string
	rdmaDevice string
	netdev     string

	// A destination with a degraded flow gets candidate labels in turns
	// (see admitCandidates). candidates are the labels of the current turn
	// and admittedAt the window that was running when it began (-1 without
	// a turn). probing says that the prober still probes them: it stops a
	// few windows into the turn, while the turn's windows are still being
	// evaluated. turns counts the turns of the current episode that ended
	// without a steer, keep holds the labels of the last one that were
	// healthy (they are probed again in the next), lastTurnAt orders the
	// destinations that wait for a turn, and idleWindows counts the
	// evaluated windows since a flow last needed candidates. noRoom is set
	// while the destination can get no turn because the path table has no
	// room for its candidates; its flows are then decided on the evidence
	// there is, and a "none" names the full table as its reason.
	candidates  []uint32
	admittedAt  int64
	probing     bool
	turns       int
	keep        []uint32
	lastTurnAt  int64
	idleWindows int
	noRoom      bool
	// resp records, per window, the responder queue pair the probes toward
	// the destination were sent to. acked, ackQPN and ackAt describe the
	// newest probe the destination answered: the queue pair that answered
	// it is the destination's responder as far as the engine knows (see
	// comparable). resolveAt is the window after which the engine last
	// asked for the destination to be resolved again and resolveGap the
	// number of windows it waits before it asks once more (0: it has no
	// request open). deadSince is the first window of the current run of
	// windows in which probes along traced flows timed out and none was
	// answered (-1 outside such a run), and lastLoss the newest window with
	// such a timeout (see resolveDue).
	resp       []respWindow
	acked      bool
	ackQPN     uint32
	ackAt      time.Time
	resolveAt  int64
	resolveGap int64
	deadSince  int64
	lastLoss   int64
	// unjudged counts the evaluated windows in a row whose probes toward
	// the destination could not be compared (see comparable).
	unjudged int64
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

// respWindow records which responder queue pair the probes of one window
// toward one destination were sent to.
type respWindow struct {
	idx   int64
	qpn   uint32
	mixed bool // probes of the window went to more than one queue pair
}

// observeResponder notes the responder queue pair that probe r, sent in
// window idx, went to, and, when the probe was answered, that this queue
// pair is the destination's responder.
func (p *pairState) observeResponder(idx int64, r *probe.ProbeResult) {
	w := &p.resp[idx%int64(len(p.resp))]
	switch {
	case w.idx != idx:
		*w = respWindow{idx: idx, qpn: r.TargetQPN}
	case w.qpn != r.TargetQPN:
		w.mixed = true
	}
	if r.Success && (!p.acked || r.SentAt.After(p.ackAt)) {
		p.acked, p.ackQPN, p.ackAt = true, r.TargetQPN, r.SentAt
	}
}

// comparable reports whether the results of window idx toward the
// destination can be compared with each other and judged.
//
// The agent on the destination host owns the responder queue pair. When
// that agent restarts, the responder gets a new queue pair number, and
// probes sent to the old number are not answered until their target is
// resolved again. The traced flows, the candidate labels and the
// cluster-monitoring targets are resolved at different times. In between, a
// label probed on the old number loses every probe and a label probed on
// the new number loses none, whatever the network does: that difference
// says nothing about paths. So a window counts only when all its probes
// went to one queue pair and that queue pair is the one that answered last.
// A window is judged Settle after it ended, so the windows shortly before
// the first answer of a new responder are unknown as well; the old
// responder may already have been gone in them.
func (p *pairState) comparable(idx int64) bool {
	w := &p.resp[idx%int64(len(p.resp))]
	if w.idx != idx {
		return true // no probe was reported, so there is nothing to judge
	}
	return !w.mixed && (!p.acked || p.ackQPN == w.qpn)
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
	// unjudgedWins is unjudgedAfter in windows.
	unjudgedWins int64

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
		unjudgedWins: int64((unjudgedAfter + cfg.Window - 1) / cfg.Window),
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
		// Every probe toward a tracked destination tells which queue pair
		// it was sent to and whether that queue pair answered, also a
		// cluster-monitoring probe whose label is not tracked.
		pair.observeResponder(idx, r)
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
				pair.observeResponder(idx, r)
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
	if idx > path.lastFed {
		path.lastFed = idx
	}

	w := path.slotForWrite(idx)
	if service {
		w.service = true
		path.candidateOnly = false
		path.services = r.Services
		// The newest probe by send time, not by arrival: the timeout of a
		// probe sent to a responder that is gone arrives half a minute
		// after the answers of the probes sent to its successor.
		if !r.SentAt.Before(pair.identityAt) {
			if pair.qpn != r.TargetQPN && pair.probing {
				rn.candidatesDirty = true // the candidates must follow the new responder
			}
			pair.identityAt = r.SentAt
			pair.qpn = r.TargetQPN
			pair.ip, pair.hostname, pair.tor = r.TargetIP, r.TargetHostname, r.TargetTorID
			pair.rdmaDevice, pair.netdev = r.TargetRdmaDevice, r.TargetNetdev
		}
	} else if r.HealingCandidate {
		w.candidate = true
	}
	e.account(w, r)
}

func (e *Engine) newPair(rn *rnicState, dst [16]byte) *pairState {
	pair := &pairState{
		dst: dst, paths: make(map[uint32]*pathState), resp: make([]respWindow, e.ringLen),
		admittedAt: -1, lastTurnAt: -1, lastSuspect: -1, resolveAt: -1, deadSince: -1,
	}
	for i := range pair.resp {
		pair.resp[i].idx = -1
	}
	rn.pairs[dst] = pair
	return pair
}

// newPath starts tracking a flow label toward pair's destination, or returns
// nil when the path bound is reached. seen is the window of the result or
// decision that started it. The path's statistics begin with the first
// window that starts after the engine's clock: of earlier windows, results
// may have arrived before the path existed.
func (e *Engine) newPath(pair *pairState, label uint32, seen int64) *pathState {
	if e.nPaths >= e.cfg.MaxPaths || len(pair.paths) >= maxPathsPerDestination {
		return nil
	}
	path := &pathState{
		label: label, win: make([]winStats, e.ringLen),
		trackFrom: e.windowOf(e.now) + 1, lastSeen: seen, lastFed: seen, lastDegraded: -1, roundAt: -1,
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
	running := e.windowOf(now)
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
			judgeable := complete && pair.comparable(idx)
			if judgeable {
				pair.unjudged = 0
			} else if complete {
				pair.unjudged++
			}
			for _, p := range pair.paths {
				e.judge(p, idx, judgeable)
			}
		}
		noisy := e.rnicNoisy(rn)
		var waiting []*pairState
		for _, pair := range rn.sortedPairs() {
			if e.resolveDue(pair, idx) {
				out.Resolve = append(out.Resolve, ResolveRequest{SourceGID: rn.gid, TargetGID: pair.dst})
			}
			if e.evaluatePair(rn, pair, idx, running, now, noisy, &budget, out) {
				waiting = append(waiting, pair)
			}
		}
		e.admitCandidates(rn, waiting, idx, running)
		e.expire(rn, idx, now)
	}
}

// resolveDue reports whether the destination's responder should be resolved
// again after window idx: a probe along a traced flow timed out in the
// window, and nothing shows that the queue pair those probes are sent to is
// alive. Two things show that it is:
//
//   - It answered a probe that was sent in the window or later, on any
//     label.
//   - It answered a probe after the flows' probes stopped being answered,
//     and no other label was probed in the window. The timeouts are then
//     the path's as far as anyone can tell. A flow that stays on a failed
//     ECMP member loses every probe for as long as it stays, and nothing
//     else is probed between two turns of candidate labels or in the
//     cool-down of a steer. If the responder is replaced in that time, the
//     next probes on other labels show it.
//
// The first request goes out with the first window that qualifies. While
// the responder stays silent the request is repeated after DegradedWindows+1
// windows, then after twice as many, up to the cool-down, so a destination
// that is down costs the controller little. The interval starts anew when a
// probe along a traced flow is answered again, or when the timeouts ended as
// many windows ago as the rings hold. It does not start anew because another
// label was answered: a fault of one ECMP member costs one request, however
// long the flow stays on the failed member.
func (e *Engine) resolveDue(pair *pairState, idx int64) bool {
	lost, answered, others := false, false, false
	for _, p := range pair.paths {
		w := p.slot(idx)
		switch {
		case w == nil:
		case w.service:
			lost = lost || w.lost > 0
			answered = answered || w.sent > w.lost
		case w.sent > 0:
			others = true
		}
	}
	if answered || (!lost && pair.deadSince >= 0 && idx-pair.lastLoss >= e.ringLen) {
		pair.deadSince, pair.resolveGap = -1, 0
	}
	if !lost {
		return false
	}
	pair.lastLoss = idx
	if !answered && pair.deadSince < 0 {
		pair.deadSince = idx
	}
	if pair.acked && pair.ackQPN == pair.qpn {
		at := e.windowOf(pair.ackAt)
		if at >= idx || (pair.deadSince >= 0 && at > pair.deadSince && !others) {
			return false
		}
	}
	if pair.resolveGap > 0 && idx < pair.resolveAt+pair.resolveGap {
		return false
	}
	first := int64(e.cfg.DegradedWindows) + 1
	pair.resolveAt = idx
	pair.resolveGap = min(max(2*pair.resolveGap, first), max(e.cooldownWins, first))
	return true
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

// inCooldown reports whether p is within the cool-down that a steer starts,
// for the flow that was advised and for the labels it was pointed to.
func (e *Engine) inCooldown(p *pathState, now time.Time) bool {
	return !p.decidedAt.IsZero() && now.Sub(p.decidedAt) < e.cfg.Cooldown
}

// evaluatePair decides the traced flows of one destination after window idx
// and reports whether the destination wants a turn at candidate probing.
func (e *Engine) evaluatePair(rn *rnicState, pair *pairState, idx, running int64, now time.Time, noisy bool, budget *int, out *Output) bool {
	paths := pair.sortedPaths()
	var summary *pairSummary
	need := false
	for _, p := range paths {
		w := p.slot(idx)
		if w == nil || !w.service || p.degradedStreak == 0 {
			// Not a traced flow in this window, or not degraded in it.
			p.roundAt = -1
			continue
		}
		if e.inCooldown(p, now) {
			p.roundAt = -1
			continue
		}
		if p.roundAt < 0 {
			p.roundAt = running
		}
		if !e.degraded(p) || *budget == 0 {
			need = true
			continue
		}
		if summary == nil {
			summary = e.summarize(paths, idx)
		}
		adv := e.advisory(rn, pair, p, summary, idx, now, noisy)
		if adv.Advice == AdviceSteer {
			e.emit(rn, &adv, out, budget)
			// The cool-down holds for the flow and for the labels it was
			// pointed to. A consumer that follows the advice reconnects on
			// one of them; the engine then sees a new flow, and without
			// this it would advise the same connection again as soon as
			// the new path looked degraded.
			p.decidedAt = now
			for _, alt := range adv.Alternates {
				if q := pair.paths[alt.FlowLabel]; q != nil {
					q.decidedAt = now
				}
			}
			// The flow has its answer: it needs no further candidates.
			p.roundAt = -1
			continue
		}
		need = true
		switch {
		case e.awaitsEvidence(pair, p, idx):
			// Evidence that began when the flow was found degraded is not
			// complete yet, or the destination waits for its turn.
		case e.noneDue(pair, p, idx, now):
			e.emit(rn, &adv, out, budget)
			p.noneAt = now
		}
	}
	return e.maintainCandidates(rn, pair, idx, running, need)
}

// emit numbers and counts an advisory and adds it to the output.
func (e *Engine) emit(rn *rnicState, adv *Advisory, out *Output, budget *int) {
	e.seq++
	adv.Seq = e.seq
	e.stats.countAdvisory(rn.device, adv.Source.Tor, adv.Destination.Tor, adv.Advice, adv.Reason)
	out.Advisories = append(out.Advisories, *adv)
	*budget--
}

// noneDue reports whether a "none" advisory for flow p is due: the flow went
// through turnsBeforeNone turns of candidate probing (or, without candidate
// probing, as many evidence periods) without a steer, and got no "none"
// within the cool-down. A "none" starts no cool-down: the engine keeps
// looking, and a steer follows as soon as it is justified.
func (e *Engine) noneDue(pair *pairState, p *pathState, idx int64, now time.Time) bool {
	if !p.noneAt.IsZero() && now.Sub(p.noneAt) < e.cfg.Cooldown {
		return false
	}
	if e.candidatesExpected(pair) {
		// The current turn ends with this window (see maintainCandidates).
		return pair.turns+1 >= turnsBeforeNone
	}
	return idx >= p.roundAt+int64(turnsBeforeNone)*int64(e.cfg.DegradedWindows+1)
}

// candidatesExpected reports whether the destination gets candidate labels:
// candidate probing is on and the path table has room for them.
func (e *Engine) candidatesExpected(pair *pairState) bool {
	return e.cfg.CandidateLabels > 0 && !pair.noRoom
}

// pairSummary is what the windows up to one evaluated window say about the
// labels of one destination. It is computed once per destination and window
// and shared by the destination's flows, so the work of a window grows with
// the number of paths and not with its square.
type pairSummary struct {
	// Counts of the labels with a verdict in each of the last
	// DegradedWindows windows: healthy in all of them, degraded in all of
	// them, or neither.
	measured, healthy, degraded, mixed int
	// alts are the healthy labels that may be offered, one per UDP source
	// port, lowest mean RTT first. Two labels with one port are one path on
	// a fabric that hashes the 5-tuple. A label that was degraded within
	// the cool-down is left out: offering it would send a consumer back to
	// a path it was just told to leave.
	alts []Alternate
}

func (e *Engine) summarize(paths []*pathState, idx int64) *pairSummary {
	s := &pairSummary{}
	ports := make(map[uint16]bool)
	for _, q := range paths {
		if !e.measured(q) {
			continue
		}
		s.measured++
		switch {
		case e.degraded(q):
			s.degraded++
		case !e.healthy(q):
			s.mixed++
		default:
			s.healthy++
			port := UDPSourcePort(q.label)
			if ports[port] || (q.lastDegraded >= 0 && idx-q.lastDegraded <= e.cooldownWins) {
				continue
			}
			ports[port] = true
			s.alts = append(s.alts, e.alternate(q, idx))
		}
	}
	sort.SliceStable(s.alts, func(i, j int) bool {
		if s.alts[i].RTTMeanNs != s.alts[j].RTTMeanNs {
			return s.alts[i].RTTMeanNs < s.alts[j].RTTMeanNs
		}
		return s.alts[i].FlowLabel < s.alts[j].FlowLabel
	})
	return s
}

// advisory builds the advisory for flow p, which was degraded in each of the
// last DegradedWindows windows up to idx: to steer when the evidence
// justifies it, else "none" with the reason. Whether a "none" is published
// is the caller's decision.
func (e *Engine) advisory(rn *rnicState, pair *pairState, p *pathState, s *pairSummary, idx int64, now time.Time, noisy bool) Advisory {
	port := UDPSourcePort(p.label)
	eligible := 0
	for i := range s.alts {
		if s.alts[i].UDPSport != port {
			eligible++
		}
	}
	adv := Advisory{
		TimeUnixMs: now.UnixMilli(),
		Source:     Source{RdmaDevice: rn.device, GID: probe.FormatGID(rn.gid), Tor: probe.TorMetricLabel(rn.tor)},
		Destination: Destination{
			GID: probe.FormatGID(pair.dst), IP: pair.ip, Hostname: pair.hostname, Tor: probe.TorMetricLabel(pair.tor),
		},
		Flow: e.flow(p, idx),
		Evidence: Evidence{
			WindowMs: e.cfg.Window.Milliseconds(),
			Windows:  e.cfg.DegradedWindows,
			// The windows are counted on the monotonic clock; subtracting
			// the window's age from the wall clock of now keeps the
			// timestamp right when the wall clock was stepped since the
			// engine started.
			UntilUnixMs: now.Add(-now.Sub(e.windowEnd(idx))).UnixMilli(),
			// The flow itself is one of the measured, degraded labels.
			MeasuredLabels: s.measured - 1,
			HealthyLabels:  s.healthy,
			DegradedLabels: s.degraded - 1,
			MixedLabels:    s.mixed,
		},
	}
	switch {
	case eligible >= e.cfg.MinHealthyAlternates && s.mixed == 0 && !noisy:
		adv.Advice, adv.Reason = AdviceSteer, ReasonHealthyAlternates
		adv.Alternates = offer(s.alts, p.label, port)
	case s.mixed > 0 || noisy:
		// Scattered loss holds the steer back whatever the candidates
		// would have shown, so it stays the reason without room for them.
		adv.Advice, adv.Reason = AdviceNone, ReasonNotPathSpecific
	case pair.noRoom:
		// The flows' own labels and the cluster-monitoring labels do not
		// justify a steer, and the candidates that could have were not
		// probed. What those few labels show (none healthy, too few
		// healthy) is no diagnosis: two flows on one failed ECMP member
		// are "no healthy alternate" on a fabric with seven healthy ones.
		adv.Advice, adv.Reason = AdviceNone, ReasonPathTableFull
	case s.measured <= 1:
		adv.Advice, adv.Reason = AdviceNone, ReasonNoAlternateEvidence
	case s.healthy == 0:
		adv.Advice, adv.Reason = AdviceNone, ReasonNoHealthyAlternate
	default:
		adv.Advice, adv.Reason = AdviceNone, ReasonTooFewHealthyAlternates
	}
	return adv
}

// offer picks up to MaxAlternates of alts for the flow with the given label
// and UDP source port. Every one of them is healthy. The pick starts at a
// place that depends on the flow's label and goes round the list from
// there, so the flows of a destination that are advised together get
// different first alternates: a consumer that takes the first one does not
// move every flow onto the same path.
func offer(alts []Alternate, label uint32, port uint16) []Alternate {
	n := len(alts)
	if n == 0 {
		return nil
	}
	out := make([]Alternate, 0, MaxAlternates)
	// Fibonacci hashing: the high bits of the product depend on every bit
	// of the label.
	start := int((label * 2654435761) >> 12 % uint32(n))
	for i := 0; i < n && len(out) < MaxAlternates; i++ {
		if alt := alts[(start+i)%n]; alt.UDPSport != port {
			out = append(out, alt)
		}
	}
	return out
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
// which the destination's current turn at candidate probing began. A
// destination without a turn waits for one: the turns rotate (see
// admitCandidates), so the wait is bounded by the destinations ahead of it.
// A destination that can get no turn, because candidate probing is off or
// the path table is full, waits for the cluster-monitoring probes only.
func (e *Engine) awaitsEvidence(pair *pairState, p *pathState, idx int64) bool {
	from := p.roundAt
	if e.candidatesExpected(pair) {
		if pair.admittedAt < 0 {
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

// maintainCandidates moves the destination's turn at candidate probing
// forward after window idx and reports whether the destination wants a new
// turn.
//
// A turn has two ends. The prober stops probing the turn's labels once it
// has probed them for DegradedWindows full windows and one more, which
// frees the turn's share of the probe budget for another destination. The
// turn itself ends when those windows have been evaluated, Settle later;
// until then its labels stay candidates, so that the late results of their
// probes are counted. A turn that ends while a flow still awaits a decision
// is followed by another, with new labels next to the ones that were
// healthy.
func (e *Engine) maintainCandidates(rn *rnicState, pair *pairState, idx, running int64, need bool) bool {
	pair.suspect = need
	if !need {
		// No flow needs a decision. End the episode after a few windows, so
		// that one window without a verdict does not restart the evidence.
		if pair.admittedAt >= 0 || pair.turns > 0 || len(pair.keep) > 0 {
			if pair.idleWindows++; pair.idleWindows >= candidateReleaseWindows {
				e.endTurn(rn, pair)
				pair.turns, pair.keep = 0, nil
			}
		}
		return false
	}
	pair.lastSuspect = idx
	pair.idleWindows = 0
	if e.cfg.CandidateLabels == 0 {
		return false
	}
	if pair.admittedAt < 0 {
		return true
	}
	span := int64(e.cfg.DegradedWindows) + 1
	if pair.probing && running > pair.admittedAt+span {
		e.stopProbing(rn, pair)
	}
	if idx < pair.admittedAt+span {
		return false
	}
	// The turn's windows are evaluated and a flow still awaits a decision.
	pair.keep = pair.keep[:0]
	for _, label := range pair.candidates {
		if q := pair.paths[label]; q != nil && e.healthy(q) {
			pair.keep = append(pair.keep, label)
		}
	}
	e.endTurn(rn, pair)
	pair.turns++
	return true
}

// stopProbing takes the destination's candidates off the prober's list.
func (e *Engine) stopProbing(rn *rnicState, pair *pairState) {
	if !pair.probing {
		return
	}
	pair.probing = false
	rn.candidatePaths -= len(pair.candidates)
	rn.candidatesDirty = true
}

// endTurn ends the destination's current turn, if it has one. The paths of
// its labels stay until they have been idle (see expire), so results of
// their probes that are still on the way are counted.
func (e *Engine) endTurn(rn *rnicState, pair *pairState) {
	e.stopProbing(rn, pair)
	pair.candidates = nil
	pair.admittedAt = -1
}

// admitCandidates gives a turn at candidate probing to the waiting
// destinations while the RNIC's candidate budget lasts. Destinations that
// never had a turn come first, then the ones whose turn began longest ago,
// so a budget smaller than the demand rotates over the destinations instead
// of serving the same ones.
func (e *Engine) admitCandidates(rn *rnicState, waiting []*pairState, idx, running int64) {
	sort.SliceStable(waiting, func(i, j int) bool { return waiting[i].lastTurnAt < waiting[j].lastTurnAt })
	k := e.cfg.CandidateLabels
	budget := true
	for _, pair := range waiting {
		// A candidate that cannot be recorded is not probed: both path
		// bounds must have room for the whole set. Whether they have is
		// decided anew at every window for every destination that waits,
		// so noRoom never outlives the lack of room.
		pair.noRoom = e.nPaths+k > e.cfg.MaxPaths || len(pair.paths)+k > maxPathsPerDestination
		if pair.noRoom || !budget {
			continue
		}
		if rn.candidatePaths+k > e.cfg.MaxCandidatePaths {
			// The probe budget is used up. The destinations that are left
			// wait for their turn.
			budget = false
			continue
		}
		labels := e.pickCandidates(rn, pair, idx)
		if len(labels) == 0 {
			continue
		}
		// The paths exist before the first probe is sent, so every result
		// of a candidate probe finds its path, the late timeouts included.
		for _, label := range labels {
			if pair.paths[label] == nil {
				if p := e.newPath(pair, label, running); p != nil {
					p.candidateOnly = true
				}
			}
		}
		pair.candidates, pair.keep = labels, nil
		pair.admittedAt, pair.lastTurnAt = running, running
		pair.probing = true
		rn.candidatePaths += len(labels)
		rn.candidatesDirty = true
	}
}

// pickCandidates chooses the CandidateLabels flow labels of a destination's
// next turn. The labels of the last turn that were healthy are kept, so
// that healthy alternates add up over the turns. The others are new:
// non-zero, and each with a UDP source port that no tracked label of the
// destination has, so every new candidate is a path the agent does not
// measure yet. The choice is a hash of the two RNICs and the window, so it
// differs between turns and a set that fell on bad paths is not chosen
// again.
func (e *Engine) pickCandidates(rn *rnicState, pair *pairState, idx int64) []uint32 {
	h := fnv.New64a()
	h.Write(rn.gid[:])
	h.Write(pair.dst[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(idx))
	h.Write(b[:])
	state := h.Sum64()
	return e.chooseCandidates(pair, func() uint32 {
		// splitmix64: a full-period generator, so the labels spread over
		// the 20-bit space.
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		return uint32(z ^ (z >> 31))
	})
}

// chooseCandidates builds a candidate set for the destination: the kept
// labels first, then values of next that pass as a new candidate. It tries
// a bounded number of values, so it returns fewer labels than asked for,
// possibly none, when next yields too few that pass.
func (e *Engine) chooseCandidates(pair *pairState, next func() uint32) []uint32 {
	out := make([]uint32, 0, e.cfg.CandidateLabels)
	for _, label := range pair.keep {
		if pair.paths[label] != nil && len(out) < e.cfg.CandidateLabels {
			out = append(out, label)
		}
	}
	used := make(map[uint16]bool, len(pair.paths)+e.cfg.CandidateLabels)
	for label := range pair.paths {
		used[UDPSourcePort(label)] = true
	}
	for tries := 0; len(out) < e.cfg.CandidateLabels && tries < 64*e.cfg.CandidateLabels; tries++ {
		label := next() & flowLabelMask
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
		if !pair.probing {
			continue
		}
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
// destinations left without a path.
//
// A path stays for one of these reasons:
//
//   - it is a label of the destination's running turn at candidate probing;
//   - a traced flow or a candidate probe used it within the windows the
//     rings hold;
//   - a cluster-monitoring probe used it within those windows and a flow of
//     the destination awaited a decision within them. Such probes go on
//     whether or not the engine wants the path, so they keep it only while
//     it can be evidence;
//   - memory: it was degraded within the cool-down, so that it is not
//     offered as an alternate when it is probed again, or it is in the
//     cool-down of a steer, so that a flow that appears on it inherits the
//     cool-down.
//
// Memory is bounded. A label that was only ever a candidate is not
// remembered for having been degraded: nothing probes it again, and a
// destination that cannot be steered draws four new ones every turn. Of the
// other paths, a destination keeps at most maxRememberedPerDestination for
// memory alone, the ones that were probed last. So the labels of an old
// turn leave the table when the rings have turned over, however long the
// flow waits, and the table has room for the next fault.
//
// Dropping a path drops all of its state. A result that arrives afterwards
// finds no path; if the label is tracked again, its statistics start with a
// later window (see newPath), so no window ever mixes results from before
// and after a gap.
func (e *Engine) expire(rn *rnicState, idx int64, now time.Time) {
	var remembered []*pathState
	for dst, pair := range rn.pairs {
		suspectLately := pair.lastSuspect >= 0 && idx-pair.lastSuspect < e.ringLen
		remembered = remembered[:0]
		for label, p := range pair.paths {
			switch {
			case pair.isCandidate(label), idx-p.lastSeen < e.ringLen:
			case suspectLately && idx-p.lastFed < e.ringLen:
			case e.remembers(p, idx, now):
				remembered = append(remembered, p)
			default:
				e.dropPath(pair, label)
			}
		}
		if len(remembered) > maxRememberedPerDestination {
			sort.Slice(remembered, func(i, j int) bool {
				if a, b := remembered[i].lastFed, remembered[j].lastFed; a != b {
					return a > b
				}
				return remembered[i].label < remembered[j].label
			})
			for _, p := range remembered[maxRememberedPerDestination:] {
				e.dropPath(pair, p.label)
			}
		}
		if len(pair.paths) == 0 && len(pair.candidates) == 0 {
			delete(rn.pairs, dst)
		}
	}
}

// remembers reports whether p, which nothing probes any more, is kept for
// what the engine knows about it (see expire).
func (e *Engine) remembers(p *pathState, idx int64, now time.Time) bool {
	if e.inCooldown(p, now) {
		return true
	}
	return !p.candidateOnly && p.lastDegraded >= 0 && idx-p.lastDegraded <= e.cooldownWins
}

func (e *Engine) dropPath(pair *pairState, label uint32) {
	delete(pair.paths, label)
	e.nPaths--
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
