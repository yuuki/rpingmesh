package pathheal

import (
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/probe"
)

// The simulation drives the engine the way the agent does: a prober per
// local RNIC numbers its probes in send order, successes report at once,
// lost probes report 30 to 41 s after they were sent, and the engine is
// advanced every second. A "fabric" function decides the fate of every
// probe from its destination and flow label, so that a traced flow and the
// candidate labels the engine asks for see the same network.

var (
	srcA = gid(0x0a, 1) // local RNICs
	srcB = gid(0x0a, 2)
	dst1 = gid(0x0b, 1) // remote RNICs
	dst2 = gid(0x0b, 2)
)

// gid returns a synthetic link-local GID.
func gid(hi, lo byte) [16]byte {
	return [16]byte{0xfe, 0x80, 14: hi, 15: lo}
}

type fate uint8

const (
	fateOK fate = iota
	fateLost
	fateSendError
	fateInvalid
)

// outcome is what happens to one probe: its fate and, when it completes,
// its network RTT.
type outcome struct {
	fate fate
	rtt  time.Duration
}

var (
	ok   = outcome{fate: fateOK, rtt: 8 * time.Microsecond}
	lost = outcome{fate: fateLost}
	slow = outcome{fate: fateOK, rtt: 900 * time.Microsecond}
)

type probeKind uint8

const (
	kindService probeKind = iota
	kindCandidate
	kindPinglist
)

// simPath is something a simulated prober probes: a destination and a flow
// label, at perWindow probes per window.
type simPath struct {
	src, dst  [16]byte
	label     uint32
	kind      probeKind
	perWindow int
	services  []string
}

// probeInfo identifies one probe for the fabric and the delivery hooks.
type probeInfo struct {
	src, dst [16]byte
	label    uint32
	kind     probeKind
	window   int64
	sentAt   time.Duration // since the simulation started
}

type pending struct {
	at time.Duration
	r  *probe.ProbeResult
}

// truth is what really happened to a path in one window, whether or not the
// engine was told.
type truth struct {
	sent, lost, sendErr, invalid, valid, slow, notFast int
}

type truthKey struct {
	src, dst [16]byte
	label    uint32
	window   int64
}

type sim struct {
	t     *testing.T
	cfg   Config
	e     *Engine
	start time.Time
	now   time.Duration
	rng   *rand.Rand

	paths []simPath
	// fabric decides every probe's fate.
	fabric func(p probeInfo) outcome
	// deliver may withhold a result (false) or delay it; nil delivers every
	// result as the real prober would.
	deliver func(p probeInfo, o outcome) (delay time.Duration, ok bool)
	// probeCandidates makes the simulated prober probe the labels the
	// engine asks for (true unless a test turns the prober "deaf").
	probeCandidates bool
	candidateRate   int
	// promptLoss reports a lost probe at once instead of 30 to 41 s later,
	// for tests whose engine has a settle time shorter than that.
	promptLoss bool

	seq        map[[16]byte]uint32
	queue      []pending
	candidates map[[16]byte][]Candidate
	truth      map[truthKey]*truth
	// holes marks the windows of a local RNIC in which the engine did not
	// get every result in time, so it cannot have judged them.
	holes map[truthKey]bool
	// first is, per path (the key's window is 0), the first window that
	// began after the path's first probe. The engine has no verdict for an
	// earlier window of the path.
	first map[truthKey]int64

	advisories []Advisory
}

// testConfig is the engine configuration of the agent's defaults.
func testConfig() Config {
	return Config{
		Window:               10 * time.Second,
		Settle:               45 * time.Second,
		DegradedWindows:      3,
		MinProbes:            5,
		LossRatio:            0.1,
		DegradedRTT:          500 * time.Microsecond,
		HealthyRTT:           250 * time.Microsecond,
		MinHealthyAlternates: 2,
		Cooldown:             300 * time.Second,
		CandidateLabels:      4,
		MaxCandidatePaths:    100,
		MaxPaths:             4096,
	}
}

func newSim(t *testing.T, cfg Config) *sim {
	t.Helper()
	start := time.Now()
	e, err := New(cfg, start)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &sim{
		t: t, cfg: cfg, e: e, start: start,
		rng:             rand.New(rand.NewSource(1)),
		fabric:          func(probeInfo) outcome { return ok },
		probeCandidates: true,
		candidateRate:   10,
		seq:             make(map[[16]byte]uint32),
		candidates:      make(map[[16]byte][]Candidate),
		truth:           make(map[truthKey]*truth),
		holes:           make(map[truthKey]bool),
		first:           make(map[truthKey]int64),
	}
}

// flow adds a traced service flow probed 10 times per window.
func (s *sim) flow(src, dst [16]byte, label uint32) {
	s.paths = append(s.paths, simPath{src: src, dst: dst, label: label, kind: kindService, perWindow: 10})
}

func (s *sim) removeFlow(src, dst [16]byte, label uint32) {
	kept := s.paths[:0]
	for _, p := range s.paths {
		if p.kind != kindService || p.src != src || p.dst != dst || p.label != label {
			kept = append(kept, p)
		}
	}
	s.paths = kept
}

// run advances the simulation by n windows in one-second steps.
func (s *sim) run(n int) {
	s.t.Helper()
	end := s.now + time.Duration(n)*s.cfg.Window
	for s.now < end {
		s.step()
	}
}

// step sends the probes of the next second, delivers the results that are
// due and advances the engine.
func (s *sim) step() {
	const tick = time.Second
	type send struct {
		at time.Duration
		p  simPath
	}
	var sends []send
	all := append([]simPath(nil), s.paths...)
	if s.probeCandidates {
		for _, src := range [][16]byte{srcA, srcB} {
			for _, c := range s.candidates[src] {
				all = append(all, simPath{src: src, dst: c.TargetGID, label: c.FlowLabel, kind: kindCandidate, perWindow: s.candidateRate})
			}
		}
	}
	for _, p := range all {
		// Probe k of a path goes out at k*interval plus a per-path offset,
		// so the paths interleave in the prober's sequence.
		interval := s.cfg.Window / time.Duration(p.perWindow)
		offset := time.Duration((p.label+uint32(p.dst[15])*31+uint32(p.kind)*7)%97+1) * time.Millisecond
		first := (s.now - offset + interval - 1) / interval
		if s.now < offset {
			first = 0
		}
		for k := first; ; k++ {
			at := k*interval + offset
			if at >= s.now+tick {
				break
			}
			if at >= s.now {
				sends = append(sends, send{at: at, p: p})
			}
		}
	}
	sort.SliceStable(sends, func(i, j int) bool { return sends[i].at < sends[j].at })
	for _, sd := range sends {
		s.send(sd.p, sd.at)
	}

	s.now += tick
	sort.SliceStable(s.queue, func(i, j int) bool { return s.queue[i].at < s.queue[j].at })
	n := 0
	for n < len(s.queue) && s.queue[n].at <= s.now {
		s.e.Observe(s.queue[n].r)
		n++
	}
	s.queue = s.queue[n:]

	out := s.e.Advance(s.start.Add(s.now))
	s.advisories = append(s.advisories, out.Advisories...)
	for src, list := range out.Candidates {
		s.candidates[src] = list
	}
}

// send emits one probe at the given time: it takes the next sequence number
// of its prober, records the truth and queues the result for delivery.
func (s *sim) send(p simPath, at time.Duration) {
	s.seq[p.src]++
	info := probeInfo{src: p.src, dst: p.dst, label: p.label, kind: p.kind, window: int64(at / s.cfg.Window), sentAt: at}
	o := s.fabric(info)

	r := &probe.ProbeResult{
		SequenceNum: uint64(7)<<32 | uint64(s.seq[p.src]),
		SourceGID:   p.src, TargetGID: p.dst, TargetQPN: 4242, FlowLabel: p.label,
		SourceRdmaDevice: "mlx5_0", SourceTorID: "tor-a",
		TargetTorID: "tor-b", TargetHostname: "node-b001", TargetIP: "192.0.2.10",
		SentAt:   s.start.Add(at),
		Services: p.services,
	}
	if p.src == srcB {
		r.SourceRdmaDevice = "mlx5_1"
	}
	switch p.kind {
	case kindService:
		r.PinglistType = probe.PinglistServiceTracing
	case kindCandidate:
		r.PinglistType = probe.PinglistServiceTracing
		r.HealingCandidate = true
	case kindPinglist:
		r.PinglistType = probe.PinglistInterTor
	}

	if _, seen := s.first[truthKey{src: p.src, dst: p.dst, label: p.label}]; !seen {
		s.first[truthKey{src: p.src, dst: p.dst, label: p.label}] = info.window + 1
	}
	tr := s.truth[truthKey{p.src, p.dst, p.label, info.window}]
	if tr == nil {
		tr = &truth{}
		s.truth[truthKey{p.src, p.dst, p.label, info.window}] = tr
	}
	delay := time.Duration(0)
	switch o.fate {
	case fateLost:
		tr.sent++
		tr.lost++
		r.FailureReason = probe.FailureTimeout
		// The prober reports a lost probe 30 to 41 s after sending it.
		if !s.promptLoss {
			delay = 30*time.Second + time.Duration(s.rng.Int63n(int64(11*time.Second)))
		}
	case fateSendError:
		tr.sendErr++
		r.FailureReason = probe.FailureSendError
	case fateInvalid:
		tr.sent++
		tr.invalid++
		r.Success = true
		r.T1, r.T2, r.T3, r.T4, r.T5, r.T6 = 1000, 2000, 10_000, 9_000, 12_000, 13_000 // T4 < T3
	default:
		tr.sent++
		tr.valid++
		if s.cfg.DegradedRTT > 0 && o.rtt >= s.cfg.DegradedRTT {
			tr.slow++
		}
		if s.cfg.DegradedRTT > 0 && o.rtt > s.cfg.HealthyRTT {
			tr.notFast++
		}
		r.Success = true
		// NetworkRTT = (T5-T2) - (T4-T3) = rtt; both delays are small.
		r.T1, r.T2, r.T3, r.T4 = 1000, 2000, 10_000, 10_500
		r.T5 = r.T2 + uint64(o.rtt) + 500
		r.T6 = r.T5 + 1000
	}
	if s.deliver != nil {
		extra, deliver := s.deliver(info, o)
		delay += extra
		settled := time.Duration(info.window+1)*s.cfg.Window + s.cfg.Settle
		if !deliver || at+delay > settled {
			s.holes[truthKey{src: p.src, window: info.window}] = true
		}
		if !deliver {
			return
		}
	}
	s.queue = append(s.queue, pending{at: at + delay, r: r})
}

// windowOfAdvisory returns the newest window an advisory's evidence covers.
func (s *sim) windowOfAdvisory(a Advisory) int64 {
	until := time.Duration(a.Evidence.UntilUnixMs-s.start.UnixMilli()) * time.Millisecond
	return int64((until+s.cfg.Window/2)/s.cfg.Window) - 1
}

// trueVerdict judges a path in a window from what really happened, with an
// implementation independent of the engine's.
func (s *sim) trueVerdict(src, dst [16]byte, label uint32, window int64) verdict {
	tr := s.truth[truthKey{src, dst, label, window}]
	if tr == nil || tr.sent < s.cfg.MinProbes {
		return vUnknown
	}
	lossy := tr.lost >= 2 && float64(tr.lost)/float64(tr.sent) >= s.cfg.LossRatio
	slowHalf := s.cfg.DegradedRTT > 0 && tr.valid >= s.cfg.MinProbes && 2*tr.slow >= tr.valid
	switch {
	case lossy || slowHalf:
		return vDegraded
	case tr.lost == 0 && tr.sendErr == 0 && tr.invalid == 0 && tr.notFast == 0:
		return vHealthy
	}
	return vMixed
}

func (s *sim) steers() []Advisory {
	var out []Advisory
	for _, a := range s.advisories {
		if a.Advice == AdviceSteer {
			out = append(out, a)
		}
	}
	return out
}

func mustParseGID(t *testing.T, str string) [16]byte {
	t.Helper()
	g, err := probe.ParseGID(str)
	if err != nil {
		t.Fatalf("ParseGID(%q): %v", str, err)
	}
	return g
}

// member is the ECMP member a label hashes to in a fabric with m equal-cost
// paths: the simulation hashes the UDP source port, as a RoCEv2 fabric
// hashes the 5-tuple.
func member(label uint32, m int) int {
	return int(UDPSourcePort(label)) % m
}

// checkSteer verifies, against what really happened, the properties every
// advisory to steer must have. It is the oracle of the scenario tests and
// of the randomized test.
func (s *sim) checkSteer(a Advisory) {
	s.t.Helper()
	src := mustParseGID(s.t, a.Source.GID)
	dst := mustParseGID(s.t, a.Destination.GID)
	last := s.windowOfAdvisory(a)
	n := int64(s.cfg.DegradedWindows)

	for w := last - n + 1; w <= last; w++ {
		if v := s.trueVerdict(src, dst, a.Flow.FlowLabel, w); v != vDegraded {
			s.t.Errorf("seq %d: flow label %#x was not degraded in window %d (verdict %d)", a.Seq, a.Flow.FlowLabel, w, v)
		}
	}
	if len(a.Alternates) < s.cfg.MinHealthyAlternates {
		s.t.Errorf("seq %d: %d alternates, want at least %d", a.Seq, len(a.Alternates), s.cfg.MinHealthyAlternates)
	}
	ports := map[uint16]bool{a.Flow.UDPSport: true}
	cooldown := int64((s.cfg.Cooldown + s.cfg.Window - 1) / s.cfg.Window)
	for _, alt := range a.Alternates {
		if ports[alt.UDPSport] {
			s.t.Errorf("seq %d: alternate %#x repeats UDP source port %d", a.Seq, alt.FlowLabel, alt.UDPSport)
		}
		ports[alt.UDPSport] = true
		for w := last - n + 1; w <= last; w++ {
			if v := s.trueVerdict(src, dst, alt.FlowLabel, w); v != vHealthy {
				s.t.Errorf("seq %d: alternate %#x was not healthy in window %d (verdict %d, truth %+v)",
					a.Seq, alt.FlowLabel, w, v, s.truth[truthKey{src, dst, alt.FlowLabel, w}])
			}
		}
		for w := last - cooldown; w <= last; w++ {
			if s.holes[truthKey{src: src, window: w}] || w < s.first[truthKey{src: src, dst: dst, label: alt.FlowLabel}] {
				continue // the engine had no verdict for this window
			}
			if s.trueVerdict(src, dst, alt.FlowLabel, w) == vDegraded {
				s.t.Errorf("seq %d: alternate %#x was degraded in window %d, within the cool-down before window %d",
					a.Seq, alt.FlowLabel, w, last)
			}
		}
	}
}
