package pathheal_test

// A second simulator of the prober's result stream and of a fabric. It was
// written for the adversarial review of the engine's first version, without
// the helpers of sim_test.go and against the exported API only, and it found
// what that simulation could not (see groundtruth_test.go). It models what
// internal/agent/prober.go does:
//   - one sequence counter per local RNIC, incremented per probe in send order;
//   - a service pass: one probe every 1/serviceRate, round-robin over the
//     traced flows in a shuffled order, a pass at most every serviceInterval;
//   - a candidate pass: a pass over the engine's candidate labels at most
//     every candInterval, in a random order, with a random gap between two
//     probes of half to one and a half times candInterval divided by the
//     number of labels, and at least 1/candRate;
//   - optional pinglist targets with a per-target rate and a label set;
//   - a success is reported at once, a timeout at the first sweep (every 10 s)
//     after the probe is older than 30 s.
// The engine is driven like pathheal.Service drives it: results are observed
// as they are delivered, Advance runs once per second.

import (
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
	"github.com/yuuki/rpingmesh/internal/probe"
)

type simKind int

const (
	kindService simKind = iota
	kindCandidate
	kindPinglist
)

type simProbe struct {
	kind  simKind
	at    time.Duration // send time since simulation start
	dst   [16]byte
	qpn   uint32
	label uint32
}

type simFate struct {
	lost    bool
	sendErr bool
	rttNs   int64
}

type simFlow struct {
	dst      [16]byte
	label    uint32
	from, to time.Duration // probed in [from, to); to == 0 means forever
}

type simPingTarget struct {
	dst    [16]byte
	labels []uint32
	pps    float64
	next   time.Duration
	idx    int
}

type simDelivery struct {
	at time.Duration
	r  *probe.ProbeResult
}

type sim struct {
	rng    *rand.Rand
	start  time.Time
	now    time.Duration
	eng    *pathheal.Engine
	cfg    pathheal.Config
	src    [16]byte
	seq    uint64
	fabric func(p simProbe) simFate
	// qpnOf returns the responder QPN the service monitor would use for dst
	// at time t; pinglistQPN the one the pinglist carries.
	qpnOf       func(dst [16]byte, t time.Duration) uint32
	pinglistQPN func(dst [16]byte, t time.Duration) uint32

	flows       []*simFlow
	pingTargets []*simPingTarget
	candidates  []pathheal.Candidate

	serviceRate, candRate         float64
	serviceInterval, candInterval time.Duration
	svcNext, svcPassNotBefore     time.Duration
	candNext, candPassNotBefore   time.Duration
	candGap, candDue              time.Duration
	svcPass                       []*simFlow
	candPass                      []pathheal.Candidate
	sweepPhase                    time.Duration
	pendingLoss                   []simDelivery // lost probes waiting for their sweep
	queue                         []simDelivery
	advisories                    []pathheal.Advisory
	advisoryAt                    []time.Duration
	sent                          map[simKind]int
	onAdvisory                    func(a pathheal.Advisory, at time.Duration)
	onResolve                     func(r pathheal.ResolveRequest, at time.Duration)
	dropResult                    func(r *probe.ProbeResult) bool // result lost between prober and engine
	candSendTimes                 map[uint32][]time.Duration
	recordCandTimes               bool
	// stalls are periods in which the engine goroutine does not run: results
	// queue up (at most stallQueue of them, like the bounded channels; later
	// ones are dropped) and Advance is not called.
	stalls     [][2]time.Duration
	stallQueue int
}

func gid(b byte) [16]byte {
	var g [16]byte
	g[0], g[1] = 0xfe, 0x80
	g[15] = b
	return g
}

func defaultEngineConfig() pathheal.Config {
	// The values internal/agent/path_healing.go derives from the shipped
	// defaults: window 10 s, settle 41 s + 4 s, 3 windows, 5 probes, 10 %
	// loss, RTT 500/250 us, 2 alternates, cool-down 300 s, 4 candidates,
	// 100 candidate paths, 4096 paths.
	return pathheal.Config{
		Window: 10 * time.Second, Settle: 45 * time.Second, DegradedWindows: 3, MinProbes: 5,
		LossRatio: 0.1, DegradedRTT: 500 * time.Microsecond, HealthyRTT: 250 * time.Microsecond,
		MinHealthyAlternates: 2, Cooldown: 300 * time.Second, CandidateLabels: 4,
		MaxCandidatePaths: 100, MaxPaths: 4096,
	}
}

func newSim(seed int64, cfg pathheal.Config) *sim {
	start := time.Now()
	eng, err := pathheal.New(cfg, start)
	if err != nil {
		panic(err)
	}
	rng := rand.New(rand.NewSource(seed))
	return &sim{
		rng: rng, start: start, eng: eng, cfg: cfg, src: gid(1),
		fabric:      func(simProbe) simFate { return simFate{rttNs: 20_000} },
		qpnOf:       func([16]byte, time.Duration) uint32 { return 100 },
		serviceRate: 100, candRate: 100,
		serviceInterval: 10 * time.Millisecond,
		candInterval:    cfg.Window / time.Duration(2*cfg.MinProbes),
		sweepPhase:      time.Duration(rng.Intn(10_000)) * time.Millisecond,
		sent:            map[simKind]int{},
		candSendTimes:   map[uint32][]time.Duration{},
	}
}

func (s *sim) result(p simProbe, f simFate) *probe.ProbeResult {
	s.seq++
	r := &probe.ProbeResult{
		SequenceNum: (uint64(0xabcd) << 32) | (s.seq & 0xFFFFFFFF),
		SourceGID:   s.src, TargetGID: p.dst, TargetQPN: p.qpn, FlowLabel: p.label,
		SourceRdmaDevice: "mlx5_0", SourceTorID: "tor-a", TargetTorID: "tor-b",
		TargetHostname: "node-b001", TargetIP: "192.0.2.10",
		SentAt: s.start.Add(p.at),
	}
	switch p.kind {
	case kindService:
		r.PinglistType = probe.PinglistServiceTracing
		r.Services = []string{"training"}
	case kindCandidate:
		r.PinglistType = probe.PinglistServiceTracing
		r.HealingCandidate = true
	default:
		r.PinglistType = probe.PinglistTorMesh
	}
	switch {
	case f.sendErr:
		r.FailureReason = probe.FailureSendError
	case f.lost:
		r.FailureReason = probe.FailureTimeout
	default:
		r.Success = true
		r.T1 = 1_000_000_000
		r.T2 = r.T1 + 1_000
		r.T3 = 5_000_000_000
		r.T4 = r.T3 + 2_000
		r.T5 = r.T2 + uint64(f.rttNs) + 2_000
		r.T6 = r.T5 + 3_000
	}
	return r
}

// send emits one probe at s.now and schedules its result.
func (s *sim) send(p simProbe) {
	p.at = s.now
	f := s.fabric(p)
	r := s.result(p, f)
	s.sent[p.kind]++
	if p.kind == kindCandidate && s.recordCandTimes {
		s.candSendTimes[p.label] = append(s.candSendTimes[p.label], s.now)
	}
	if f.lost && !f.sendErr {
		s.pendingLoss = append(s.pendingLoss, simDelivery{at: p.at, r: r})
		return
	}
	s.queue = append(s.queue, simDelivery{at: p.at + time.Duration(f.rttNs), r: r})
}

// sweep reports the lost probes older than 30 s, as cleanupStalePending does.
func (s *sim) sweep() {
	kept := s.pendingLoss[:0]
	for _, d := range s.pendingLoss {
		if s.now-d.at > 30*time.Second {
			s.queue = append(s.queue, simDelivery{at: s.now, r: d.r})
		} else {
			kept = append(kept, d)
		}
	}
	s.pendingLoss = kept
}

func (s *sim) activeFlows() []*simFlow {
	var out []*simFlow
	for _, f := range s.flows {
		if s.now >= f.from && (f.to == 0 || s.now < f.to) {
			out = append(out, f)
		}
	}
	return out
}

// step advances the simulation by one millisecond.
func (s *sim) step() {
	s.now += time.Millisecond

	// Service pass.
	if len(s.svcPass) == 0 && s.now >= s.svcPassNotBefore {
		s.svcPass = s.activeFlows()
		s.rng.Shuffle(len(s.svcPass), func(i, j int) { s.svcPass[i], s.svcPass[j] = s.svcPass[j], s.svcPass[i] })
		s.svcPassNotBefore = s.now + s.serviceInterval
	}
	if len(s.svcPass) > 0 && s.now >= s.svcNext {
		f := s.svcPass[0]
		s.svcPass = s.svcPass[1:]
		s.svcNext = s.now + time.Duration(float64(time.Second)/s.serviceRate)
		s.send(simProbe{kind: kindService, dst: f.dst, qpn: s.qpnOf(f.dst, s.now), label: f.label})
	}
	// Candidate pass.
	if len(s.candPass) == 0 && s.now >= s.candPassNotBefore && len(s.candidates) > 0 {
		s.candPass = append([]pathheal.Candidate(nil), s.candidates...)
		s.rng.Shuffle(len(s.candPass), func(i, j int) { s.candPass[i], s.candPass[j] = s.candPass[j], s.candPass[i] })
		s.candPassNotBefore = s.now + s.candInterval
		s.candGap = s.candInterval / time.Duration(len(s.candPass))
	}
	if len(s.candPass) > 0 && s.now >= s.candNext && s.now >= s.candDue {
		c := s.candPass[0]
		s.candPass = s.candPass[1:]
		s.candNext = s.now + time.Duration(float64(time.Second)/s.candRate)
		s.candDue = s.now + s.candGap/2 + time.Duration(s.rng.Int63n(int64(s.candGap)))
		s.send(simProbe{kind: kindCandidate, dst: c.TargetGID, qpn: c.TargetQPN, label: c.FlowLabel})
	}
	// Pinglist targets.
	for _, t := range s.pingTargets {
		if s.now >= t.next {
			t.next = s.now + time.Duration(float64(time.Second)/t.pps)
			label := t.labels[t.idx%len(t.labels)]
			t.idx++
			qpn := uint32(100)
			if s.pinglistQPN != nil {
				qpn = s.pinglistQPN(t.dst, s.now)
			}
			s.send(simProbe{kind: kindPinglist, dst: t.dst, qpn: qpn, label: label})
		}
	}
	// Stale sweep every 10 s.
	if (s.now-s.sweepPhase)%(10*time.Second) == 0 {
		s.sweep()
	}
	// Engine: once per second, observe what was delivered, then advance.
	if s.now%time.Second == 0 {
		for _, st := range s.stalls {
			if s.now >= st[0] && s.now < st[1] {
				bound := s.stallQueue
				if bound == 0 {
					bound = 4096 + 1024
				}
				n := 0
				kept := s.queue[:0]
				for _, d := range s.queue {
					if d.at <= s.now {
						n++
						if n > bound {
							continue // the channel was full: dropped
						}
					}
					kept = append(kept, d)
				}
				s.queue = kept
				return
			}
		}
		sort.SliceStable(s.queue, func(i, j int) bool { return s.queue[i].at < s.queue[j].at })
		rest := s.queue[:0]
		for _, d := range s.queue {
			if d.at > s.now {
				rest = append(rest, d)
				continue
			}
			if s.dropResult != nil && s.dropResult(d.r) {
				continue
			}
			s.eng.Observe(d.r)
		}
		s.queue = rest
		out := s.eng.Advance(s.start.Add(s.now))
		if list, ok := out.Candidates[s.src]; ok {
			s.candidates = list
			s.candPass = nil // UpdateHealingTargets abandons the running pass
		}
		for _, r := range out.Resolve {
			if s.onResolve != nil {
				s.onResolve(r, s.now)
			}
		}
		for _, a := range out.Advisories {
			s.advisories = append(s.advisories, a)
			s.advisoryAt = append(s.advisoryAt, s.now)
			if s.onAdvisory != nil {
				s.onAdvisory(a, s.now)
			}
		}
	}
}

func (s *sim) run(d time.Duration) {
	end := s.now + d
	for s.now < end {
		s.step()
	}
}

// member is the ECMP member a label takes on a fabric that hashes the UDP
// source port over m members. A multiplicative hash, unrelated to the one
// of sim_test.go.
func member(label uint32, m int) int {
	h := uint32(pathheal.UDPSourcePort(label)) * 2654435761
	return int((h >> 16) % uint32(m))
}

func labelOnMember(m, k, skip int) uint32 {
	for label := uint32(0x2000); ; label++ {
		if member(label, m) == k {
			if skip == 0 {
				return label
			}
			skip--
		}
	}
}

// brief reports whether the statistical tests on this simulator run a
// reduced number of scenarios: with -short, and under the race detector.
// The simulations are single-goroutine code, in which the detector has
// nothing to find, and they take several times as long under it. The full
// numbers, which the design document quotes, come from a plain
// `go test ./internal/agent/pathheal/`.
func brief() bool {
	return testing.Short() || raceDetector
}
