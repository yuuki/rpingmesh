package pathheal

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/yuuki/rpingmesh/internal/probe"
)

const (
	// inputQueueLen is the capacity of the result queue between the agent's
	// results fan-in and the engine goroutine. A full queue drops the
	// result; the engine then sees a hole in the probe sequence and gives no
	// verdict for that window.
	inputQueueLen = 4096

	// advanceInterval is how often the engine checks for settled windows.
	advanceInterval = time.Second

	// incompleteLogPeriod and incompleteLogWindows pace the warning about
	// windows without a verdict: at most one line per period and local
	// RNIC, and only when that many windows were incomplete since the last
	// line. One incomplete window is normal (the first window after the
	// start, a single dropped result) and not worth a line.
	incompleteLogPeriod  = time.Minute
	incompleteLogWindows = 3

	// unjudgedLogPeriod paces the warning about destinations without a
	// verdict (see warnUnjudged): one line per period and local RNIC while
	// the condition lasts.
	unjudgedLogPeriod = 10 * time.Minute
)

// incompleteReport is what the service last logged about the incomplete
// windows of one local RNIC.
type incompleteReport struct {
	at                    time.Time
	incomplete, evaluated uint64
}

// Sink receives the encoded events. Publish must not block.
type Sink interface {
	Publish(line []byte)
}

// CandidateSink receives the complete candidate set of one local RNIC
// whenever it changes.
type CandidateSink func(sourceGID [16]byte, candidates []Candidate)

// ResolveSink receives the destinations whose responder the engine wants
// resolved again. It must not block.
type ResolveSink func(requests []ResolveRequest)

// Service runs an Engine on one goroutine: it feeds it the probe results the
// agent offers, advances it on a ticker, publishes its advisories and hands
// its candidate labels to the probers.
type Service struct {
	engine     *Engine
	in         chan *probe.ProbeResult
	sink       Sink
	candidates CandidateSink
	resolve    ResolveSink
	// interval is how often the engine is advanced (see SetAdvanceInterval).
	interval time.Duration
	logger   zerolog.Logger

	// dropped counts the offered results dropped because the queue was full.
	dropped atomic.Uint64
	// incomplete is the last report per local RDMA device (see
	// warnIncomplete); only the engine goroutine uses it.
	incomplete map[string]incompleteReport
	// unjudged is the time of the last warning about destinations without
	// a verdict, per local RDMA device; only the engine goroutine uses it.
	unjudged map[string]time.Time

	statsMu sync.Mutex
	stats   Stats

	startOnce sync.Once
	stopOnce  sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewService creates a service for engine. sink and candidates may be nil.
func NewService(engine *Engine, sink Sink, candidates CandidateSink) *Service {
	return &Service{
		engine:     engine,
		in:         make(chan *probe.ProbeResult, inputQueueLen),
		sink:       sink,
		candidates: candidates,
		interval:   advanceInterval,
		incomplete: make(map[string]incompleteReport),
		unjudged:   make(map[string]time.Time),
		logger:     log.With().Str("component", "path_healing").Logger(),
		stats:      newStats(),
		stopCh:     make(chan struct{}),
	}
}

// SetAdvanceInterval changes how often the engine checks for settled
// windows (one second by default). The interval must not exceed the
// engine's window: the engine keeps the data of a window only until shortly
// after the window should have been evaluated, and a window evaluated late
// gets no verdict. The agent keeps the default, which is below the shortest
// window its configuration accepts; tests with short windows shorten it.
// Call it before Start.
func (s *Service) SetAdvanceInterval(d time.Duration) {
	s.interval = d
}

// SetResolveSink sets the receiver of the engine's requests to resolve a
// destination again (see ResolveRequest). Without one the requests are
// dropped and a destination whose agent restarted is resolved at the
// agent's periodic refresh only. Call it before Start.
func (s *Service) SetResolveSink(sink ResolveSink) {
	s.resolve = sink
}

// Offer hands one probe result to the engine without blocking; it reports
// false when the queue was full and the result was dropped. It is safe for
// concurrent use and may be called after Stop.
func (s *Service) Offer(r *probe.ProbeResult) bool {
	select {
	case s.in <- r:
		return true
	default:
		s.dropped.Add(1)
		return false
	}
}

// Start launches the engine goroutine. It runs until Stop or ctx is done.
func (s *Service) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.wg.Add(1)
		go s.run(ctx)
	})
}

// Stop ends the engine goroutine and waits for it. Safe to call more than
// once and without Start.
func (s *Service) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.wg.Wait()
}

func (s *Service) run(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case r := <-s.in:
			s.engine.Observe(r)
		case now := <-ticker.C:
			s.advance(now)
		}
	}
}

// advance runs one engine step and delivers what it produced.
func (s *Service) advance(now time.Time) {
	out := s.engine.Advance(now)
	for i := range out.Advisories {
		adv := &out.Advisories[i]
		line, err := EncodeAdvisory(*adv)
		if err != nil {
			// Unreachable by construction (every string and list is
			// bounded); an advisory that cannot be encoded is not sent.
			s.logger.Error().Err(err).Uint64("seq", adv.Seq).Msg("Cannot encode path healing advisory; dropped")
			continue
		}
		// GIDs stay out of the default log level, as in the rest of the
		// agent; the event itself carries them.
		s.logger.Info().
			Uint64("seq", adv.Seq).
			Str("advice", adv.Advice).
			Str("reason", adv.Reason).
			Str("source_rdma_device", adv.Source.RdmaDevice).
			Str("source_tor", adv.Source.Tor).
			Str("target_tor", adv.Destination.Tor).
			Str("target_hostname", adv.Destination.Hostname).
			Uint32("flow_label", adv.Flow.FlowLabel).
			Str("cause", adv.Flow.Cause).
			Int("alternates", len(adv.Alternates)).
			Msg("Path healing advisory")
		if s.sink != nil {
			s.sink.Publish(line)
		}
	}
	if s.candidates != nil {
		for gid, list := range out.Candidates {
			s.candidates(gid, list)
		}
	}
	if len(out.Resolve) > 0 {
		// At most one line per engine step, and the engine asks for a
		// destination again only after a growing number of windows.
		s.logger.Info().
			Int("destinations", len(out.Resolve)).
			Bool("forwarded", s.resolve != nil).
			Msg("Probes along traced flows are not answered by the responder they are sent to; resolving the destinations again")
		if s.resolve != nil {
			s.resolve(out.Resolve)
		}
	}
	stats := s.engine.Stats()
	s.warnIncomplete(now, &stats)
	s.warnUnjudged(now, &stats)
	s.statsMu.Lock()
	s.stats = stats
	s.statsMu.Unlock()
}

// warnIncomplete says in the log that windows of a local RNIC got no
// verdict because probe results were missing. While that lasts, path
// healing gives no advice for the flows of that RNIC, and without this line
// only a counter would show it.
//
// A result is missing when it was dropped on its way to the engine. The
// usual cause is a burst: the prober reports the probes that timed out in a
// sweep every 10 s, and when more of them time out at once than its result
// queue of 1024 holds (about 100 lost probes per second on one RNIC), it
// drops the rest.
func (s *Service) warnIncomplete(now time.Time, stats *Stats) {
	for device, d := range stats.Devices {
		last := s.incomplete[device]
		if d.WindowsIncomplete-last.incomplete < incompleteLogWindows || (!last.at.IsZero() && now.Sub(last.at) < incompleteLogPeriod) {
			continue
		}
		s.logger.Warn().
			Str("source_rdma_device", device).
			Uint64("windows_incomplete", d.WindowsIncomplete-last.incomplete).
			Uint64("windows_evaluated", d.WindowsEvaluated-last.evaluated).
			Msg("Path healing has no verdict for windows of this RNIC: probe results were missing (dropped before they reached the engine)")
		s.incomplete[device] = incompleteReport{at: now, incomplete: d.WindowsIncomplete, evaluated: d.WindowsEvaluated}
	}
}

// warnUnjudged says in the log that destinations of a local RNIC have had
// no verdict for five minutes or more because the probes toward them go to
// different responder queue pairs: the cluster-monitoring pinglist names one
// queue pair for the destination and service tracing another, and they do
// not converge. Every path of such a destination is unknown, so its flows
// get no advice, and without this line nothing would say so.
func (s *Service) warnUnjudged(now time.Time, stats *Stats) {
	for device, d := range stats.Devices {
		if d.DestinationsUnjudged == 0 {
			continue
		}
		if last, ok := s.unjudged[device]; ok && now.Sub(last) < unjudgedLogPeriod {
			continue
		}
		s.logger.Warn().
			Str("source_rdma_device", device).
			Int("destinations", d.DestinationsUnjudged).
			Msg("Path healing has no verdict for destinations of this RNIC: for five minutes or more the probes toward them went to more than one responder queue pair, or not to the one that answers (the pinglist and service tracing resolve them differently)")
		s.unjudged[device] = now
	}
}

// Stats returns the engine statistics as of the last step. Safe for
// concurrent use.
func (s *Service) Stats() Stats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return s.stats.clone()
}

// InputDropped returns how many offered results were dropped because the
// engine's queue was full.
func (s *Service) InputDropped() uint64 {
	return s.dropped.Load()
}
