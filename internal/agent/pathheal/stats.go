package pathheal

// Stats is a snapshot of the engine's counters and gauges for the agent's
// metrics. Every key is bounded: device names by the local RNICs, ToR pairs
// by the fabric's ToRs, outcomes by the fixed advice and reason values. No
// GID, flow label or destination RNIC is a key.
type Stats struct {
	// Devices is keyed by the local RDMA device name.
	Devices map[string]*DeviceStats
	// Advisories counts the advisories by outcome.
	Advisories map[AdvisoryKey]uint64
	// ResultsUnusable counts results without a send time and ResultsLate the
	// ones that arrived after their window was evaluated.
	ResultsUnusable uint64
	ResultsLate     uint64
	// WindowsSkipped counts windows the engine could not evaluate because
	// it was not run for longer than it keeps data.
	WindowsSkipped uint64
}

// DeviceStats holds the per-RNIC values.
type DeviceStats struct {
	// WindowsEvaluated counts the windows whose results were complete and
	// WindowsIncomplete the ones with a missing result, in which no path of
	// the RNIC got a verdict.
	WindowsEvaluated  uint64
	WindowsIncomplete uint64
	// ResultsUntracked counts results ignored because MaxPaths was reached.
	ResultsUntracked uint64
	// Gauges: the tracked paths, how many of them are traced flows, how
	// many of those are degraded, and the candidate labels being probed.
	Paths          int
	Flows          int
	FlowsDegraded  int
	CandidatePaths int
	// DestinationsUnjudged is the number of destinations that have had no
	// verdict for five minutes or more because the probes toward them go to
	// more than one responder queue pair, or not to the one that answers.
	DestinationsUnjudged int
}

// AdvisoryKey identifies one advisory counter. Outcome is AdviceSteer or,
// for AdviceNone, the reason.
type AdvisoryKey struct {
	Device    string
	SourceTor string
	TargetTor string
	Outcome   string
}

func newStats() Stats {
	return Stats{Devices: make(map[string]*DeviceStats), Advisories: make(map[AdvisoryKey]uint64)}
}

func (s *Stats) device(name string) *DeviceStats {
	d := s.Devices[name]
	if d == nil {
		d = &DeviceStats{}
		s.Devices[name] = d
	}
	return d
}

func (s *Stats) countAdvisory(device, sourceTor, targetTor, advice, reason string) {
	outcome := reason
	if advice == AdviceSteer {
		outcome = AdviceSteer
	}
	s.Advisories[AdvisoryKey{Device: device, SourceTor: sourceTor, TargetTor: targetTor, Outcome: outcome}]++
}

// clone returns a copy that shares nothing with s.
func (s *Stats) clone() Stats {
	out := *s
	out.Devices = make(map[string]*DeviceStats, len(s.Devices))
	for name, d := range s.Devices {
		c := *d
		out.Devices[name] = &c
	}
	out.Advisories = make(map[AdvisoryKey]uint64, len(s.Advisories))
	for k, v := range s.Advisories {
		out.Advisories[k] = v
	}
	return out
}

// refreshGauges recomputes the gauges from the engine's state.
func (e *Engine) refreshGauges() {
	for _, d := range e.stats.Devices {
		d.Paths, d.Flows, d.FlowsDegraded, d.CandidatePaths, d.DestinationsUnjudged = 0, 0, 0, 0, 0
	}
	for _, rn := range e.rnics {
		d := e.stats.device(rn.device)
		d.CandidatePaths += rn.candidatePaths
		for _, pair := range rn.pairs {
			if pair.unjudged >= e.unjudgedWins {
				d.DestinationsUnjudged++
			}
			for _, p := range pair.paths {
				d.Paths++
				if w := p.slot(p.lastSeen); w == nil || !w.service {
					continue
				}
				d.Flows++
				if e.degraded(p) {
					d.FlowsDegraded++
				}
			}
		}
	}
}

// Stats returns a snapshot of the engine's statistics.
func (e *Engine) Stats() Stats {
	return e.stats.clone()
}
