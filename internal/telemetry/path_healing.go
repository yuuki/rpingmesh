package telemetry

import (
	"context"
	"fmt"

	"github.com/yuuki/rpingmesh/internal/probe"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// WithPathHealing registers the rpingmesh.agent.path_healing_* instruments
// (see RegisterPathHealingCallback). Without it none of them exists, so an
// agent with path healing disabled exports no series for it.
func WithPathHealing(enabled bool) Option {
	return func(o *collectorOptions) {
		o.pathHealing = enabled
	}
}

// pathHealingInstruments are the instruments of the path healing engine and
// its event socket. Their attributes follow the rule of the other
// instruments: the local RNIC and ToRs, never a GID, a flow label or a
// destination RNIC.
type pathHealingInstruments struct {
	active          metric.Int64ObservableGauge
	consumers       metric.Int64ObservableGauge
	paths           metric.Int64ObservableGauge
	flows           metric.Int64ObservableGauge
	candidateLabels metric.Int64ObservableGauge
	windows         metric.Int64ObservableCounter
	advisories      metric.Int64ObservableCounter
	events          metric.Int64ObservableCounter
	resultsDropped  metric.Int64ObservableCounter
}

func newPathHealingInstruments(r *instrumentRegistrar) *pathHealingInstruments {
	return &pathHealingInstruments{
		active: r.gauge("rpingmesh.agent.path_healing_active",
			"Whether the path healing event socket is listening (1) or path healing is degraded (0)", "1"),
		consumers: r.gauge("rpingmesh.agent.path_healing_consumers",
			"Consumers connected to the path healing event socket", "{consumer}"),
		paths: r.gauge("rpingmesh.agent.path_healing_paths",
			"Paths (local RNIC, remote RNIC, flow label) the path healing engine tracks", "{path}"),
		flows: r.gauge("rpingmesh.agent.path_healing_flows",
			"Traced service flows the path healing engine tracks, by whether their path is degraded", "{flow}"),
		candidateLabels: r.gauge("rpingmesh.agent.path_healing_candidate_labels",
			"Candidate flow labels being probed to find healthy alternates", "{label}"),
		windows: r.observableCounter("rpingmesh.agent.path_healing_windows_total",
			"Evaluation windows of a local RNIC, by whether every probe result arrived (evaluated) or one was missing (incomplete, no verdict)", "{window}"),
		advisories: r.observableCounter("rpingmesh.agent.path_healing_advisories_total",
			"Path healing advisories, by outcome: steer, or the reason no steering is advised", "{advisory}"),
		events: r.observableCounter("rpingmesh.agent.path_healing_events_total",
			"Deliveries of path healing advisories to consumers, by result", "{event}"),
		resultsDropped: r.observableCounter("rpingmesh.agent.path_healing_results_dropped_total",
			"Probe results the path healing engine could not use, by reason", "{result}"),
	}
}

// PathHealingDevice is the path healing state of one local RNIC.
type PathHealingDevice struct {
	RdmaDevice string
	// Paths are the tracked (remote RNIC, flow label) pairs, Flows the ones
	// that are traced service flows, FlowsDegraded the flows degraded over
	// the configured number of windows, and CandidateLabels the extra labels
	// being probed.
	Paths           int
	Flows           int
	FlowsDegraded   int
	CandidateLabels int
	// Cumulative: evaluated and incomplete windows, and results ignored
	// because the path bound was reached.
	WindowsEvaluated  uint64
	WindowsIncomplete uint64
	ResultsUntracked  uint64
}

// PathHealingAdvisories is the cumulative number of advisories of one
// outcome ("steer", or the reason of an advisory that advises no steering)
// between a local RNIC's ToR and a destination ToR.
type PathHealingAdvisories struct {
	RdmaDevice string
	SourceTor  string
	TargetTor  string
	Outcome    string
	Count      uint64
}

// PathHealingSample is one reading of the path healing state for
// RegisterPathHealingCallback. The counters are cumulative.
type PathHealingSample struct {
	// Active is true while the event socket is listening.
	Active     bool
	Consumers  int
	Devices    []PathHealingDevice
	Advisories []PathHealingAdvisories
	// Deliveries of advisories: written to a consumer, dropped because a
	// consumer's queue was full, or published while nobody was connected.
	EventsDelivered  uint64
	EventsDropped    uint64
	EventsUnconsumed uint64
	// Probe results the engine did not get or could not place: its input
	// queue was full, they arrived after their window was evaluated, or
	// they carried no send time.
	ResultsQueueFull uint64
	ResultsLate      uint64
	ResultsUnusable  uint64
}

// RegisterPathHealingCallback registers an OTel callback reporting the path
// healing state: rpingmesh.agent.path_healing_active and _consumers; per
// source_rdma_device _paths, _flows (by state degraded/other),
// _candidate_labels and _windows_total (by result evaluated/incomplete);
// _advisories_total by source_rdma_device, source_tor, target_tor and
// outcome; _events_total by result; _results_dropped_total by reason. read
// must be cheap; it runs once per collection cycle. It is an error to call
// this without WithPathHealing.
func (mc *MetricsCollector) RegisterPathHealingCallback(read func() PathHealingSample) error {
	ph := mc.pathHealing
	if ph == nil {
		return fmt.Errorf("path healing instruments are not registered")
	}
	_, err := mc.meter.RegisterCallback(
		func(_ context.Context, o metric.Observer) error {
			s := read()
			var active int64
			if s.Active {
				active = 1
			}
			o.ObserveInt64(ph.active, active)
			o.ObserveInt64(ph.consumers, int64(s.Consumers))

			var untracked uint64
			for _, d := range s.Devices {
				dev := []attribute.KeyValue{attribute.String("source_rdma_device", deviceMetricLabel(d.RdmaDevice))}
				attrs := metric.WithAttributes(dev...)
				o.ObserveInt64(ph.paths, int64(d.Paths), attrs)
				o.ObserveInt64(ph.candidateLabels, int64(d.CandidateLabels), attrs)
				o.ObserveInt64(ph.flows, int64(d.FlowsDegraded), withAttribute(dev, "state", "degraded"))
				o.ObserveInt64(ph.flows, int64(d.Flows-d.FlowsDegraded), withAttribute(dev, "state", "other"))
				o.ObserveInt64(ph.windows, int64(d.WindowsEvaluated), withAttribute(dev, "result", "evaluated"))
				o.ObserveInt64(ph.windows, int64(d.WindowsIncomplete), withAttribute(dev, "result", "incomplete"))
				untracked += d.ResultsUntracked
			}
			for _, a := range s.Advisories {
				o.ObserveInt64(ph.advisories, int64(a.Count), metric.WithAttributes(
					attribute.String("source_rdma_device", deviceMetricLabel(a.RdmaDevice)),
					attribute.String("source_tor", probe.TorMetricLabel(a.SourceTor)),
					attribute.String("target_tor", probe.TorMetricLabel(a.TargetTor)),
					attribute.String("outcome", a.Outcome),
				))
			}
			for _, e := range []labelledCount{
				{"delivered", s.EventsDelivered}, {"dropped", s.EventsDropped}, {"unconsumed", s.EventsUnconsumed},
			} {
				o.ObserveInt64(ph.events, int64(e.n), metric.WithAttributes(attribute.String("result", e.label)))
			}
			for _, e := range []labelledCount{
				{"queue_full", s.ResultsQueueFull}, {"untracked", untracked}, {"late", s.ResultsLate}, {"unusable", s.ResultsUnusable},
			} {
				o.ObserveInt64(ph.resultsDropped, int64(e.n), metric.WithAttributes(attribute.String("reason", e.label)))
			}
			return nil
		},
		ph.active, ph.consumers, ph.paths, ph.flows, ph.candidateLabels, ph.windows, ph.advisories, ph.events, ph.resultsDropped,
	)
	if err != nil {
		return fmt.Errorf("register path healing callback: %w", err)
	}
	return nil
}
