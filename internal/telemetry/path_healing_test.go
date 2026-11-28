package telemetry

import (
	"sort"
	"strings"
	"testing"

	"github.com/yuuki/rpingmesh/internal/testutil/otelmetrics"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// metricNames returns the names of every exported metric.
func metricNames(rm *metricdata.ResourceMetrics) []string {
	var names []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			names = append(names, m.Name)
		}
	}
	sort.Strings(names)
	return names
}

// TestPathHealing_NoInstrumentsUnlessEnabled is the telemetry part of "off
// by default changes nothing": without WithPathHealing no path healing
// instrument exists, whatever else is enabled, and the callback cannot be
// registered.
func TestPathHealing_NoInstrumentsUnlessEnabled(t *testing.T) {
	mc, reader := newTestCollector(t, WithServiceTracing(true), WithTargetRnicLabels(TargetRnicLabels{Enabled: true, Histograms: true}))
	if err := mc.RegisterServiceTracingCallback(func() ServiceTracingSample { return ServiceTracingSample{Active: true} }); err != nil {
		t.Fatal(err)
	}
	mc.RecordProbeResult(serviceResult(), nil, "tor-a")
	for _, name := range metricNames(otelmetrics.Collect(t, reader)) {
		if strings.Contains(name, "path_healing") {
			t.Errorf("%s exported without WithPathHealing", name)
		}
	}
	if mc.pathHealing != nil {
		t.Error("path healing instruments registered without WithPathHealing")
	}
	if err := mc.RegisterPathHealingCallback(func() PathHealingSample { return PathHealingSample{} }); err == nil {
		t.Error("RegisterPathHealingCallback succeeded without WithPathHealing")
	}
}

// TestRegisterPathHealingCallback verifies the values and that every
// attribute is one of the bounded ones: the local RNIC, ToRs and fixed
// enumerations, never a GID, a flow label or a destination RNIC.
func TestRegisterPathHealingCallback(t *testing.T) {
	mc, reader := newTestCollector(t, WithPathHealing(true))
	sample := PathHealingSample{
		Active: true, Consumers: 2,
		Devices: []PathHealingDevice{
			{RdmaDevice: "mlx5_0", Paths: 9, Flows: 5, FlowsDegraded: 2, CandidateLabels: 4, WindowsEvaluated: 100, WindowsIncomplete: 3, ResultsUntracked: 7},
			{RdmaDevice: "", Paths: 1, Flows: 1, ResultsUntracked: 1},
		},
		Advisories: []PathHealingAdvisories{
			{RdmaDevice: "mlx5_0", SourceTor: "tor-a", TargetTor: "tor-b", Outcome: "steer", Count: 3},
			{RdmaDevice: "mlx5_0", SourceTor: "tor-a", TargetTor: "", Outcome: "no_healthy_alternate", Count: 1},
		},
		EventsDelivered: 6, EventsDropped: 2, EventsUnconsumed: 1,
		ResultsQueueFull: 11, ResultsLate: 12, ResultsUnusable: 13,
	}
	if err := mc.RegisterPathHealingCallback(func() PathHealingSample { return sample }); err != nil {
		t.Fatalf("RegisterPathHealingCallback: %v", err)
	}
	rm := otelmetrics.Collect(t, reader)

	want := []string{
		"rpingmesh.agent.path_healing_active",
		"rpingmesh.agent.path_healing_advisories_total",
		"rpingmesh.agent.path_healing_candidate_labels",
		"rpingmesh.agent.path_healing_consumers",
		"rpingmesh.agent.path_healing_events_total",
		"rpingmesh.agent.path_healing_flows",
		"rpingmesh.agent.path_healing_paths",
		"rpingmesh.agent.path_healing_results_dropped_total",
		"rpingmesh.agent.path_healing_windows_total",
	}
	var got []string
	for _, name := range metricNames(rm) {
		if strings.Contains(name, "path_healing") {
			got = append(got, name)
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("path healing metrics = %v, want %v", got, want)
	}

	empty := attrKey(*attribute.EmptySet())
	dev := func(name string, extra ...attribute.KeyValue) string {
		return attrKey(attribute.NewSet(append([]attribute.KeyValue{attribute.String("source_rdma_device", name)}, extra...)...))
	}
	if v := gaugeValues(t, rm, "rpingmesh.agent.path_healing_active"); v[empty] != 1 {
		t.Errorf("active = %v", v)
	}
	if v := gaugeValues(t, rm, "rpingmesh.agent.path_healing_consumers"); v[empty] != 2 {
		t.Errorf("consumers = %v", v)
	}
	if v := gaugeValues(t, rm, "rpingmesh.agent.path_healing_paths"); v[dev("mlx5_0")] != 9 || v[dev(unspecifiedDeviceLabel)] != 1 {
		t.Errorf("paths = %v", v)
	}
	if v := gaugeValues(t, rm, "rpingmesh.agent.path_healing_candidate_labels"); v[dev("mlx5_0")] != 4 {
		t.Errorf("candidate_labels = %v", v)
	}
	flows := gaugeValues(t, rm, "rpingmesh.agent.path_healing_flows")
	if flows[dev("mlx5_0", attribute.String("state", "degraded"))] != 2 || flows[dev("mlx5_0", attribute.String("state", "other"))] != 3 {
		t.Errorf("flows = %v", flows)
	}
	if by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.path_healing_windows_total", "result"); by["evaluated"] != 100 || by["incomplete"] != 3 {
		t.Errorf("windows_total = %v", by)
	}
	if by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.path_healing_advisories_total", "outcome"); by["steer"] != 3 || by["no_healthy_alternate"] != 1 {
		t.Errorf("advisories_total = %v", by)
	}
	if by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.path_healing_advisories_total", "target_tor"); by["tor-b"] != 3 || by["unspecified"] != 1 {
		t.Errorf("advisories_total by target_tor = %v", by)
	}
	if by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.path_healing_events_total", "result"); by["delivered"] != 6 || by["dropped"] != 2 || by["unconsumed"] != 1 {
		t.Errorf("events_total = %v", by)
	}
	if by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.path_healing_results_dropped_total", "reason"); by["queue_full"] != 11 || by["untracked"] != 8 || by["late"] != 12 || by["unusable"] != 13 {
		t.Errorf("results_dropped_total = %v", by)
	}

	allowed := map[string]bool{
		"source_rdma_device": true, "source_tor": true, "target_tor": true,
		"state": true, "result": true, "outcome": true, "reason": true,
	}
	for _, name := range want {
		var sets []attribute.Set
		switch data := otelmetrics.Find(rm, name).Data.(type) {
		case metricdata.Gauge[int64]:
			for _, dp := range data.DataPoints {
				sets = append(sets, dp.Attributes)
			}
		case metricdata.Sum[int64]:
			for _, dp := range data.DataPoints {
				sets = append(sets, dp.Attributes)
			}
		default:
			t.Fatalf("%s has unexpected data %T", name, data)
		}
		for _, set := range sets {
			for _, kv := range set.ToSlice() {
				if !allowed[string(kv.Key)] {
					t.Errorf("%s carries attribute %q", name, kv.Key)
				}
			}
		}
	}
}
