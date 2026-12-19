package telemetry

import (
	"fmt"
	"testing"

	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/testutil/otelmetrics"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// serviceProbeMetrics are the service instruments a successful probe
// exports (probe_failed_total has no data point until a failure).
var serviceProbeMetrics = []string{
	"rpingmesh.service.probe_total", "rpingmesh.service.probe_success_total",
	"rpingmesh.service.network_rtt_ns", "rpingmesh.service.prober_delay_ns",
	"rpingmesh.service.responder_delay_ns",
}

func serviceResult() *probe.ProbeResult {
	r := successfulResult("host-b", "mlx5_1", "ens2f0", false)
	r.PinglistType = probe.PinglistServiceTracing
	return r
}

// TestRecordProbeResult_ServiceTracingSeparateInstruments verifies that a
// service-tracing probe is recorded on the rpingmesh.service.* instruments
// only: never on the default cluster instruments, never on the
// destination-RNIC ones.
func TestRecordProbeResult_ServiceTracingSeparateInstruments(t *testing.T) {
	rm := recordAndCollect(t,
		[]Option{WithServiceTracing(true), WithTargetRnicLabels(TargetRnicLabels{Enabled: true, Histograms: true})},
		serviceResult(), successfulResult("host-c", "mlx5_2", "ens3f0", false))

	for _, name := range serviceProbeMetrics {
		if otelmetrics.Find(rm, name) == nil {
			t.Errorf("%s was not exported", name)
		}
	}
	if got := otelmetrics.Total(t, rm, "rpingmesh.service.probe_total"); got != 1 {
		t.Errorf("rpingmesh.service.probe_total = %d, want 1", got)
	}
	if got := otelmetrics.Total(t, rm, "rpingmesh.probe_total"); got != 1 {
		t.Errorf("rpingmesh.probe_total = %d, want 1 (the cluster probe only)", got)
	}
	if got := otelmetrics.Total(t, rm, "rpingmesh.target_rnic.probe_total"); got != 1 {
		t.Errorf("rpingmesh.target_rnic.probe_total = %d, want 1 (the cluster probe only)", got)
	}
	for _, set := range otelmetrics.DataPointAttrs(t, rm, "rpingmesh.service.probe_total") {
		if !otelmetrics.HasAttributes(set, map[string]string{
			"source_tor": "tor-a", "target_tor": "tor-a", "source_rdma_device": "mlx5_0", "source_netdev": "ens1f0",
		}) || hasTargetRnicLabels(set) {
			t.Errorf("service probe attributes = %v", set.ToSlice())
		}
	}
}

// TestRecordProbeResult_ServiceTracingWithoutOption verifies that without
// WithServiceTracing a service-tracing probe is recorded nowhere.
func TestRecordProbeResult_ServiceTracingWithoutOption(t *testing.T) {
	rm := recordAndCollect(t, nil, serviceResult())
	if m := otelmetrics.Find(rm, "rpingmesh.service.probe_total"); m != nil {
		t.Error("rpingmesh.service.probe_total exported without WithServiceTracing")
	}
	if m := otelmetrics.Find(rm, "rpingmesh.probe_total"); m != nil {
		t.Error("a service-tracing probe leaked into rpingmesh.probe_total")
	}
}

// TestRecordProbeResult_ServiceTracingFailure verifies the failure path of
// the service instruments carries the reason like the default ones.
func TestRecordProbeResult_ServiceTracingFailure(t *testing.T) {
	r := serviceResult()
	r.Success = false
	r.FailureReason = probe.FailureTimeout
	rm := recordAndCollect(t, []Option{WithServiceTracing(true)}, r)
	by := otelmetrics.TotalByAttr(t, rm, "rpingmesh.service.probe_failed_total", "reason")
	if by["timeout"] != 1 {
		t.Errorf("rpingmesh.service.probe_failed_total by reason = %v, want timeout=1", by)
	}
}

func gaugeValues(t *testing.T, rm *metricdata.ResourceMetrics, name string) map[string]int64 {
	t.Helper()
	m := otelmetrics.Find(rm, name)
	if m == nil {
		t.Fatalf("%s was not exported", name)
	}
	g, ok := m.Data.(metricdata.Gauge[int64])
	if !ok {
		t.Fatalf("%s is %T, want Gauge[int64]", name, m.Data)
	}
	out := make(map[string]int64, len(g.DataPoints))
	for _, dp := range g.DataPoints {
		out[attrKey(dp.Attributes)] = dp.Value
	}
	return out
}

func attrKey(set attribute.Set) string {
	return set.Encoded(attribute.DefaultEncoder())
}

// TestRegisterServiceTracingCallback verifies the tracer gauges and counters
// report the sample's values with bounded attributes.
func TestRegisterServiceTracingCallback(t *testing.T) {
	mc, reader := newTestCollector(t, WithServiceTracing(true))
	sample := ServiceTracingSample{
		Active:     true,
		UnboundQPs: map[string]int{"mlx5_0": 4},
		Devices: []ServiceTracingDevice{
			{RdmaDevice: "mlx5_0", Connections: 9, FlowsProbed: 2, FlowsUnresolved: 1, FlowsLocal: 4, FlowsFamilyMismatch: 3},
			{RdmaDevice: "", Connections: 1},
		},
		Creates: 10, Connects: 5, Resets: 1, Destroys: 4, ContextCloses: 2, UnknownQPs: 7,
		RingBufferDropped: 3, ParseErrors: 2, DecodeErrors: 1,
	}
	if err := mc.RegisterServiceTracingCallback(func() ServiceTracingSample { return sample }); err != nil {
		t.Fatalf("RegisterServiceTracingCallback: %v", err)
	}
	rm := otelmetrics.Collect(t, reader)

	if got := gaugeValues(t, rm, "rpingmesh.agent.service_trace_active"); got[attrKey(*attribute.EmptySet())] != 1 {
		t.Errorf("service_trace_active = %v, want 1", got)
	}
	unbound := gaugeValues(t, rm, "rpingmesh.agent.service_qps_unbound")
	if unbound[attrKey(attribute.NewSet(attribute.String("source_rdma_device", "mlx5_0")))] != 4 {
		t.Errorf("service_qps_unbound = %v", unbound)
	}
	conns := gaugeValues(t, rm, "rpingmesh.agent.service_connections")
	if conns[attrKey(attribute.NewSet(attribute.String("source_rdma_device", "mlx5_0")))] != 9 ||
		conns[attrKey(attribute.NewSet(attribute.String("source_rdma_device", unspecifiedDeviceLabel)))] != 1 {
		t.Errorf("service_connections = %v", conns)
	}
	flows := gaugeValues(t, rm, "rpingmesh.agent.service_flows")
	// Each state is its own series, so a flow to the same host is not
	// counted as a remote without an agent.
	for state, want := range map[string]int64{"probed": 2, "unresolved": 1, "local": 4, "family_mismatch": 3} {
		key := attrKey(attribute.NewSet(attribute.String("source_rdma_device", "mlx5_0"), attribute.String("state", state)))
		if got, ok := flows[key]; !ok || got != want {
			t.Errorf("service_flows{state=%s} = %d (present %v), want %d; all: %v", state, got, ok, want, flows)
		}
	}
	events := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.service_trace_events_total", "kind")
	for kind, want := range map[string]int64{"create": 10, "connect": 5, "reset": 1, "destroy": 4, "context_close": 2, "unknown_qp": 7} {
		if events[kind] != want {
			t.Errorf("service_trace_events_total{kind=%s} = %d, want %d", kind, events[kind], want)
		}
	}
	dropped := otelmetrics.TotalByAttr(t, rm, "rpingmesh.agent.service_trace_dropped_total", "reason")
	for reason, want := range map[string]int64{"ring_buffer": 3, "parse": 2, "decode": 1} {
		if dropped[reason] != want {
			t.Errorf("service_trace_dropped_total{reason=%s} = %d, want %d", reason, dropped[reason], want)
		}
	}
}

// TestRegisterServiceTracingCallback_RequiresOption verifies the callback
// cannot be registered without the service instruments.
func TestRegisterServiceTracingCallback_RequiresOption(t *testing.T) {
	mc, _ := newTestCollector(t)
	if err := mc.RegisterServiceTracingCallback(func() ServiceTracingSample { return ServiceTracingSample{} }); err == nil {
		t.Fatal("expected an error without WithServiceTracing")
	}
}

func TestUnboundQPsHaveOnlyDeviceLabels(t *testing.T) {
	mc, reader := newTestCollector(t, WithServiceTracing(true), WithServiceLabels([]string{"training"}))
	if err := mc.RegisterServiceTracingCallback(func() ServiceTracingSample {
		return ServiceTracingSample{Active: true, UnboundQPs: map[string]int{"mlx5_0": 4}}
	}); err != nil {
		t.Fatal(err)
	}
	rm := otelmetrics.Collect(t, reader)
	g := otelmetrics.Find(rm, "rpingmesh.agent.service_qps_unbound").Data.(metricdata.Gauge[int64])
	if len(g.DataPoints) != 1 {
		t.Fatalf("unbound QP data points = %v", g.DataPoints)
	}
	for _, dp := range g.DataPoints {
		attrs := dp.Attributes
		if attrs.Len() != 1 || !otelmetrics.HasAttributes(attrs, map[string]string{"source_rdma_device": "mlx5_0"}) {
			t.Fatalf("unbound QP attributes = %v", attrs.ToSlice())
		}
	}
}

// With 512 active device/service pairs, emitting four states unconditionally
// would overflow the SDK's default 2000-series limit even with no exclusions.
func TestServiceFlowsCardinality(t *testing.T) {
	var sample ServiceTracingSample
	var labels []string
	for i := range 64 {
		service := fmt.Sprintf("service-%d", i)
		labels = append(labels, service)
		for j := range 8 {
			sample.Devices = append(sample.Devices, ServiceTracingDevice{
				RdmaDevice: fmt.Sprintf("mlx5_%d", j), Service: service, Connections: 1, FlowsProbed: 1,
			})
		}
	}
	mc, reader := newTestCollectorOn(t, []sdkmetric.Option{sdkmetric.WithCardinalityLimit(2000)},
		WithServiceTracing(true), WithServiceLabels(labels))
	if err := mc.RegisterServiceTracingCallback(func() ServiceTracingSample { return sample }); err != nil {
		t.Fatal(err)
	}
	flows := gaugeValues(t, otelmetrics.Collect(t, reader), "rpingmesh.agent.service_flows")
	if len(flows) != 2*len(sample.Devices) {
		t.Fatalf("got %d series, want only probed and unresolved for each pair", len(flows))
	}
	for _, d := range sample.Devices {
		for state, want := range map[string]int64{"probed": 1, "unresolved": 0} {
			key := attrKey(attribute.NewSet(attribute.String("source_rdma_device", d.RdmaDevice),
				attribute.String("service", d.Service), attribute.String("state", state)))
			if got, ok := flows[key]; !ok || got != want {
				t.Fatalf("%s = %d (present %v), want %d", key, got, ok, want)
			}
		}
	}
}
