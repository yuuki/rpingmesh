package analyzer

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

func TestLocalizationShortWindows(t *testing.T) {
	for _, sec := range []uint64{1, 2, 3, 30} {
		t.Run(fmt.Sprintf("%ds", sec), func(t *testing.T) {
			const spanSize = 4
			st := newEvidenceStore(spanSize, 200000)
			d := sec * 1e9
			start := testBaseStartNs
			for i := uint64(0); i < 60; i++ {
				now := start + (i+1)*d
				o := obs{agent: "a", src: "a", dst: "b", srcTor: "t0", dstTor: "t1", total: 1, failed: 1}
				s := o.summary(0)
				s.WindowDurationMs = uint32(sec * 1000)
				s.WindowStartUnixNs = start + i*d
				st.observe(o.agent, s, now)
				st.prune(now)
				if len(st.windows) > spanSize+extraRetainedWindows {
					t.Fatal("retention cap exceeded")
				}
				if i < 15 {
					continue
				}
				w, _ := st.span(now)
				if len(w) != spanSize {
					t.Fatalf("after %d reports have %d closed windows, want %d", i+1, len(w), spanSize)
				}
				last := w[len(w)-1]
				if last.closedAt(last.endNs() + d + min(closeMarginNs, 2*d) - 1) {
					t.Fatal("closed before the grace period elapsed")
				}
			}
		})
	}
}

// A partial rollout of a refreshed pinglist can last beyond the restart
// exclusion. Only probes to the obsolete queue fail. Without QPN checks,
// the solver confidently names the destination RNIC.
func TestLocalizationStaleResponder(t *testing.T) {
	for _, check := range []bool{false, true} {
		cfg := LocalizationConfig{}
		if check {
			cfg.TargetQPN = func(string, uint64) uint32 { return 2 }
		}
		az, clock := newTestLocalizer(t, cfg, nil)
		start := clock.now()
		const dst = "gid-0-0"
		az.ResponderChanged([]string{dst}, start.Add(-time.Minute), start)
		window := meshWindow(4, 16, 60, func(st, sr, dt, dr int) uint32 {
			if st == 0 && sr <= 8 && dt == 0 && dr == 0 {
				return 60
			}
			return 0
		})
		for w := 5; w < 9; w++ {
			clock.ns = windowEnd(w)
			for _, o := range window {
				if o.srcTor != o.dstTor {
					// One peer per remote ToR.
					if strings.Split(o.src, "-")[2] != strings.Split(o.dst, "-")[2] {
						continue
					}
					o.total = 30
				}
				s := o.summary(w)
				s.TargetQpn = 2
				if o.failed > 0 {
					s.TargetQpn = 1
				}
				az.loc.observe(context.Background(), o.agent, []*controller_agent.PathSummary{s})
			}
		}
		clock.ns = windowClose(8)
		az.loc.evaluate(context.Background())
		fs := az.loc.currentFindings()
		if !check {
			requireLocalized(t, fs, KindLoss, "rnic/"+dst)
			continue
		}
		requireNone(t, fs)
		if got := az.loc.store.stats.staleQPN; got != 4*8 {
			t.Fatalf("refused %d summaries, want 32", got)
		}
	}
}

func TestLocalizationMixedQPNKeepsSLO(t *testing.T) {
	metrics, reader := newTestMetrics(t)
	az, clock := newTestLocalizer(t, LocalizationConfig{TargetQPN: func(string, uint64) uint32 { return 42 }}, metrics)
	clock.ns = windowEnd(0)
	o := obs{agent: "a", src: "a", dst: "b", srcTor: "t0", dstTor: "t1", total: 10, failed: 10}
	for _, qpn := range []uint32{0, 41, 42} {
		s := o.summary(0)
		s.TargetQpn = qpn
		if n := az.Ingest(context.Background(), &controller_agent.ProbeAnalysisReport{AgentId: o.agent, Summaries: []*controller_agent.PathSummary{s}}); n != 1 {
			t.Fatalf("lost SLO violation for QPN %d", qpn)
		}
	}
	points := collectSum(t, reader, "rpingmesh.analyzer.localization_refused_summaries_total").DataPoints
	if len(points) != 1 || points[0].Value != 2 {
		t.Fatalf("refusal metric: %+v", points)
	}
	if reason, _ := points[0].Attributes.Value("reason"); reason.AsString() != RefusedStaleQPN {
		t.Fatalf("refusal reason %v", reason)
	}
	if stats := az.loc.store.stats; stats.accepted != 1 || stats.staleQPN != 2 {
		t.Fatalf("unexpected stats %+v", stats)
	}
}

func TestLocalizationSilentTransitions(t *testing.T) {
	var b bytes.Buffer
	l := newLocalizer(LocalizationConfig{}, nil)
	l.logger = zerolog.New(&b)
	for i, silent := range []bool{false, true, true, false, false} {
		f := Finding{Signal: KindLoss, State: StateLocalized, Suspects: []Suspect{{Component: Component{Kind: ComponentRNIC, GID: "a", Silent: silent}}}}
		b.Reset()
		l.logTransitions([]Finding{f})
		if i == 2 || i == 4 {
			if b.Len() != 0 {
				t.Errorf("duplicate transition %s", b.String())
			}
		} else if !strings.Contains(b.String(), fmt.Sprintf(`"silent":%t`, silent)) || strings.Contains(b.String(), "cleared") {
			t.Errorf("step %d: %s", i, b.String())
		}
	}
}

func TestLocalizationToRMove(t *testing.T) {
	for _, tc := range []struct {
		sequence []string
		kept     int
	}{
		{[]string{"A", "A", "A", "B"}, 1},
		{[]string{"A", "B", "A", "A"}, 2},
		{[]string{"A", "A", "conflict", "A"}, 1},
	} {
		sequence := tc.sequence
		var ws [][]obs
		for i, tor := range sequence {
			a := obs{src: "a", srcTor: tor, dst: "b", dstTor: "C", total: 10}
			b := obs{src: "b", srcTor: "C", dst: "a", dstTor: tor, total: 10}
			if tor == "conflict" {
				a.srcTor = "A"
				b.dstTor = "B"
			}
			if i < len(sequence)-tc.kept {
				a.failed = 5
				b.failed = 5
			}
			ws = append(ws, []obs{a, b, {src: "c", srcTor: "C", dst: "b", dstTor: "C", total: 10}})
		}
		sp := spanOf(t, nil, ws...)
		if len(sp.paths) != 3 {
			t.Fatalf("%v: got %d paths", sequence, len(sp.paths))
		}
		for _, p := range sp.paths {
			want := uint32(tc.kept) * 10
			if sp.rnics[p.src].gid == "c" {
				want = 40
			}
			if p.probes != want || p.failed != 0 {
				t.Errorf("%v: got %+v, want %d clean probes", sequence, p, want)
			}
		}
	}
}

// Exercise the whole evaluation path with one-second reports and the
// default four-window span. Consecutive evaluations must slide, not stall.
func TestLocalizationEvaluatesOneSecondWindows(t *testing.T) {
	az, clock := newTestLocalizer(t, LocalizationConfig{}, nil)
	const second = uint64(time.Second)
	window := lossyTor0()
	for w := 0; w < 20; w++ {
		clock.ns = testBaseStartNs + uint64(w+1)*second
		for _, o := range window {
			s := o.summary(0)
			s.WindowStartUnixNs = clock.ns - second
			s.WindowDurationMs = 1000
			s.ProbeTotal = 2
			s.ProbeFailed = 0
			if o.failed > 0 {
				s.ProbeFailed = 1
			}
			s.ProbeSuccess = s.ProbeTotal - s.ProbeFailed
			az.loc.observe(context.Background(), o.agent, []*controller_agent.PathSummary{s})
		}
		evaluated := az.loc.evaluate(context.Background())
		if w >= 6 {
			if !evaluated {
				t.Fatalf("window %d did not advance the span", w)
			}
			requireLocalized(t, az.loc.currentFindings(), KindLoss, "tor/tor-0")
		}
	}
}
