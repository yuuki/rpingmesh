package analyzer

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

// The tests of this file pin the decision rules of the localizer one by
// one. Each builds, by hand, evidence on which one rule decides the result:
// with the rule's constant changed or the rule removed, the test fails. The
// simulations cover the rules together and would not notice the loss of one.

// link is one path of a hand-built window, between RNIC sr under ToR st and
// RNIC dr under ToR dt, named as meshWindow names them.
func link(st, sr, dt, dr int, total, failed uint32) obs {
	return obs{
		agent: fmt.Sprintf("host-%d-%d", st, sr),
		src:   fmt.Sprintf("gid-%d-%d", st, sr), srcTor: fmt.Sprintf("tor-%d", st),
		dst: fmt.Sprintf("gid-%d-%d", dt, dr), dstTor: fmt.Sprintf("tor-%d", dt),
		total: total, failed: failed,
	}
}

// both is the path and its reverse, with the same counts.
func both(st, sr, dt, dr int, total, failed uint32) []obs {
	return []obs{link(st, sr, dt, dr, total, failed), link(dt, dr, st, sr, total, failed)}
}

// groupsTopology states one rail and the spine group of each ToR:
// groupOf[i] is the group of tor-i.
func groupsTopology(t *testing.T, groupOf ...int) *Topology {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 1\ntors:\n")
	for tor, g := range groupOf {
		fmt.Fprintf(&b, "  tor-%d: {rail: r0, spine_group: g%d}\n", tor, g)
	}
	topo, err := ParseTopology([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return topo
}

func solveLoss(t *testing.T, topo *Topology, windows ...[]obs) []Finding {
	t.Helper()
	findings := localize(spanOf(t, topo, windows...), testParams())
	checkFindingInvariants(t, findings, testParams().minConfidence)
	return findings
}

// TestRule_ThreeRNICPairs pins minFailedPairs and that the two directions
// of a pair count once: an RNIC whose every probe fails on two pairs, in
// both directions (four paths), is not named; on three pairs it is.
func TestRule_ThreeRNICPairs(t *testing.T) {
	healthy := meshWindow(3, 4, 1000, func(int, int, int, int) uint32 { return 0 })
	// gid-0-9 is under tor-0 and has no other paths than the ones below.
	two := append(append([]obs{}, healthy...), both(0, 9, 1, 0, 1000, 300)...)
	two = append(two, both(0, 9, 2, 0, 1000, 300)...)
	requireNone(t, solveLoss(t, nil, repeat(two, 3)...))

	three := append(append([]obs{}, two...), both(0, 9, 1, 1, 1000, 300)...)
	findings := solveLoss(t, nil, repeat(three, 3)...)
	requireLocalized(t, findings, KindLoss, "rnic/gid-0-9")
	if findings[0].Suspects[0].Component.Silent {
		t.Error("an RNIC whose own probes are in the span is marked silent")
	}
}

// TestRule_TwoFailedMembers pins minFailedMembers, and that a component
// that may not be named is no alternative either. All paths of gid-0-0
// fail. Its ToR has a second RNIC, gid-0-1, with one probe per window to
// another ToR, which is delivered: next to nothing against the ToR and its
// uplinks, which explain the events almost as well as the RNIC (1.8 nats
// less). But they have events on one of their two members only, so they are
// no candidates, and the RNIC is named alone with full confidence.
func TestRule_TwoFailedMembers(t *testing.T) {
	var window []obs
	for _, o := range meshWindow(3, 4, 1000, func(int, int, int, int) uint32 { return 0 }) {
		if o.srcTor != "tor-0" && o.dstTor != "tor-0" {
			window = append(window, o)
		}
	}
	for tor := 1; tor <= 2; tor++ {
		for r := 0; r < 4; r++ {
			window = append(window, both(0, 0, tor, r, 1000, 300)...)
		}
	}
	window = append(window, both(0, 1, 1, 0, 1, 0)...)

	findings := solveLoss(t, nil, repeat(window, 3)...)
	requireLocalized(t, findings, KindLoss, "rnic/gid-0-0")
	if conf := findings[0].Suspects[0].Confidence; conf < 0.999 {
		t.Errorf("confidence of the RNIC = %v, want nearly 1: its ToR has events on one member and is no alternative", conf)
	}
}

// wholeToRs returns a window of 8 ToRs of 3 RNICs in which every path of the
// given ToRs loses 2% of 1000 probes.
func wholeToRs(lossy ...int) []obs {
	bad := map[int]bool{}
	for _, tor := range lossy {
		bad[tor] = true
	}
	return meshWindow(8, 3, 1000, func(st, sr, dt, dr int) uint32 {
		if bad[st] || bad[dt] {
			return 20
		}
		return 0
	})
}

// TestRule_TwoSiblingsAtMost pins maxSiblings: two degraded ToRs under one
// spine group are reported one by one; three are folded into one finding
// that names the group and lists them.
func TestRule_TwoSiblingsAtMost(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 0, 0, 0, 0, 1, 1)
	requireLocalized(t, solveLoss(t, topo, repeat(wholeToRs(0, 1), 3)...), KindLoss, "tor/tor-0", "tor/tor-1")

	findings := solveLoss(t, topo, repeat(wholeToRs(0, 1, 2), 3)...)
	f := requireCandidates(t, findings, KindLoss, StateNotLocalizable, "spine_group/g0")
	if got := strings.Join(f.Members, ","); got != "tor-0,tor-1,tor-2" || f.MemberCount != 3 {
		t.Errorf("members = %s (%d), want tor-0,tor-1,tor-2", got, f.MemberCount)
	}
}

// TestRule_HintedSiblingCounts pins the hinted siblings (hintNats and
// hintExcessShare): next to two degraded ToRs, a third ToR of the group
// with an excess of more than a quarter of theirs, on evidence too thin to
// be named, counts as a third sibling. The three are folded.
func TestRule_HintedSiblingCounts(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 0, 0, 0, 0, 1, 1)
	// tor-2 is probed 6 times per path and window; 5 of its paths lose one
	// probe per window: 15 events on 2430 probes, an excess of 0.5% against
	// the 1.9% of tor-0 and tor-1, and 14.7 nats of evidence (17 name it).
	thin := func(weak bool) []obs {
		window := wholeToRs(0, 1)
		for i := range window {
			o := &window[i]
			if o.srcTor != "tor-2" && o.dstTor != "tor-2" {
				continue
			}
			o.total, o.failed = 6, 0
			// gid-2-0 to tor-3, gid-2-1 to tor-4, ... gid-2-1 to tor-7.
			for k := 0; k < 5; k++ {
				if weak && o.src == fmt.Sprintf("gid-2-%d", k%3) && o.dst == fmt.Sprintf("gid-%d-0", 3+k) {
					o.failed = 1
				}
			}
		}
		return window
	}
	requireLocalized(t, solveLoss(t, topo, repeat(thin(false), 3)...), KindLoss, "tor/tor-0", "tor/tor-1")

	findings := solveLoss(t, topo, repeat(thin(true), 3)...)
	f := requireCandidates(t, findings, KindLoss, StateNotLocalizable, "spine_group/g0")
	if got := strings.Join(f.Members, ","); got != "tor-0,tor-1,tor-2" {
		t.Errorf("members = %s, want tor-0,tor-1,tor-2: the third ToR is a hinted sibling", got)
	}
}

// uplinkWindow is a window of two spine groups of two ToRs with three RNICs
// each. Every path between tor-0 and the other group loses 2% of 1000
// probes. tor-1, the sibling of tor-0, has six paths to the other group
// with restProbes probes each, all delivered: the rest of the scope.
func uplinkWindow(restProbes uint32) []obs {
	var window []obs
	for a := 0; a < 3; a++ {
		for b := 0; b < 3; b++ {
			if a != b {
				window = append(window, link(0, a, 0, b, 1000, 0), link(2, a, 3, b, 1000, 0))
			}
			window = append(window, both(0, a, 2, b, 1000, 20)...)
			window = append(window, both(0, a, 3, b, 1000, 20)...)
		}
		window = append(window, both(1, a, 2, a, restProbes, 0)...)
	}
	return window
}

// TestRule_UplinksNeedACleanRestOfScope pins powerNats and aboveShare. The
// uplinks of tor-0 show an excess of 1.9%. A fault above tor-0, seen
// through fewer uplinks, would put half of that on the other paths of the
// spine group. With 900 probes on those paths, that would leave 13.7 nats
// of evidence: fewer than the 21 it takes to conclude from their silence.
// The finding is folded into the group. With 3600 probes (55 nats) the
// silence counts and the uplinks are named.
func TestRule_UplinksNeedACleanRestOfScope(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 1, 1)
	findings := solveLoss(t, topo, repeat(uplinkWindow(50), 3)...)
	f := requireCandidates(t, findings, KindLoss, StateNotLocalizable, "spine_group/g0")
	if got := strings.Join(f.Members, ","); got != "tor-0" {
		t.Errorf("members = %s, want tor-0", got)
	}
	requireLocalized(t, solveLoss(t, topo, repeat(uplinkWindow(200), 3)...), KindLoss, "tor_uplink/tor-0")
}

// TestRule_UplinksUnderALossyScopeAreFolded pins the rule that a ToR's
// uplinks are not named under a scope that is itself part of the
// explanation: every path of the spine group loses 1%, the paths of tor-0
// 3%. A spine fault seen through fewer uplinks at tor-0 looks like this.
func TestRule_UplinksUnderALossyScopeAreFolded(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 0, 0, 1, 1, 1, 1)
	window := meshWindow(8, 3, 1000, func(st, sr, dt, dr int) uint32 {
		switch {
		case st == dt:
			return 0
		case st == 0 || dt == 0:
			return 30
		case st < 4 || dt < 4:
			return 10
		}
		return 0
	})
	findings := solveLoss(t, topo, repeat(window, 3)...)
	for _, f := range findings {
		for _, s := range f.Suspects {
			if s.Component.Kind == ComponentTorUplink || s.Component.Kind == ComponentTor {
				t.Fatalf("a ToR is named under a lossy spine group:%s", describeFindings(findings))
			}
		}
	}
	f := requireCandidates(t, findings, KindLoss, StateLocalized, "spine_group/g0")
	if got := strings.Join(f.Members, ","); got != "tor-0" {
		t.Errorf("members of the group's finding = %q, want tor-0", got)
	}
}

// TestRule_UnansweringRNICsAreNotEvidence pins the direction rule on
// evidence that lasts: for three windows every probe to the RNICs of tor-0
// is lost, from the other ToRs and under tor-0, while the probes these
// RNICs send to the other ToRs are delivered. A failing ToR would lose
// those as well. Nothing is reported, and the RNICs are marked.
func TestRule_UnansweringRNICsAreNotEvidence(t *testing.T) {
	inbound := meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
		if dt == 0 {
			return 1000
		}
		return 0
	})
	sp := spanOf(t, nil, repeat(inbound, 3)...)
	requireNone(t, localize(sp, testParams()))
	if sp.unanswering != 4 {
		t.Errorf("%d RNICs marked as not answering, want the 4 of tor-0", sp.unanswering)
	}

	// The same loss in both directions is the ToR's.
	bothWays := meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
		if dt == 0 || st == 0 {
			return 1000
		}
		return 0
	})
	sp = spanOf(t, nil, repeat(bothWays, 3)...)
	requireLocalized(t, localize(sp, testParams()), KindLoss, "tor/tor-0")
	if sp.unanswering != 0 {
		t.Errorf("%d RNICs marked as not answering under a ToR that fails in both directions", sp.unanswering)
	}

	// An RNIC that sends nothing cannot be told from a failed one: it is
	// named.
	var silent []obs
	for _, o := range inbound {
		if o.srcTor != "tor-0" && (o.dstTor != "tor-0" || o.dst == "gid-0-0") {
			silent = append(silent, o)
		}
	}
	sp = spanOf(t, nil, repeat(silent, 3)...)
	findings := localize(sp, testParams())
	if len(findings) != 1 || findings[0].Suspects[0].Component.GID != "gid-0-0" {
		t.Fatalf("a silent RNIC that does not answer: want it named, got:%s", describeFindings(findings))
	}
	if !findings[0].Suspects[0].Component.Silent {
		t.Error("an RNIC that sent no probes in the span is not marked silent")
	}
}

// TestTallyJudge pins the thresholds of the direction rule: the verdict on
// a set of paths about an excess that other paths show.
func TestTallyJudge(t *testing.T) {
	const baseline, excess = 0.001, 0.1
	for _, tc := range []struct {
		name           string
		probes, failed float64
		want           verdict
	}{
		{"no probes", 0, 0, untestable},
		// 69 probes at 10.1% would lose 6.97: below hintNats even if none is lost.
		{"too few probes to tell", 69, 0, untestable},
		{"just enough probes, none lost", 70, 0, clear},
		{"a quarter of the excess is still clear", 1000, 26, clear},
		{"more than a quarter is carried", 1000, 27, carried},
		{"the full excess is carried", 1000, 101, carried},
		// 100 probes: 10.1 expected, 2 lost is within a quarter, but the
		// difference is only 4.9 nats.
		{"within a quarter, on thin evidence", 100, 2, carried},
	} {
		if got := (tally{probes: tc.probes, failed: tc.failed}).judge(baseline, excess); got != tc.want {
			t.Errorf("%s: judge = %d, want %d", tc.name, got, tc.want)
		}
	}
	if got := (tally{probes: 1000, failed: 1}).excessNats(baseline); got != 0 {
		t.Errorf("excessNats at the baseline = %v, want 0", got)
	}
	// 10 lost of 1000 at a baseline of 1: 10 ln 10 - 9.
	if got, want := (tally{probes: 1000, failed: 10}).excessNats(baseline), 10*math.Log(10)-9; math.Abs(got-want) > 1e-9 {
		t.Errorf("excessNats = %v, want %v", got, want)
	}
}

// TestRule_OwnExcessMustPersist pins the persistence of what a component
// itself explains. Every path between ToRs loses 2% in all four windows (a
// fault the facts do not describe). tor-0 loses another 30% on all of its
// paths in two adjacent windows: a burst. The events on tor-0's paths are
// spread over four windows, but its own excess is not: tor-0 is not named.
func TestRule_OwnExcessMustPersist(t *testing.T) {
	window := func(burst bool) []obs {
		return meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
			var lost uint32
			if st != dt {
				lost = 20
			}
			if burst && (st == 0 || dt == 0) {
				lost += 300
			}
			return lost
		})
	}
	findings := solveLoss(t, nil, window(false), window(true), window(true), window(false))
	for _, f := range findings {
		if f.Suspects[0].Component.Tor == "tor-0" {
			t.Fatalf("tor-0 is named for a burst on top of a lasting fault:%s", describeFindings(findings))
		}
	}
	requireCandidates(t, findings, KindLoss, StateNotLocalizable, "fabric")

	// In three windows the excess persists, and tor-0 is named.
	findings = solveLoss(t, nil, window(false), window(true), window(true), window(true))
	named := false
	for _, f := range findings {
		named = named || (f.State == StateLocalized && f.Suspects[0].Component.identity() == "tor/tor-0")
	}
	if !named {
		t.Errorf("tor-0 is not named for an excess of three windows:%s", describeFindings(findings))
	}
}

// TestRule_RefitDropsWhatOthersExplain pins the drop in refit: a broad
// component that the greedy picked first loses its place once the specific
// components picked after it explain its events.
func TestRule_RefitDropsWhatOthersExplain(t *testing.T) {
	// Two of the four RNICs of tor-0 lose 30% on all of their paths.
	window := meshWindow(3, 4, 1000, func(st, sr, dt, dr int) uint32 {
		if (st == 0 && sr < 2) || (dt == 0 && dr < 2) {
			return 300
		}
		return 0
	})
	s := newSolver(spanOf(t, nil, repeat(window, 3)...), testParams())
	if !s.prepare() {
		t.Fatal("no events")
	}
	tor := s.baseTor // tor-0 is the first ToR of the span
	if s.sp.tors[0].name != "tor-0" {
		t.Fatalf("first ToR of the span is %s", s.sp.tors[0].name)
	}
	order, _ := s.greedy(nil, maxExplanation)
	if len(order) == 0 || order[0] != tor {
		t.Fatalf("the greedy did not pick the ToR first (order %v): the test needs it to", order)
	}
	order, dropped := s.refit(order)
	for _, c := range order {
		if c == tor {
			t.Errorf("the ToR is still part of the explanation after the refit (excess %v, gain %v)", s.theta[tor], s.gain[tor])
		}
	}
	if !dropped || s.selected[tor] {
		t.Errorf("dropped = %v, selected = %v; want the ToR dropped", dropped, s.selected[tor])
	}
}

// TestRule_DispersionDiscountsTheEvidence pins the two uses of the
// dispersion in the confidence: the evidence of a component is its
// likelihood gain divided by the dispersion of its place, and that
// dispersion is at least the dispersion of the other components of the
// explanation that cover the same events.
func TestRule_DispersionDiscountsTheEvidence(t *testing.T) {
	// The paths of tor-0 lose 2% on average, unevenly: every second path
	// loses 4%, the others nothing.
	uneven := meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
		if (st == 0 || dt == 0) && (sr+dr)%2 == 0 {
			return 40
		}
		return 0
	})
	s := newSolver(spanOf(t, nil, repeat(uneven, 3)...), testParams())
	findings := s.solve()
	requireLocalized(t, findings, KindLoss, "tor/tor-0")
	tor := s.baseTor
	phi := s.dispersion(tor, s.theta[tor])
	if phi < 5 {
		t.Fatalf("dispersion of the ToR = %v: the test needs uneven evidence", phi)
	}
	if got, want := findings[0].Suspects[0].EvidenceNats, s.gain[tor]/phi; math.Abs(got-want) > 1e-6*want {
		t.Errorf("EvidenceNats = %v, want the gain %v divided by the dispersion %v = %v", got, s.gain[tor], phi, want)
	}

	// An RNIC of tor-0 covered by the ToR's uneven evidence: its place is
	// discounted by the ToR's dispersion, although its own events (were it
	// in the explanation) spread evenly.
	rnic := int32(-1)
	for i, r := range s.sp.rnics {
		if r.gid == "gid-0-0" {
			rnic = int32(i)
		}
	}
	if got := s.coverDispersion(rnic, rnic); math.Abs(got-phi) > 1e-9 {
		t.Errorf("dispersion covering the RNIC's events = %v, want the ToR's %v", got, phi)
	}
	if got := s.placeDispersion(rnic); got < phi {
		t.Errorf("placeDispersion of the RNIC = %v, want at least the ToR's %v", got, phi)
	}
	if got := s.coverDispersion(tor, tor); got != 1 {
		t.Errorf("dispersion covering the ToR's events, leaving out the ToR = %v, want 1", got)
	}
}

// TestSaturatingAdd pins the counters of a path against wrapping around.
func TestSaturatingAdd(t *testing.T) {
	for _, tc := range []struct{ a, b, want uint32 }{
		{1, 2, 3},
		{math.MaxUint32 - 1, 1, math.MaxUint32},
		{math.MaxUint32 - 1, 2, math.MaxUint32},
		{math.MaxUint32, math.MaxUint32, math.MaxUint32},
		{0, math.MaxUint32, math.MaxUint32},
	} {
		if got := saturatingAdd(tc.a, tc.b); got != tc.want {
			t.Errorf("saturatingAdd(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestEvidenceStore_SpanGoesStale pins when the evidence span is given up:
// three window lengths and the close margin after the newest closed
// window's end, so that a finding does not outlive the agents' reports.
func TestEvidenceStore_SpanGoesStale(t *testing.T) {
	store := newEvidenceStore(4, 100)
	o := obs{agent: "host-a", src: "a", srcTor: "tor-0", dst: "b", dstTor: "tor-1", total: 30}
	store.observe(o.agent, o.summary(0), windowEnd(0))
	last := windowEnd(0) + 3*testWindowNs + closeMarginNs
	if span, _ := store.span(last); len(span) != 1 {
		t.Errorf("span holds %d windows three window lengths after the last report, want 1", len(span))
	}
	if span, _ := store.span(last + 1); len(span) != 0 {
		t.Errorf("span holds %d windows one nanosecond later, want none", len(span))
	}
}

// TestRule_UnevenLossStaysOneComponent checks that loss which differs a
// little between the RNICs of a host, and piles up on some of their paths,
// is one finding on the host. host-x has three RNICs, whose paths lose 1.7%,
// 2.0% and 2.3% on average, and unevenly: half of the paths of each lose 1%
// more than that average, the other half 1% less. No RNIC stands out enough
// to enter the explanation next to the host, and the host is not replaced
// by its RNICs.
func TestRule_UnevenLossStaysOneComponent(t *testing.T) {
	window := meshWindow(3, 4, 1000, func(int, int, int, int) uint32 { return 0 })
	for rnic, mean := range []uint32{17, 20, 23} {
		x := fmt.Sprintf("x-%d", rnic)
		for peer := 0; peer < 12; peer++ {
			lost := mean + 10
			if peer%2 == 1 {
				lost = mean - 10
			}
			in := link(peer/4, peer%4, rnic, 9, 1000, lost)
			in.dst = x
			out := link(rnic, 9, peer/4, peer%4, 1000, lost)
			out.src, out.agent = x, "host-x"
			window = append(window, in, out)
		}
	}
	sp := spanOf(t, nil, repeat(window, 3)...)
	requireLocalized(t, localize(sp, testParams()), KindLoss, "host/host-x")

	// No RNIC stands out enough to enter the explanation next to the host.
	s := newSolver(sp, testParams())
	if !s.prepare() {
		t.Fatal("no events")
	}
	order, _ := s.greedy(nil, maxExplanation)
	if len(sp.hosts) != 1 || len(order) != 1 || order[0] != s.baseHost {
		t.Errorf("the explanation is %v, want the host alone (%d hosts)", order, len(sp.hosts))
	}
}

// TestRule_DirectionIsJudgedPerPathClass pins that the direction rule
// compares probes that cross the same tiers. In both cases one RNIC sends
// most of its probes through tiers the fault does not touch, and is probed
// mostly through the tiers it does. All of its probes together are nearly
// clean, and so are the other probes of the RNICs that probe it; within the
// class of the fault they are not.
func TestRule_DirectionIsJudgedPerPathClass(t *testing.T) {
	// The uplinks of tor-0 are dead: every path between tor-0 and the other
	// ToRs fails, in both directions, and the paths under tor-0 are fine.
	// gid-0-0 sends 3000 probes per window under its ToR, all delivered, and
	// 100 to one RNIC of another ToR, all lost; the 12 RNICs of the other
	// ToRs send it 12 000, all lost. Its probes under the ToR say nothing
	// about the paths that leave it: gid-0-0 is not taken as "not
	// answering", and the uplinks are reported.
	t.Run("under the ToR and beyond it", func(t *testing.T) {
		var window []obs
		for _, o := range meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
			if (st == 0) != (dt == 0) {
				return 1000
			}
			return 0
		}) {
			if o.src == "gid-0-0" && o.dstTor != "tor-0" {
				if o.dst != "gid-1-0" {
					continue
				}
				o.total, o.failed = 100, 100
			}
			window = append(window, o)
		}
		sp := spanOf(t, nil, repeat(window, 3)...)
		findings := localize(sp, testParams())
		if sp.unanswering != 0 {
			t.Errorf("%d RNICs marked as not answering: the probes under the ToR do not vouch for the paths that leave it", sp.unanswering)
		}
		requireLocalized(t, findings, KindLoss, "tor_uplink/tor-0")
	})

	// A core switch drops packets: every path between the two spine groups
	// loses 30%, in both directions, and the paths within a group are fine.
	// gid-0-9 is probed by the six RNICs of the other group (1000 probes
	// each) and sends 100 probes to one of them. It sends 3000 probes within
	// its group, to gid-1-9, which nobody else probes: all delivered. The
	// RNICs of the other group send 10 000 probes each within their group,
	// to gid-2-9 and gid-3-9, all delivered. The probes within a group do
	// not cross the cores and say nothing about the paths that do: no RNIC
	// is taken as "not answering", and the rail is reported.
	t.Run("within a spine group and beyond it", func(t *testing.T) {
		topo := groupsTopology(t, 0, 0, 1, 1)
		window := meshWindow(4, 3, 1000, func(st, sr, dt, dr int) uint32 {
			if st/2 != dt/2 {
				return 300
			}
			return 0
		})
		window = append(window, link(0, 9, 1, 9, 3000, 0), link(0, 9, 2, 0, 100, 30))
		for r := 0; r < 3; r++ {
			window = append(window,
				link(2, r, 0, 9, 1000, 300), link(3, r, 0, 9, 1000, 300),
				link(2, r, 3, 9, 10_000, 0), link(3, r, 2, 9, 10_000, 0))
		}
		sp := spanOf(t, topo, repeat(window, 3)...)
		findings := localize(sp, testParams())
		if sp.unanswering != 0 {
			t.Errorf("%d RNICs marked as not answering: the probes within a spine group do not vouch for the paths that leave it", sp.unanswering)
		}
		requireLocalized(t, findings, KindLoss, "rail/r0")
	})
}

// TestRule_DirectionNeedsCleanProbers pins the condition on the probers.
// The uplinks of tor-0 lose 30%. gid-1-9 is probed only by the RNICs of
// tor-0, so every path to it loses probes, and its own probes, to an RNIC
// that nobody else probes, are delivered. That looks like a responder that
// does not answer, except that its probers lose probes to every other
// target as well: the loss is theirs. gid-1-9 is not marked.
func TestRule_DirectionNeedsCleanProbers(t *testing.T) {
	window := meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
		if (st == 0) != (dt == 0) {
			return 300
		}
		return 0
	})
	for r := 0; r < 4; r++ {
		window = append(window, link(0, r, 1, 9, 1000, 300))
	}
	window = append(window, link(1, 9, 2, 9, 3000, 0))
	sp := spanOf(t, nil, repeat(window, 3)...)
	findings := localize(sp, testParams())
	if sp.unanswering != 0 {
		t.Errorf("%d RNICs marked as not answering: the probers lose probes to every target", sp.unanswering)
	}
	requireLocalized(t, findings, KindLoss, "tor_uplink/tor-0")
}

// TestRule_DirectionCountsThePathsAFaultHits pins how "an RNIC that others
// reach normally" is decided: by the probes of the other RNICs to it, not
// by all probes to it. A fault hits six of the eight paths to gid-0-0 and
// four of its own eight paths, each fully (one flow label per path). The
// targets of the four paths that are hit are reached normally by everyone
// else, so those paths count among the RNIC's own probes, which then carry
// the loss: the RNIC is not marked. Deciding by all probes to a target
// would drop exactly the paths that are hit, and leave four clean ones.
func TestRule_DirectionCountsThePathsAFaultHits(t *testing.T) {
	window := meshWindow(3, 4, 1000, func(st, sr, dt, dr int) uint32 {
		switch {
		case dt == 0 && dr == 0 && st != 0 && (st-1)*4+sr < 6: // six of the eight paths to it
			return 1000
		case st == 0 && sr == 0 && dt != 0 && (dt-1)*4+dr >= 4: // four of its own eight
			return 1000
		}
		return 0
	})
	sp := spanOf(t, nil, repeat(window, 3)...)
	findings := localize(sp, testParams())
	if sp.unanswering != 0 {
		t.Errorf("%d RNICs marked as not answering, although half of the RNIC's own probes are lost", sp.unanswering)
	}
	for _, f := range findings {
		for _, sus := range f.Suspects {
			if sus.Component.GID != "gid-0-0" {
				t.Errorf("a component other than gid-0-0 is named:%s", describeFindings(findings))
			}
		}
	}
}

// TestRule_DirectionLeavesOutTheProbersPathToTheRNIC pins that the probers'
// other probes are judged without their path to the RNIC in question.
// gid-0-9 has one prober, gid-1-0, which loses every probe to it and sends
// 2000 probes to two other targets, all delivered; gid-0-9's own probes are
// delivered. gid-0-9 does not answer its only prober and is marked. With
// the lost path counted among the prober's own probes, a third of them
// would be lost, and the prober would seem to carry the loss itself.
func TestRule_DirectionLeavesOutTheProbersPathToTheRNIC(t *testing.T) {
	window := []obs{
		link(1, 0, 0, 9, 1000, 1000),
		link(1, 0, 2, 0, 1000, 0), link(1, 0, 2, 1, 1000, 0),
		link(0, 9, 2, 0, 1000, 0), link(0, 9, 2, 1, 1000, 0),
		link(2, 0, 2, 1, 1000, 0), link(2, 1, 2, 0, 1000, 0),
	}
	sp := spanOf(t, nil, repeat(window, 3)...)
	requireNone(t, localize(sp, testParams()))
	if sp.unanswering != 1 || !sp.rnics[func() int {
		for i, r := range sp.rnics {
			if r.gid == "gid-0-9" {
				return i
			}
		}
		return 0
	}()].unanswering {
		t.Errorf("%d RNICs marked as not answering, want gid-0-9", sp.unanswering)
	}
}

// TestRule_UnansweringDespiteAFaultInAnotherClass pins that an RNIC whose
// responder does not answer is left out also when the network loses probes
// in another class of its paths. The uplinks of tor-0 lose 30% in both
// directions. The agent of gid-0-0 has restarted: every probe to it is
// lost, under its ToR and from the other ToRs, while its own probes under
// the ToR are delivered. The probes under the ToR show that the responder
// does not answer; the paths to gid-0-0 are left out, and what remains is
// the fault of the uplinks, not one of the RNIC.
func TestRule_UnansweringDespiteAFaultInAnotherClass(t *testing.T) {
	window := meshWindow(4, 4, 1000, func(st, sr, dt, dr int) uint32 {
		switch {
		case dt == 0 && dr == 0:
			return 1000
		case (st == 0) != (dt == 0):
			return 300
		}
		return 0
	})
	sp := spanOf(t, nil, repeat(window, 3)...)
	findings := localize(sp, testParams())
	if sp.unanswering != 1 {
		t.Errorf("%d RNICs marked as not answering, want gid-0-0 alone", sp.unanswering)
	}
	requireLocalized(t, findings, KindLoss, "tor_uplink/tor-0")
}

// TestRule_CatchAllCompetesWithALargeRack pins that the background is an
// alternative to a component the facts describe. tor-0 holds 12 of 18
// RNICs, so nine paths in ten are tor-0's. All paths lose more than the
// baseline: tor-0's 0.15%, the others 0.12% (a baseline set too low for
// this fabric, with the small difference chance produces). "tor-0" explains
// the evidence two nats better than "every path", which is no reason to
// name the ToR: the finding lists both. With the other paths at the
// baseline, the ToR stands out and is named.
func TestRule_CatchAllCompetesWithALargeRack(t *testing.T) {
	sizes := []int{12, 2, 2, 2}
	window := func(otherLost func(i int) uint32) []obs {
		var out []obs
		i := 0
		for st, sn := range sizes {
			for sr := 0; sr < sn; sr++ {
				for dt, dn := range sizes {
					for dr := 0; dr < dn; dr++ {
						if st == dt && sr == dr {
							continue
						}
						lost := uint32(3)
						if st != 0 && dt != 0 {
							lost = otherLost(i)
							i++
						}
						out = append(out, link(st, sr, dt, dr, 2000, lost))
					}
				}
			}
		}
		return out
	}

	// 12 of the 30 other paths lose 3 of 2000 probes, 18 lose 2.
	above := window(func(i int) uint32 {
		if i%5 < 2 {
			return 3
		}
		return 2
	})
	findings := solveLoss(t, nil, repeat(above, 3)...)
	if len(findings) != 1 || findings[0].State == StateLocalized {
		t.Fatalf("want one finding that is not localized, got:%s", describeFindings(findings))
	}
	var kinds []string
	for _, sus := range findings[0].Suspects {
		kinds = append(kinds, sus.Component.identity())
	}
	if got := strings.Join(kinds, ","); !strings.Contains(got, "tor/tor-0") || !strings.Contains(got, ComponentBackground) {
		t.Errorf("candidates = %s, want the ToR and the background among them", got)
	}

	// The other paths at the baseline (2 of 2000): the ToR is the place.
	atBaseline := window(func(int) uint32 { return 2 })
	requireLocalized(t, solveLoss(t, nil, repeat(atBaseline, 3)...), KindLoss, "tor/tor-0")
}

// TestRule_DetectionThreshold pins detectNats: a component enters the
// explanation only when it gains what a lone component needs to reach the
// minimum confidence, 14 + ln(0.95/0.05) = 16.94 nats, not at the prior of
// 14 nats. The paths of tor-0 carry 315 lost probes where the baseline
// expects 228, which gains 14.8 nats: tor-0 stays out. With 333 lost probes
// (21.1 nats) it is in, and reported.
func TestRule_DetectionThreshold(t *testing.T) {
	if got, want := testParams().detectNats(), priorNats+math.Log(0.95/0.05); math.Abs(got-want) > 1e-12 {
		t.Fatalf("detectNats = %v, want %v", got, want)
	}
	window := func(perWindow int) []obs {
		i := 0
		return meshWindow(3, 4, 1000, func(st, sr, dt, dr int) uint32 {
			if st != 0 && dt != 0 {
				return 0
			}
			// tor-0 has 76 paths: each loses one probe, and the first
			// perWindow-76 of them one more.
			i++
			if i <= perWindow-76 {
				return 2
			}
			return 1
		})
	}
	s := newSolver(spanOf(t, nil, repeat(window(105), 3)...), testParams())
	if !s.prepare() {
		t.Fatal("no events")
	}
	if _, gain := s.fit(s.baseTor); gain <= priorNats || gain >= s.p.detectNats() {
		t.Fatalf("tor-0 gains %v nats: the test needs a gain between the prior %v and the threshold %v", gain, priorNats, s.p.detectNats())
	}
	if order, _ := s.greedy(nil, maxExplanation); len(order) != 0 {
		t.Errorf("components %v entered the explanation below the detection threshold", order)
	}
	requireNone(t, solveLoss(t, nil, repeat(window(105), 3)...))
	requireLocalized(t, solveLoss(t, nil, repeat(window(111), 3)...), KindLoss, "tor/tor-0")
}

// TestRule_GroupUnderALossyRailIsFolded pins that a spine group is not
// reported on its own under a rail that is itself part of the explanation.
// Every path that leaves a spine group loses 1% (the rail's cores); the
// paths that leave g0 lose 3%. A group with fewer links to the cores than
// its siblings looks like this under a core that drops packets. The rail
// is the finding, and it lists the group.
func TestRule_GroupUnderALossyRailIsFolded(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 1, 1, 2, 2, 3, 3)
	group := func(tor int) int { return tor / 2 }
	window := meshWindow(8, 3, 1000, func(st, sr, dt, dr int) uint32 {
		switch {
		case group(st) == group(dt):
			return 0
		case group(st) == 0 || group(dt) == 0:
			return 30
		}
		return 10
	})
	findings := solveLoss(t, topo, repeat(window, 3)...)
	f := requireCandidates(t, findings, KindLoss, StateLocalized, "rail/r0")
	if got := strings.Join(f.Members, ","); got != "g0" {
		t.Errorf("members of the rail's finding = %q, want g0", got)
	}
}

// TestRule_RemainderNeedsSteadyCover pins that a component without paths of
// its own is judged on the remainder of its events only when the components
// that cover its paths are steady. The paths of gid-0-0 lose 30% in the
// first two windows (a burst of the RNIC), and all paths of its ToR lose
// 30% in the last two (a burst of the ToR). Neither lasts. Over the four
// windows the RNIC's paths lose 30% throughout, so after the ToR's average
// share the remainder looks even; but the ToR is not steady, and the
// remainder says nothing. Nothing is reported.
func TestRule_RemainderNeedsSteadyCover(t *testing.T) {
	window := func(rnicBurst, torBurst bool) []obs {
		return meshWindow(3, 4, 1000, func(st, sr, dt, dr int) uint32 {
			onRNIC := (st == 0 && sr == 0) || (dt == 0 && dr == 0)
			onTor := st == 0 || dt == 0
			if (rnicBurst && onRNIC) || (torBurst && onTor) {
				return 300
			}
			return 0
		})
	}
	sp := spanOf(t, nil, window(true, false), window(true, false), window(false, true), window(false, true))
	s := newSolver(sp, testParams())
	findings := s.solve()
	requireNone(t, findings)

	// The test needs both components in the explanation, the RNIC without
	// enough paths of its own, and a remainder that is spread evenly.
	rnic := int32(-1)
	for i, r := range sp.rnics {
		if r.gid == "gid-0-0" {
			rnic = int32(i)
		}
	}
	if !s.selected[rnic] || !s.selected[s.baseTor] {
		t.Fatalf("explanation holds the RNIC: %v, the ToR: %v; the test needs both", s.selected[rnic], s.selected[s.baseTor])
	}
	if _, decided := s.persistsOnOwnPaths(rnic); decided {
		t.Fatal("the RNIC is judged on paths of its own: the test needs it covered by the ToR")
	}
	if steady, decided := s.persistsOnOwnPaths(s.baseTor); !decided || steady {
		t.Fatalf("the ToR on its own paths: steady %v, decided %v; the test needs a ToR that does not persist", steady, decided)
	}
}

// TestComponent_SilentHostAndRNIC pins the Silent mark: a suspected RNIC
// that sent no probes in the span, and a suspected host none of whose RNICs
// did, are marked, so that the finding says "does not answer" and nothing
// more. An RNIC or host that reports is not marked.
func TestComponent_SilentHostAndRNIC(t *testing.T) {
	// host-x has two RNICs, one under tor-0 and one under tor-1. Every
	// probe to them is lost. In the first span they send nothing; in the
	// second they do, and those probes are lost as well.
	window := func(reports bool) []obs {
		out := meshWindow(3, 4, 1000, func(int, int, int, int) uint32 { return 0 })
		for tor := 0; tor < 2; tor++ {
			x := fmt.Sprintf("x-%d", tor)
			for r := 0; r < 4; r++ {
				for peer := 0; peer < 3; peer++ {
					in := link(peer, r, tor, 9, 1000, 1000)
					in.dst = x
					out = append(out, in)
					if reports {
						back := link(tor, 9, peer, r, 1000, 1000)
						back.src, back.agent = x, "host-x"
						out = append(out, back)
					}
				}
			}
		}
		return out
	}
	silent := repeat(window(false), 3)
	// The agent of the silent RNICs is known from an earlier report.
	known := link(0, 9, 1, 0, 1, 0)
	known.src, known.agent = "x-0", "host-x"
	known2 := link(1, 9, 0, 0, 1, 0)
	known2.src, known2.agent = "x-1", "host-x"
	store := newEvidenceStore(4, 1<<20)
	store.observe("host-x", known.summary(0), windowEnd(0))
	store.observe("host-x", known2.summary(0), windowEnd(0))
	for w, win := range silent {
		for _, o := range win {
			store.observe(o.agent, o.summary(w+1), windowEnd(w+1))
		}
	}
	// The span is the last three windows: the earlier report is outside it.
	store.spanWindows = 3
	sp := buildSpan(store.snapshots(windowClose(3)), nil)
	findings := localize(sp, testParams())
	f := requireCandidates(t, findings, KindLoss, StateLocalized, "host/host-x")
	if !f.Suspects[0].Component.Silent {
		t.Errorf("a host that sent no probes in the span is not marked silent: %+v", f.Suspects[0].Component)
	}

	findings = solveLoss(t, nil, repeat(window(true), 3)...)
	f = requireCandidates(t, findings, KindLoss, StateLocalized, "host/host-x")
	if f.Suspects[0].Component.Silent {
		t.Errorf("a host whose probes are in the span is marked silent")
	}
}

// TestRule_SeveralComponentsShareTheConfidence pins that the best set of
// several components the split found counts against a component's
// confidence. Two weak faults share a spine group: the paths that leave the
// group lose 0.1% more than the baseline (the rail's cores), and the paths
// of tor-1 another 0.1% (its uplinks). The group as a whole explains the
// evidence well, with 315 nats, and the two faults together only 9.1 nats
// better, which is not worth the prior of a second component (14 nats).
// But it makes them e^(9.1-14), or 0.7%, as probable as the group: the
// group is reported with a confidence of 0.993, not of 1.
func TestRule_SeveralComponentsShareTheConfidence(t *testing.T) {
	topo := groupsTopology(t, 0, 0, 1, 1)
	// Lost probes per path and window of 1000: 1 at the baseline, one more
	// across the groups, one more on the paths of tor-1.
	window := meshWindow(4, 3, 1000, func(st, sr, dt, dr int) uint32 {
		if st == dt {
			return 1
		}
		lost := uint32(1)
		if st/2 != dt/2 {
			lost++
		}
		if st == 1 || dt == 1 {
			lost++
		}
		return lost
	})
	s := newSolver(spanOf(t, topo, repeat(window, 5)...), testParams())
	findings := s.solve()
	f := requireCandidates(t, findings, KindLoss, StateLocalized, "spine_group/g0")
	group := int32(-1)
	for c := s.baseGroup; c < s.baseRail; c++ {
		if s.sp.groups[c-s.baseGroup] == "g0" {
			group = c
		}
	}
	odds := s.splitOdds[group]
	if math.IsInf(odds, -1) || odds > -3 || odds < -6 {
		t.Fatalf("log odds of the two faults against the group = %v; the test needs them a few nats below zero", odds)
	}
	want := 1 / (1 + math.Exp(odds))
	if conf := f.Suspects[0].Confidence; math.Abs(conf-want) > 0.002 || conf >= 0.999 {
		t.Errorf("confidence of the group = %v, want %v: the two faults in its place take their share", conf, want)
	}
}

// Uniform per-probe delay probability with no rack-specific impairment.
func TestRule_MixedRTTRatesDoNotImplicateARack(t *testing.T) {
	for _, mode := range []string{"mixed", "all120", "all60"} {
		t.Run(mode, func(t *testing.T) {

			for seed := uint64(1); seed <= 20; seed++ {
				rng := rand.New(rand.NewPCG(seed, 777))
				var windows [][]obs
				for w := 0; w < 4; w++ {
					var selected []obs
					for i, o := range meshWindow(6, 12, 120, func(int, int, int, int) uint32 { return 0 }) {
						if o.srcTor != o.dstTor {
							// Each source has 71 peers. Sample two of each remote rack’s 12 RNICs.
							if (i%71+i/71)%6 != 0 {
								continue
							}
							o.total = 30
						} else if mode == "all60" || (mode == "mixed" && o.srcTor == "tor-0") {
							o.total = 60
						}
						slow := 0
						for j := uint32(0); j < o.total; j++ {
							if rng.Float64() < 0.002 {
								slow++
							}
						}
						o.p99 = 8000
						// Nearest-rank p99 requires two slow probes at 120, one at 30 or 60.
						if slow > int(o.total/100) {
							o.p99 = 2 * simRTTThresholdNs
						}
						selected = append(selected, o)
					}
					windows = append(windows, selected)
				}
				requireNone(t, localize(spanOf(t, nil, windows...), testParams()))
			}
		})
	}
}

// TestSolverMemberAt pins which RNICs and ToRs count as members of each kind
// of composite component.
func TestSolverMemberAt(t *testing.T) {
	topo, err := ParseTopology([]byte(`
version: 1
tors:
  tor-0: {rail: rail0, spine_group: pod-a}
  tor-1: {rail: rail1, spine_group: pod-b}
`))
	if err != nil {
		t.Fatal(err)
	}
	// Two RNICs per ToR; those of one ToR share a host.
	window := meshWindow(2, 2, 100, func(int, int, int, int) uint32 { return 0 })
	for i := range window {
		window[i].agent = "host-" + window[i].srcTor
	}
	sp := spanOf(t, topo, window)
	s := newSolver(sp, testParams())
	s.rnicStamp = make([]int32, len(sp.rnics))
	s.torStamp = make([]int32, len(sp.tors))
	if len(sp.hosts) != 2 || len(sp.tors) != 2 || len(sp.groups) != 2 || len(sp.rails) != 2 {
		t.Fatalf("span has hosts %v, %d ToRs, groups %v, rails %v; want two of each", sp.hosts, len(sp.tors), sp.groups, sp.rails)
	}
	for r := range sp.rnics {
		rnic := &sp.rnics[r]
		tor := &sp.tors[rnic.tor]
		for _, tc := range []struct {
			kind      string
			base, own int32 // first component of the kind, the RNIC's index in it
			byRNIC    bool  // the members are RNICs, not ToRs
		}{
			{ComponentHost, s.baseHost, rnic.host, true},
			{ComponentTor, s.baseTor, rnic.tor, true},
			{ComponentTorUplink, s.baseUplink, rnic.tor, true},
			{ComponentSpineGroup, s.baseGroup, tor.group, false},
			{ComponentRail, s.baseRail, tor.rail, false},
		} {
			stamps, want := s.torStamp, rnic.tor
			if tc.byRNIC {
				stamps, want = s.rnicStamp, int32(r)
			}
			stamp, member, ok := s.memberAt(tc.base+tc.own, int32(r))
			if !ok || member != want || &stamp[0] != &stamps[0] {
				t.Errorf("%s of %s: member %d, ok %v; want %d in its own scratch", tc.kind, rnic.gid, member, ok, want)
			}
			if _, _, ok := s.memberAt(tc.base+1-tc.own, int32(r)); ok {
				t.Errorf("%s is a member of the other %s", rnic.gid, tc.kind)
			}
		}
		if _, member, ok := s.memberAt(s.fabric, int32(r)); !ok || member != rnic.tor {
			t.Errorf("fabric: member %d, ok %v; want ToR %d", member, ok, rnic.tor)
		}
	}
}

// TestAbsorbOrAppend verifies that a folded finding is merged only into a
// finding that names its scope alone, not into an ambiguous one that lists
// the scope among other suspects.
func TestAbsorbOrAppend(t *testing.T) {
	scope := Suspect{Component: Component{Kind: ComponentRail, Rail: "rail0"}}
	other := Suspect{Component: Component{Kind: ComponentRail, Rail: "rail1"}}
	folded := Finding{Suspects: []Suspect{scope}, Members: []string{"tor-0", "tor-1"}, MemberCount: 2}
	for _, tc := range []struct {
		name     string
		suspects []Suspect
		absorbed bool
	}{
		{"names the scope alone", []Suspect{scope}, true},
		{"lists the scope first of several", []Suspect{scope, other}, false},
		{"names another scope", []Suspect{other}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := absorbOrAppend([]Finding{{Suspects: tc.suspects}}, folded)
			wantLen, wantFirst := 2, 0
			if tc.absorbed {
				wantLen, wantFirst = 1, 2
			}
			if len(got) != wantLen || got[0].MemberCount != wantFirst || len(got[0].Members) != wantFirst {
				t.Fatalf("got %+v; want %d findings, the first with %d members", got, wantLen, wantFirst)
			}
			if last := got[len(got)-1]; last.MemberCount != 2 || len(last.Members) != 2 {
				t.Errorf("the folded members are missing: %+v", last)
			}
		})
	}
}
