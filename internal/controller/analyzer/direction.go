package analyzer

import "math"

// This file tells loss in the network from an RNIC that does not answer.
//
// A probe from x to y is a round trip: the probe crosses the network from x
// to y, the ACKs cross it from y to x. A probe from y to x crosses the same
// components. A fault in the network between or next to the two RNICs (a
// link, a switch, an RNIC's port or cable) therefore loses probes in both
// directions: those sent to an RNIC and those the RNIC sends itself.
//
// Loss in one direction only has another cause. The probes sent to an RNIC
// fail, and the probes the RNIC sends succeed, when its responder does not
// answer: after an agent restart the responder has a new queue pair number,
// and every agent that probes the RNIC keeps sending to the old one until it
// refreshes its pinglist. Those probes are reported as lost 30 s later
// (the agents' ACK timeout), for 30 s to more than a minute, on every path
// to that host. This is no fault of the network, and a rack whose agents are
// restarted one after the other would otherwise look like a failing ToR.
//
// markUnanswering finds these RNICs so that the loss solver leaves the paths
// to them out: they are neither trials nor events. The paths from them stay.

// The classes of paths, by the tiers a path crosses: under one ToR; between
// two ToRs that share the tier above them, or whose tiers the facts do not
// state; between two ToRs of different spine groups, which also crosses the
// rail above the groups. A fault can touch one class and spare another (a
// ToR's uplinks carry no path under the ToR, a core switch none within a
// spine group), so the two directions are compared within a class: only
// probes that cross the same tiers can vouch for each other.
const (
	classMesh = iota
	classNear
	classFar
	numClasses
)

const (
	// minLossyPathShare is the share of the paths to an RNIC that must have
	// lost probes for the RNIC to count as not answering, among the paths
	// that were probed often enough to expect minExpectedLost lost probes at
	// the loss rate of all probes to the RNIC.
	minLossyPathShare = 0.75
	minExpectedLost   = 3
)

// tally is the probes and lost probes of a set of paths.
type tally struct {
	probes, failed float64
}

func (t *tally) add(p *spanPath) {
	t.probes += float64(p.probes)
	t.failed += float64(min(p.failed, p.probes))
}

// remove takes back an add of p.
func (t *tally) remove(p *spanPath) {
	t.probes -= float64(p.probes)
	t.failed -= float64(min(p.failed, p.probes))
}

// excessNats returns the log-likelihood that the loss of t gains over the
// baseline rate when it is put at its observed rate, 0 when the observed
// rate is not above the baseline.
func (t tally) excessNats(baseline float64) float64 {
	expected := t.probes * baseline
	if t.failed <= expected || expected <= 0 {
		return 0
	}
	return t.failed*math.Log(t.failed/expected) - (t.failed - expected)
}

// verdict is what a set of paths says about an excess loss rate that other
// paths show.
type verdict int

const (
	// untestable: the paths were not probed often enough to tell.
	untestable verdict = iota
	// clear: the paths do not carry the excess.
	clear
	// carried: the paths carry the excess, or a good part of it.
	carried
)

// judge reports whether the paths of t carry the excess loss rate excess on
// top of the baseline. They are clear of it when their own excess is at
// most hintExcessShare of it and they were probed often enough that the
// full excess would have left hintNats of evidence more than is there. They
// are untestable when even no loss at all would not amount to that.
func (t tally) judge(baseline, excess float64) verdict {
	expected := t.probes * (baseline + excess)
	if expected < hintNats {
		return untestable
	}
	if t.failed > t.probes*(baseline+hintExcessShare*excess) {
		return carried
	}
	nats := expected - t.failed
	if t.failed > 0 {
		nats += t.failed * math.Log(t.failed/expected)
	}
	if nats < hintNats {
		return carried
	}
	return clear
}

// markUnanswering marks the RNICs of the span that lose the probes sent to
// them while the probes they send are delivered, and returns how many there
// are. The probes to an RNIC count as lost in a class of paths when their
// loss has at least hintNats of evidence above the baseline. In such a
// class, the loss is not the network's when
//
//   - the probes are lost on at least three quarters of the paths to the
//     RNIC (of those probed often enough to show the loss);
//   - the RNIC's own probes of that class, to RNICs that others reach
//     normally, are clear of it; and
//   - the RNICs whose probes to it are lost are clear of it on their other
//     probes of that class, to RNICs that others reach normally.
//
// The first condition is what a responder that does not answer looks like:
// it answers nobody. A fault that some paths cross and others do not (a
// spine, when each path uses one flow label) loses the probes of some
// probers and spares the rest, and by chance an RNIC's own few paths can
// all be spared. The second condition rules out a fault at or near the
// RNIC, which its own probes would cross. The third rules out a fault at or
// near the probers: their loss to this RNIC is then not about this RNIC.
//
// "RNICs that others reach normally": a probe to an RNIC that does not
// answer says nothing about the prober. So a prober's probes to a target
// count only when the probes of the other RNICs to that target are not
// lost. When a rack restarts at once, its RNICs then neither vouch for nor
// against each other, and the probes to the other racks decide. The path of
// the prober itself is left out of that test on purpose: with it, the test
// would keep exactly the paths that are not lost.
//
// An RNIC is marked when this holds in at least one class. Its responder
// then does not answer, whatever the probes are sent through, so all paths
// to it are left out, also those of a class in which the network loses
// probes as well: that loss still shows on the RNIC's own probes and on its
// neighbours. A class without enough probes to tell says nothing.
//
// An RNIC that sends no probes at all (its host is down, or its agent
// stopped) is therefore not marked: nothing tells its silence from a fault,
// and the solver names it or its host. Neither is any RNIC when every agent
// restarts at once: no target is left that others reach normally.
func (sp *span) markUnanswering(baseline float64) int {
	if len(sp.rnics) == 0 || baseline <= 0 {
		return 0
	}
	d := &directions{sp: sp, baseline: baseline}
	if !d.tallyInbound() {
		return 0
	}
	d.countLossyPaths()
	d.tallyOwn()
	d.tallyProbers()

	marked := 0
	for r := range sp.rnics {
		for c := 0; c < numClasses; c++ {
			if d.unanswering(r, c) {
				sp.rnics[r].unanswering = true
				marked++
				break
			}
		}
	}
	return marked
}

// pathClass returns the class of a path.
func (sp *span) pathClass(p *spanPath) int {
	src, dst := sp.rnics[p.src].tor, sp.rnics[p.dst].tor
	if src == dst {
		return classMesh
	}
	if a, b := &sp.tors[src], &sp.tors[dst]; a.known() && b.known() && a.group != b.group {
		return classFar
	}
	return classNear
}

// directions is the evidence of one markUnanswering, per RNIC and class of
// paths. Its methods fill it in the order of the fields.
type directions struct {
	sp       *span
	baseline float64

	// inbound: the probes sent to the RNIC.
	inbound [][numClasses]tally
	// lossy: the probes sent to the RNIC are lost.
	lossy [][numClasses]bool
	// inPaths and inLossy, in the lossy classes only: the paths to the RNIC
	// that were probed often enough to show the loss, and those of them
	// with lost probes.
	inPaths, inLossy [][numClasses]int32
	// own: the RNIC's own probes to the targets that the other RNICs reach
	// normally.
	own [][numClasses]tally
	// probers: the own probes of the RNICs whose probes to this RNIC are
	// lost, without their path to it.
	probers [][numClasses]tally
}

// tallyInbound sums the probes sent to each RNIC, and reports whether those
// to any RNIC are lost.
func (d *directions) tallyInbound() bool {
	sp := d.sp
	d.inbound = make([][numClasses]tally, len(sp.rnics))
	for i := range sp.paths {
		p := &sp.paths[i]
		d.inbound[p.dst][sp.pathClass(p)].add(p)
	}
	d.lossy = make([][numClasses]bool, len(sp.rnics))
	found := false
	for r := range d.inbound {
		for c, in := range d.inbound[r] {
			if in.excessNats(d.baseline) >= hintNats {
				d.lossy[r][c] = true
				found = true
			}
		}
	}
	return found
}

// countLossyPaths counts the paths to each RNIC whose probes are lost.
func (d *directions) countLossyPaths() {
	sp := d.sp
	d.inPaths = make([][numClasses]int32, len(sp.rnics))
	d.inLossy = make([][numClasses]int32, len(sp.rnics))
	for i := range sp.paths {
		p := &sp.paths[i]
		c := sp.pathClass(p)
		if !d.lossy[p.dst][c] {
			continue
		}
		in := d.inbound[p.dst][c]
		if float64(p.probes)*in.failed/in.probes < minExpectedLost {
			continue
		}
		d.inPaths[p.dst][c]++
		if p.failed > 0 {
			d.inLossy[p.dst][c]++
		}
	}
}

// reachedByOthers reports whether the RNICs other than the prober of p, a
// path of class c, reach its target normally.
func (d *directions) reachedByOthers(p *spanPath, c int) bool {
	if !d.lossy[p.dst][c] {
		return true
	}
	others := d.inbound[p.dst][c]
	others.remove(p)
	return others.excessNats(d.baseline) < hintNats
}

// tallyOwn sums each RNIC's own probes to the targets that the other RNICs
// reach normally.
func (d *directions) tallyOwn() {
	sp := d.sp
	d.own = make([][numClasses]tally, len(sp.rnics))
	for i := range sp.paths {
		p := &sp.paths[i]
		if c := sp.pathClass(p); d.reachedByOthers(p, c) {
			d.own[p.src][c].add(p)
		}
	}
}

// tallyProbers sums, for each RNIC, the own probes of the RNICs whose
// probes to it are lost, without their path to it.
func (d *directions) tallyProbers() {
	sp := d.sp
	d.probers = make([][numClasses]tally, len(sp.rnics))
	for i := range sp.paths {
		p := &sp.paths[i]
		c := sp.pathClass(p)
		if p.failed == 0 || !d.lossy[p.dst][c] {
			continue
		}
		others := d.own[p.src][c]
		if d.reachedByOthers(p, c) {
			others.remove(p)
		}
		d.probers[p.dst][c].probes += others.probes
		d.probers[p.dst][c].failed += others.failed
	}
}

// unanswering reports whether the three conditions of markUnanswering hold
// for RNIC r in class c.
func (d *directions) unanswering(r, c int) bool {
	if !d.lossy[r][c] || d.inPaths[r][c] == 0 ||
		float64(d.inLossy[r][c]) < minLossyPathShare*float64(d.inPaths[r][c]) {
		return false
	}
	in := d.inbound[r][c]
	excess := in.failed/in.probes - d.baseline
	return d.own[r][c].judge(d.baseline, excess) == clear &&
		d.probers[r][c].judge(d.baseline, excess) == clear
}
