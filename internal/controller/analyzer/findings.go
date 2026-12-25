package analyzer

import (
	"math"
	"sort"
)

// This file holds what the tomography reports: the components a finding can
// name, the finding itself, and the step from the solver's explanation to
// findings, including the folding of sibling findings into the scope they
// share.

// Component kinds a finding can name, most specific first. They are the
// values of the "component" metric attribute.
const (
	// ComponentRNIC is one RNIC with its cable and switch port: every path
	// that starts or ends at it.
	ComponentRNIC = "rnic"
	// ComponentHost is a host with at least two observed RNICs: every path
	// of any of them.
	ComponentHost = "host"
	// ComponentTor is a ToR switch as a whole: every path that starts or
	// ends under it, including the paths that stay under it.
	ComponentTor = "tor"
	// ComponentTorUplink is the set of a ToR's uplinks: every path between
	// it and another ToR, but not the paths that stay under it. One lossy
	// uplink (one ECMP member) shows here.
	ComponentTorUplink = "tor_uplink"
	// ComponentSpineGroup is a set of spines sharing the same ToRs: every
	// path between two ToRs of which at least one is in the group.
	ComponentSpineGroup = "spine_group"
	// ComponentRail is the tier that joins a rail's spine groups (or, in a
	// rail without spine groups, its ToRs): every path that crosses it.
	ComponentRail = "rail"
	// ComponentFabric is everything above the ToRs taken together: every
	// path between two ToRs. It catches what the topology facts do not
	// divide further and is only ever reported as not localizable.
	ComponentFabric = "fabric"
	// ComponentBackground is every observed path. Excess here means that
	// the baseline is exceeded everywhere alike: the baseline is set too
	// low for this fabric, or all of it is degraded. It is only ever
	// reported as not localizable, and the other components are then judged
	// against the background that was observed.
	ComponentBackground = "background"
)

// States of a finding. They are the values of the "state" metric attribute.
const (
	// StateLocalized: one component holds the minimum confidence.
	StateLocalized = "localized"
	// StateAmbiguous: several components explain the evidence; the finding
	// lists the candidates.
	StateAmbiguous = "ambiguous"
	// StateNotLocalizable: the evidence points at more siblings of one scope
	// than independent faults plausibly explain, or at the whole fabric. The
	// finding names the scope, not a suspect inside it.
	StateNotLocalizable = "not_localizable"
)

// Component identifies a component of the fabric. Only the fields that
// apply to its kind are set.
type Component struct {
	Kind string
	// Tor is the ToR of an rnic, tor or tor_uplink component.
	Tor string
	// SpineGroup and Rail are the component itself for those kinds, and the
	// stated facts of the ToR for the kinds below.
	SpineGroup string
	Rail       string
	// Silent reports that an rnic sent no probes in the evidence span, or
	// that none of a host's RNICs did. The evidence against it is then that
	// it does not answer, which is all the data supports: a host that is
	// down and an agent that is stopped look the same.
	Silent bool
	// GID identifies an rnic component; AgentID an rnic's or a host's agent
	// ("" when no agent reported the RNIC). Neither is ever a metric
	// attribute.
	GID     string
	AgentID string
}

// identity is a stable key of the component for sorting and for telling
// findings apart between evaluations.
func (c Component) identity() string {
	switch c.Kind {
	case ComponentRNIC:
		return c.Kind + "/" + c.GID
	case ComponentHost:
		return c.Kind + "/" + c.AgentID
	case ComponentTor, ComponentTorUplink:
		return c.Kind + "/" + c.Tor
	case ComponentSpineGroup:
		return c.Kind + "/" + c.SpineGroup
	case ComponentRail:
		return c.Kind + "/" + c.Rail
	default:
		return c.Kind
	}
}

// Suspect is one candidate of a finding with its evidence.
type Suspect struct {
	Component Component
	// Confidence is a relative model score among the fitted alternatives.
	// It has no empirical calibration. On the scope of a
	// folded finding it is the largest confidence that one of the folded
	// findings puts on its candidates together.
	Confidence float64
	// ExcessRatio is the estimated rate of events this component adds to
	// each of its paths, on top of the baseline and of the other suspects:
	// lost probes per probe, or violating windows per window.
	ExcessRatio float64
	// EvidenceNats is the log-likelihood the component gains over the
	// explanation without it, divided by the dispersion of its place (see
	// solver.placeDispersion). It is what the confidence is computed from.
	EvidenceNats float64
	// Paths and FailedPaths count the component's observed paths and those
	// with events; Trials and Events their probes and lost probes (or
	// windows and violating windows).
	Paths       int
	FailedPaths int
	Trials      uint64
	Events      uint64
	// Windows counts the windows of the span in which the component's paths
	// had events.
	Windows int
}

// Finding is one result of an evaluation.
type Finding struct {
	// Signal is KindLoss. RTT is evaluated only for per-path SLOs.
	Signal string
	State  string
	// Suspects is the candidate set, highest confidence first: one suspect
	// when localized or not localizable, at least two when ambiguous.
	Suspects []Suspect
	// Truncated reports that an ambiguous finding lists maxCandidates
	// candidates whose confidences sum to less than the minimum confidence.
	Truncated bool
	// Members names the components folded into a not-localizable finding
	// (ToR IDs, spine groups or rails), sorted, at most maxMembersListed;
	// MemberCount is their number before the cut.
	Members     []string
	MemberCount int
}

// key identifies the finding between evaluations: its signal, state and
// candidate set.
func (f Finding) key() string {
	ids := make([]string, 0, len(f.Suspects))
	for _, s := range f.Suspects {
		ids = append(ids, s.Component.identity())
	}
	sort.Strings(ids)
	key := f.Signal + "|" + f.State
	for _, id := range ids {
		key += "|" + id
	}
	return key
}

// finding turns the alternatives of one place in the explanation into a
// finding: the smallest set of candidates whose scores reach the minimum
// confidence. ok is false when even all of them together do not, i.e. "no
// fault" keeps too much of the model weight.
func (s *solver) finding(cands []candidate) (solved, bool) {
	var mass float64
	for _, cand := range cands {
		mass += cand.conf
	}
	// The sum of many scores can round to just under the threshold.
	const slack = 1e-9
	if len(cands) == 0 || mass < s.p.minConfidence-slack {
		return solved{}, false
	}

	f := solved{Finding: Finding{Signal: KindLoss}}
	var cum float64
	for _, cand := range cands {
		if len(f.Suspects) == maxCandidates {
			f.Truncated = true
			break
		}
		f.Suspects = append(f.Suspects, s.suspect(cand))
		f.comps = append(f.comps, cand.comp)
		cum += cand.conf
		if cum >= s.p.minConfidence-slack {
			break
		}
	}
	switch {
	case len(f.Suspects) > 1:
		f.State = StateAmbiguous
	case f.comps[0] >= s.fabric:
		f.State = StateNotLocalizable
	default:
		f.State = StateLocalized
	}
	return f, true
}

// suspect describes a candidate for reporting.
func (s *solver) suspect(cand candidate) Suspect {
	var events float64
	for _, f := range s.failed(cand.comp) {
		events += s.fevents[f]
	}
	return Suspect{
		Component:    s.component(cand.comp),
		Confidence:   cand.conf,
		ExcessRatio:  cand.theta,
		EvidenceNats: cand.gain,
		Paths:        int(s.pathCount[cand.comp]),
		FailedPaths:  len(s.failed(cand.comp)),
		Trials:       uint64(s.trials[cand.comp]),
		Events:       uint64(events),
		Windows:      s.eventWindows(cand.comp),
	}
}

// component describes a component ID.
func (s *solver) component(c int32) Component {
	sp := s.sp
	torFacts := func(comp *Component, t int32) {
		tor := &sp.tors[t]
		comp.Tor = tor.name
		if tor.group >= 0 {
			comp.SpineGroup = sp.groups[tor.group]
		}
		if tor.rail >= 0 {
			comp.Rail = sp.rails[tor.rail]
		}
	}
	comp := Component{Kind: s.kindOf(c)}
	switch comp.Kind {
	case ComponentRNIC:
		rnic := &sp.rnics[c]
		comp.GID, comp.AgentID = rnic.gid, rnic.agent
		comp.Silent = !rnic.reports
		torFacts(&comp, rnic.tor)
	case ComponentHost:
		comp.AgentID = sp.hosts[c-s.baseHost]
		comp.Silent = true
		for i := range sp.rnics {
			if sp.rnics[i].host == c-s.baseHost && sp.rnics[i].reports {
				comp.Silent = false
				break
			}
		}
	case ComponentTor:
		torFacts(&comp, c-s.baseTor)
	case ComponentTorUplink:
		torFacts(&comp, c-s.baseUplink)
	case ComponentSpineGroup:
		group := c - s.baseGroup
		comp.SpineGroup = sp.groups[group]
		if rail := sp.groupRail[group]; rail >= 0 {
			comp.Rail = sp.rails[rail]
		}
	case ComponentRail:
		comp.Rail = sp.rails[c-s.baseRail]
	}
	return comp
}

// Tiers of the fabric above the hosts, for folding siblings.
const (
	tierTor = iota
	tierGroup
	tierRail
)

// sibling places a component in the tree of tiers: its tier, its index
// within the tier (a ToR, spine group or rail index) and the component
// directly above it, its scope. ok is false for RNICs, hosts and the two
// catch-alls. A ToR's switch and its uplinks are the same member.
func (s *solver) sibling(c int32) (tier int, member, scope int32, ok bool) {
	sp := s.sp
	torScope := func(t int32) int32 {
		tor := &sp.tors[t]
		switch {
		case tor.group >= 0:
			return s.baseGroup + tor.group
		case tor.rail >= 0:
			return s.baseRail + tor.rail
		}
		return s.fabric
	}
	switch {
	case c < s.baseTor || c >= s.fabric:
		return 0, 0, 0, false
	case c < s.baseUplink:
		return tierTor, c - s.baseTor, torScope(c - s.baseTor), true
	case c < s.baseGroup:
		return tierTor, c - s.baseUplink, torScope(c - s.baseUplink), true
	case c < s.baseRail:
		group := c - s.baseGroup
		if rail := sp.groupRail[group]; rail >= 0 {
			return tierGroup, group, s.baseRail + rail, true
		}
		return tierGroup, group, s.fabric, true
	default:
		return tierRail, c - s.baseRail, s.fabric, true
	}
}

// siblingLimit is the most members of the group that are reported
// individually.
//
// A ToR's uplinks need more care, because a fault in the tier above can
// look like them. The model holds that a ToR spreads its paths evenly over
// as many uplinks as its siblings. A ToR with fewer uplinks (by design, or
// because one is down) sends a larger share of its paths through each
// spine, so a fault in one spine adds more excess to its paths than to its
// siblings': after the scope's average is explained, the rest looks like a
// fault of that ToR's own uplinks. The facts do not state uplink counts,
// and could not state a link that went down. A spine group with fewer
// links to the cores than its siblings looks the same one tier up. So:
//
//   - A finding that names a ToR's uplinks, or a spine group, is not
//     reported on its own under a scope that is itself part of the
//     explanation. It is folded into the scope's finding, which lists it as
//     a member. (A finding that names the ToR as a whole is: a fault above
//     the ToR does not touch the paths under it.)
//   - A ToR's uplinks under a scope that is not part of the explanation
//     are reported on their own only when a fault above would have shown on
//     the scope's other paths (aboveWouldShow).
//   - Under the fabric, where the facts say nothing about the tier above,
//     two ToRs' uplinks are folded: two uplink faults cannot be told from
//     one fault in an unknown tier above both.
func (s *solver) siblingLimit(g *siblingGroup) int {
	if s.selected[g.scope] && (g.uplinks || g.tier == tierGroup) {
		return 0
	}
	if g.tier == tierTor && g.uplinks {
		switch {
		case !s.aboveWouldShow(g):
			return 0
		case g.scope == s.fabric:
			return 1
		}
	}
	return maxSiblings
}

// aboveShare is the excess a fault in the tier above a ToR puts on the
// scope's other paths, as a share of the excess it leaves on the uplinks of
// a ToR with fewer uplinks than its siblings: at least a half, as long as
// the ToR has a fifth of its siblings' uplinks or more. (With m uplinks per
// sibling and n at the ToR, a spine that drops f adds 2f/m to the paths
// between siblings and f/n - f/m more to the ToR's.)
const aboveShare = 0.5

// aboveWouldShow reports whether a fault in the tier above the group's
// ToR, strong enough to explain the excess on its uplinks, would have left
// evidence on the other paths of the scope: at least powerNats (three times
// what it takes to count as a hint). Only then does it mean something that
// those paths are clean. When it would not have (a weak fault, few probes,
// no other ToR under the scope), their silence proves nothing.
//
// Whether the other paths are in fact clean is not decided here. If they
// are not, the scope explains the evidence about as well as the ToR's
// uplinks and shares the confidence with them (the finding is ambiguous),
// or it is part of the explanation itself (siblingLimit), or its other ToRs
// count as hinted siblings.
//
// Under a spine group or a rail the facts state, the scope's other paths
// are those that do not touch the named ToR. Under the fabric, for ToRs the
// facts say nothing about, the tier above is unknown: only the other ToRs
// without facts can share it, and each of them must have been probed enough
// to show the fault.
func (s *solver) aboveWouldShow(g *siblingGroup) bool {
	base, excess := s.p.baseline, aboveShare*g.minExcess
	// The gain per trial a path at the rate base+excess is expected to
	// yield over the baseline: the Kullback-Leibler divergence of the two
	// Poisson rates.
	perTrial := (base+excess)*math.Log((base+excess)/base) - excess

	if g.scope != s.fabric {
		rest := s.trials[g.scope]
		for member := range g.members {
			rest -= s.trials[s.baseUplink+member]
		}
		return rest*perTrial >= powerNats
	}

	siblings := 0
	for t := range s.sp.tors {
		if _, named := g.members[int32(t)]; named || s.sp.tors[t].known() {
			continue
		}
		trials := s.trials[s.baseUplink+int32(t)]
		if trials == 0 {
			continue
		}
		siblings++
		if trials*perTrial < powerNats {
			return false
		}
	}
	return siblings > 0
}

// memberName names a member of a tier.
func (s *solver) memberName(tier int, member int32) string {
	switch tier {
	case tierTor:
		return s.sp.tors[member].name
	case tierGroup:
		return s.sp.groups[member]
	default:
		return s.sp.rails[member]
	}
}

// siblingGroup collects the findings that point at members of one tier
// under one scope.
type siblingGroup struct {
	tier    int
	scope   int32
	members map[int32]struct{}
	idx     []int // indexes of the findings
	// minExcess is the smallest excess among the findings' suspects.
	minExcess float64
	// uplinks records that a finding names a ToR's uplinks, not only the
	// ToR as a whole. A fault above the ToRs can look like the former, but
	// not like the latter: it does not touch the paths under one ToR.
	uplinks bool
}

// foldSiblings replaces the findings that point at more members of one
// scope than siblingLimit allows by a single not-localizable finding on that
// scope. The solver explains each degraded member on its own when no
// component of the model covers them together, which happens when the
// topology facts are missing or coarser than the fabric. Several members
// degraded at once are then reported as what is known: the scope they share
// and who they are.
func (s *solver) foldSiblings(found []solved) []Finding {
	folded := make(map[int]struct{})
	var merged []Finding
	for _, g := range s.groupSiblings(found) {
		s.addHintedSiblings(g)
		if len(g.members) <= s.siblingLimit(g) {
			continue
		}
		for _, i := range g.idx {
			folded[i] = struct{}{}
		}
		merged = append(merged, s.foldGroup(g, found))
	}

	kept := make([]Finding, 0, len(found))
	for i, f := range found {
		if _, gone := folded[i]; !gone {
			kept = append(kept, f.Finding)
		}
	}
	for _, m := range merged {
		kept = absorbOrAppend(kept, m)
	}
	return kept
}

// siblingKey identifies a siblingGroup: a tier and the scope above it.
type siblingKey struct {
	tier  int
	scope int32
}

// groupSiblings groups the findings by the tier and scope of their
// suspects, in the order in which the groups first appear. A finding whose
// suspects do not all share one tier and scope is in no group.
func (s *solver) groupSiblings(found []solved) []*siblingGroup {
	groups := make(map[siblingKey]*siblingGroup)
	var order []*siblingGroup
	for i, f := range found {
		key, members, ok := s.commonScope(f.comps)
		if !ok {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &siblingGroup{tier: key.tier, scope: key.scope, members: make(map[int32]struct{}), minExcess: math.Inf(1)}
			groups[key] = g
			order = append(order, g)
		}
		for _, m := range members {
			g.members[m] = struct{}{}
		}
		for _, sus := range f.Suspects {
			g.minExcess = math.Min(g.minExcess, sus.ExcessRatio)
			g.uplinks = g.uplinks || sus.Component.Kind == ComponentTorUplink
		}
		g.idx = append(g.idx, i)
	}
	return order
}

// commonScope returns the tier and scope that all of comps share, and the
// member each of them is. ok is false when they share none. comps must not
// be empty: every finding names at least one component.
func (s *solver) commonScope(comps []int32) (key siblingKey, members []int32, ok bool) {
	for j, c := range comps {
		tier, member, scope, placed := s.sibling(c)
		if !placed || (j > 0 && key != siblingKey{tier, scope}) {
			return siblingKey{}, nil, false
		}
		key = siblingKey{tier, scope}
		members = append(members, member)
	}
	return key, members, true
}

// foldGroup returns the not-localizable finding on the group's scope that
// takes the place of the group's findings.
func (s *solver) foldGroup(g *siblingGroup, found []solved) Finding {
	sus := Suspect{Component: s.component(g.scope)}
	for _, i := range g.idx {
		var mass float64
		for _, member := range found[i].Suspects {
			mass += member.Confidence
			sus.ExcessRatio = math.Max(sus.ExcessRatio, member.ExcessRatio)
			sus.EvidenceNats = math.Max(sus.EvidenceNats, member.EvidenceNats)
			sus.Windows = max(sus.Windows, member.Windows)
		}
		// The scope holds a fault at least as surely as its surest member.
		sus.Confidence = math.Max(sus.Confidence, math.Min(mass, 1))
	}
	names := make([]string, 0, len(g.members))
	for member := range g.members {
		names = append(names, s.memberName(g.tier, member))
	}
	sort.Strings(names)
	return Finding{
		Signal:      KindLoss,
		State:       StateNotLocalizable,
		MemberCount: len(names),
		Members:     names[:min(len(names), maxMembersListed)],
		Suspects:    []Suspect{sus},
	}
}

// absorbOrAppend adds the folded finding m to kept. A finding that already
// names the scope alone takes the folded members: reporting the scope twice
// would say nothing more.
func absorbOrAppend(kept []Finding, m Finding) []Finding {
	scope := m.Suspects[0].Component.identity()
	for i := range kept {
		k := &kept[i]
		if len(k.Suspects) == 1 && k.Suspects[0].Component.identity() == scope {
			k.Members, k.MemberCount = m.Members, m.MemberCount
			return kept
		}
	}
	return append(kept, m)
}

// addHintedSiblings adds to g the members of its scope that no finding
// names but that show the same kind of excess below the detection
// threshold: at least hintNats of evidence and a comparable rate. A fault
// that several siblings share is strongest in one of them by chance; that
// one alone would pass for a fault of its own.
func (s *solver) addHintedSiblings(g *siblingGroup) {
	hinted := func(c int32) bool {
		if s.banned[c] || len(s.failed(c)) == 0 || !s.isEligible(c) {
			return false
		}
		// A sibling can be part of the explanation without a finding of
		// its own, when its evidence does not reach the threshold once
		// discounted.
		theta, gain := s.theta[c], s.gain[c]
		if !s.selected[c] {
			theta, gain = s.fit(c)
		}
		return gain/s.coverDispersion(c, c) >= hintNats && theta >= hintExcessShare*g.minExcess
	}
	consider := func(member int32, comps ...int32) {
		if _, named := g.members[member]; named {
			return
		}
		_, _, scope, _ := s.sibling(comps[0])
		if scope != g.scope {
			return
		}
		for _, c := range comps {
			if hinted(c) {
				g.members[member] = struct{}{}
				return
			}
		}
	}
	switch g.tier {
	case tierTor:
		for t := range s.sp.tors {
			consider(int32(t), s.baseTor+int32(t), s.baseUplink+int32(t))
		}
	case tierGroup:
		for group := range s.sp.groups {
			consider(int32(group), s.baseGroup+int32(group))
		}
	case tierRail:
		for rail := range s.sp.rails {
			consider(int32(rail), s.baseRail+int32(rail))
		}
	}
}
