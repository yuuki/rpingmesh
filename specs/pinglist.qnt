// The pinglists: how a controller chooses probe targets from the registry, and
// how the agent of an RNIC fetches and keeps them, while the registry changes
// and requests are delayed, fail or read an old state.
//
// The model is independent of registration.qnt: here the registry changes in any
// way that the guarantees of registration.qnt allow. CONTROLLER.md in this
// directory lists them, with the properties and the mapping to the code.
// checks.json lists every check with its expected outcome.
//
// The parties are the registry, one cluster monitor for each requesting RNIC,
// and the controllers, which keep no state of their own between two requests.

module pinglist {

  // ------------------------------------------------------------------ types

  type Gid = int

  // What an RNIC registers. tor 0 is an untagged RNIC (empty tor_id) and plane 0
  // one whose plane (rail) is unknown. "text" is the spelling of the GID.
  // "responder" is its queue pair number, which changes when the agent restarts.
  type Row = { gid: Gid, text: int, host: int, family: int, tor: int, plane: int, responder: int }

  type ListType = TorMesh | InterTor

  // Where a monitor is: between two fetches; or in the RPC for one of the lists,
  // before the first query, between the two queries, and with the response on
  // its way.
  type At = Idle | Asking | Selecting | Answered

  // What the controller knows of the requester: its row, if the lookup found one.
  // host 0: unknown.
  type Requester = { host: int, plane: int }

  // A pinglist. For the properties also what it was made from: the registry as the
  // first query saw it, with its version, and the requester as the second one saw
  // it. made: false when no list has arrived yet.
  type Pinglist = { targets: Set[Row], from: Set[Row], me: Requester, version: int, sampled: bool, made: bool }

  type Monitor = {
    at: At, fetching: ListType,
    candidates: Set[Row],                     // the answer to the first query
    from: Set[Row], version: int,             // ... and the registry at that time
    answer: Pinglist,
    late: Set[(ListType, Pinglist)],          // responses that came too late
    kept: ListType -> Pinglist,               // the last list of each type
    using: ListType -> Pinglist,              // what the prober probes
    fetched: ListType -> bool,                // a list of this type has arrived
    rolledBack: bool,                         // an older list replaced a newer one
  }

  type State = {
    rows: Set[Row],                           // the active rows
    before: Set[Row],                         // the same before the last change
    behind: bool,                             // some query may still see that
    version: int,                             // the number of changes
    monitors: Gid -> Monitor,
    // The targets of "using" alone, which the test of the implementation compares.
    probed: Gid -> (ListType -> Set[Row]),
  }

  // -------------------------------------------------------------- constants

  // The fabric: the rows that each RNIC can have. An RNIC that can have rows
  // with several ToRs is one that can be moved.
  const FABRIC: Set[Row]
  // The RNICs whose monitors take part, each with its row. Theirs do not move.
  const REQUESTERS: Gid -> Row
  // The registry at the start.
  const START: Set[Row]
  const CHANGES: int             // the registry changes at most so often
  // inter_tor_sample_size, unspecified_mesh_max_targets (0 is no limit), and
  // the agent's MaxPinglistTargets.
  const SAMPLE: int
  const MESH_CAP: int
  const AGENT_CAP: int

  // What the environment may do.
  const FAILURES: bool           // an RPC can fail or time out
  const LOOKUP_FAILS: bool       // the query for the requester alone can fail
  const REQUESTER_LEAVES: bool   // a requester's own row can be missing
  const OLD_READS: bool          // a query can return the state before the last change

  // Mechanisms of the implementation. Every one is true in it.
  const EXCLUDE_SELF: bool       // leave out the requester's own GID
  const EXCLUDE_HOST: bool       // ... and the other RNICs of its host
  const SAME_FAMILY: bool        // leave out the other address family
  const SAME_PLANE: bool         // leave out other planes, where they matter
  const BY_TOR: bool             // query the RNICs of one ToR, or of all others
  const ONE_PER_TOR: bool        // at most one inter-ToR target for each ToR
  const FILTER_FIRST: bool       // sample after the filters, not before
  const LIMITED: bool            // keep to SAMPLE and MESH_CAP
  const FRESH_QUERY: bool        // query the registry for every request
  const KEEP_ON_FAILURE: bool    // a failed RPC leaves the list of its type as it is
  const MATCH_RESPONSES: bool    // a response counts only for the call it answers

  // ---------------------------------------------------------------- helpers

  var s: State

  pure val TYPES: Set[ListType] = Set(TorMesh, InterTor)
  pure val NOBODY: Requester = { host: 0, plane: 0 }
  pure val NO_LIST: Pinglist = { targets: Set(), from: Set(), me: NOBODY, version: 0, sampled: false, made: false }
  pure val NEW: Monitor = { at: Idle, fetching: TorMesh, candidates: Set(), from: Set(), version: 0, answer: NO_LIST,
    late: Set(), kept: TYPES.mapBy(_ => NO_LIST), using: TYPES.mapBy(_ => NO_LIST),
    fetched: TYPES.mapBy(_ => false), rolledBack: false }

  pure def least(a: int, b: int): int = if (a < b) a else b
  pure def tors(rows: Set[Row]): Set[int] = rows.map(r => r.tor)

  // The first query: GetRNICsByToR or GetActiveRNICsInOtherToRs.
  pure def candidatesOf(rows: Set[Row], q: Row, t: ListType): Set[Row] =
    rows.filter(r => BY_TOR implies (if (t == TorMesh) r.tor == q.tor else r.tor != q.tor))

  // The second one: GetRNICByGID, by the spelling that the requester uses. The
  // plane of the request takes the place of one that the registry does not have.
  pure def lookup(rows: Set[Row], q: Row): Requester = {
    val found = rows.filter(r => r.gid == q.gid and r.text == q.text)
    found.fold({ host: 0, plane: q.plane }, (_, r) =>
      { host: r.host, plane: if (r.plane != 0) r.plane else q.plane })
  }

  // The plane matters between ToRs and in the mesh of the untagged RNICs. The
  // RNICs of one named ToR are on one plane.
  pure def planeMatters(q: Row, t: ListType): bool = t == InterTor or q.tor == 0

  // requesterContext.eligible
  pure def eligible(q: Row, me: Requester, t: ListType, r: Row): bool = and {
    EXCLUDE_SELF implies not(r.gid == q.gid and r.text == q.text),
    (EXCLUDE_HOST and me.host != 0) implies r.host != me.host,
    SAME_FAMILY implies r.family == q.family,
    (SAME_PLANE and planeMatters(q, t) and me.plane != 0) implies r.plane == me.plane,
  }

  // Every choice that the random order of the rows can lead to: one RNIC from each
  // ToR, and SAMPLE of the ToRs.
  pure def samples(rows: Set[Row]): Set[Set[Row]] = {
    val number = if (LIMITED) least(SAMPLE, tors(rows).size()) else tors(rows).size()
    if (ONE_PER_TOR) rows.powerset().filter(c => c.size() == number and tors(c).size() == number)
    else rows.powerset().filter(c => c.size() == least(SAMPLE, rows.size()))
  }

  pure def capped(q: Row, number: int): bool = LIMITED and q.tor == 0 and MESH_CAP > 0 and number > MESH_CAP

  // The lists that a controller can answer with.
  pure def answers(q: Row, me: Requester, t: ListType, rows: Set[Row]): Set[Set[Row]] = {
    val good = rows.filter(r => eligible(q, me, t, r))
    if (t == TorMesh) {
      if (capped(q, good.size())) good.powerset().filter(c => c.size() == MESH_CAP) else Set(good)
    }
    else if (FILTER_FIRST) samples(good)
    else samples(rows).map(c => c.filter(r => eligible(q, me, t, r)))
  }

  // The agent cuts a list at MaxPinglistTargets.
  pure def cuts(list: Set[Row]): Set[Set[Row]] =
    if (list.size() <= AGENT_CAP) Set(list) else list.powerset().filter(c => c.size() == AGENT_CAP)

  action init = s' = {
    rows: START, before: START, behind: false, version: 0, monitors: REQUESTERS.keys().mapBy(_ => NEW),
    probed: REQUESTERS.keys().mapBy(_ => TYPES.mapBy(_ => Set())),
  }

  // ---- the registry

  // One registration or expiry: the row of an RNIC appears, changes or goes. Only
  // one row at a time has a given key, and every query sees it as a whole.
  pure def sameKey(a: Row, b: Row): bool = a.gid == b.gid and a.text == b.text
  pure def allowed(rows: Set[Row]): bool =
    REQUESTERS.keys().forall(g => REQUESTER_LEAVES or rows.contains(REQUESTERS.get(g)))

  action changes(rows: Set[Row]): bool = all {
    s.version < CHANGES,
    rows != s.rows,
    allowed(rows),
    s' = { ...s, rows: rows, before: s.rows, behind: OLD_READS, version: s.version + 1 },
  }

  action register(r: Row): bool = changes(s.rows.filter(o => not(sameKey(o, r))).union(Set(r)))
  action expire(r: Row): bool = all { s.rows.contains(r), changes(s.rows.exclude(Set(r))) }

  // ---- the cluster monitor

  // Its timer, the first fetch, or an early refresh.
  action begin(g: Gid): bool = all {
    s.monitors.get(g).at == Idle,
    s' = { ...s, monitors: s.monitors.setBy(g, m => { ...m, at: Asking, fetching: TorMesh }) },
  }

  // The lists of both types are pushed to the prober at once, after the second RPC.
  pure def goOn(m: Monitor): Monitor =
    if (m.fetching == TorMesh) { ...m, at: Asking, fetching: InterTor, candidates: Set(), from: Set(), version: 0, answer: NO_LIST }
    else { ...m, at: Idle, fetching: TorMesh, candidates: Set(), from: Set(), version: 0, answer: NO_LIST, using: m.kept }

  pure def keep(m: Monitor, t: ListType, list: Pinglist): Monitor =
    { ...m, kept: m.kept.set(t, list), fetched: m.fetched.set(t, true),
      rolledBack: m.rolledBack or list.version < m.kept.get(t).version }

  // The state after g's monitor has become m.
  def moved(g: Gid, m: Monitor): State = { ...s, monitors: s.monitors.set(g, m),
    probed: s.probed.set(g, TYPES.mapBy(t => m.using.get(t).targets)) }

  // ---- the controller

  // A query returns the present state. An rqlite node that does not know yet that
  // it is no longer the leader returns an earlier one: the state before the last
  // change stands for it. This ends when the node learns about the new leader.
  action settles: bool = all { s.behind, s' = { ...s, behind: false } }

  action readsCandidates(g: Gid, old: bool): bool = all {
    s.monitors.get(g).at == Asking,
    old implies s.behind,
    val m = s.monitors.get(g)
    val read = if (old) { rows: s.before, version: s.version - 1 } else { rows: s.rows, version: s.version }
    s' = { ...s, monitors: s.monitors.set(g, { ...m, at: Selecting,
      candidates: candidatesOf(if (FRESH_QUERY) read.rows else START, REQUESTERS.get(g), m.fetching),
      from: read.rows, version: read.version }) },
  }

  // The second query, the choice and the response. found: the lookup of the
  // requester did not fail.
  action selects(g: Gid, found: bool, old: bool): bool = all {
    s.monitors.get(g).at == Selecting,
    found or LOOKUP_FAILS,
    old implies s.behind,
    old implies found,
    val m = s.monitors.get(g)
    val q = REQUESTERS.get(g)
    val me = if (found) lookup(if (old) s.before else s.rows, q) else { ...NOBODY, plane: q.plane }
    nondet chosen = oneOf(answers(q, me, m.fetching, m.candidates))
    s' = { ...s, monitors: s.monitors.set(g, { ...m, at: Answered, candidates: Set(), from: Set(), version: 0, answer:
      { made: true, targets: chosen, from: m.from, me: me, version: m.version,
        sampled: m.fetching == InterTor or chosen.size() < m.candidates.filter(r => eligible(q, me, TorMesh, r)).size() } }) },
  }

  // ---- the response

  action receives(g: Gid): bool = all {
    s.monitors.get(g).at == Answered,
    val m = s.monitors.get(g)
    nondet targets = oneOf(cuts(m.answer.targets))
    s' = moved(g, goOn(keep(m, m.fetching, { ...m.answer, targets: targets }))),
  }

  // The RPC ends without a response, at any stage. The controller may still
  // answer, but the call is over.
  action fails(g: Gid): bool = all {
    FAILURES,
    Set(Asking, Selecting, Answered).contains(s.monitors.get(g).at),
    val m = s.monitors.get(g)
    val lost = if (not(MATCH_RESPONSES) and m.at == Answered) { ...m, late: Set((m.fetching, m.answer)) } else m
    s' = moved(g, goOn(if (KEEP_ON_FAILURE) lost else { ...lost, kept: m.kept.set(m.fetching, NO_LIST) })),
  }

  // Only without MATCH_RESPONSES: the response of an earlier call is taken.
  action receivesLate(g: Gid): bool = all {
    s.monitors.get(g).late.size() > 0,
    val m = s.monitors.get(g)
    nondet x = oneOf(m.late)
    s' = { ...s, monitors: s.monitors.set(g, { ...keep(m, x._1, x._2), late: Set() }) },
  }

  action monitorStep(g: Gid): bool = any {
    begin(g),
    nondet old = oneOf(Set(true, false))
    readsCandidates(g, old),
    nondet found = oneOf(Set(true, false))
    nondet old = oneOf(Set(true, false))
    selects(g, found, old),
    receives(g),
  }

  action step = any {
    nondet r = oneOf(FABRIC)
    register(r),
    nondet r = oneOf(FABRIC)
    expire(r),
    settles,
    nondet g = oneOf(REQUESTERS.keys())
    monitorStep(g),
    nondet g = oneOf(REQUESTERS.keys())
    fails(g),
    nondet g = oneOf(REQUESTERS.keys())
    receivesLate(g),
  }

  // The same steps for random sampling, which picks an alternative at random: the
  // steps of the monitors are listed once more. Not used by the model checkers.
  action sampleStep = any {
    nondet g = oneOf(REQUESTERS.keys())
    monitorStep(g),
    nondet g = oneOf(REQUESTERS.keys())
    monitorStep(g),
    step,
  }

  // ----------------------------------------------------------------- safety

  // Every list that an agent has, or that is on its way to it, with the agent's
  // RNIC and the type of the list.
  val everyList: Set[(Row, ListType, Pinglist)] = REQUESTERS.keys().map(g => {
    val m = s.monitors.get(g)
    val held = TYPES.map(t => (t, m.kept.get(t))).union(TYPES.map(t => (t, m.using.get(t))))
    val coming = if (m.at == Answered) Set((m.fetching, m.answer)) else Set()
    held.union(coming).map(x => (REQUESTERS.get(g), x._1, x._2))
  }).flatten()

  // No RNIC probes itself.
  val NoSelfProbe: bool = everyList.forall(((q, _t, list)) => list.targets.forall(r => r.gid != q.gid))

  // ... nor another RNIC of its host, which may not reach the fabric, provided
  // that the controller found the requester's row.
  val NoKnownSameHost: bool = everyList.forall(((_q, _t, list)) => list.me.host != 0 implies
    list.targets.forall(r => r.host != list.me.host))
  // The same without the condition.
  val NoSameHost: bool = everyList.forall(((q, _t, list)) => list.targets.forall(r => r.host != q.host))

  // No list has two targets with the same GID.
  pure def distinct(targets: Set[Row]): bool = targets.forall(a => targets.forall(b => a.gid == b.gid implies a == b))
  val NoDuplicateInList: bool = everyList.forall(((_q, _t, list)) => distinct(list.targets))
  // Neither do the two lists together, which the prober works through.
  val NoDuplicateTarget: bool = REQUESTERS.keys().forall(g => {
    val lists = s.monitors.get(g).using
    distinct(lists.get(TorMesh).targets) and distinct(lists.get(InterTor).targets)
      and lists.get(TorMesh).targets.map(r => r.gid).intersect(lists.get(InterTor).targets.map(r => r.gid)) == Set()
  })

  // Every target was active when the registry was queried for this list, with the
  // same responder and location.
  val ValidTarget: bool = everyList.forall(((_q, _t, list)) => list.targets.subseteq(list.from))

  // The rules of the topology: the ToR mesh stays in the ToR, inter-ToR targets
  // are in other ToRs, one in each, and both use one address family. Where the
  // plane matters, targets are on the requester's.
  val TopologyConsistency: bool = everyList.forall(((q, t, list)) => and {
    if (t == TorMesh) list.targets.forall(r => r.tor == q.tor)
    else list.targets.forall(r => r.tor != q.tor) and tors(list.targets).size() == list.targets.size(),
    list.targets.forall(r => r.family == q.family),
    (planeMatters(q, t) and list.me.plane != 0) implies list.targets.forall(r => r.plane == list.me.plane),
  })

  // A list is not longer than the configured limits.
  val BoundedAssignment: bool = REQUESTERS.keys().forall(g => {
    val q = REQUESTERS.get(g)
    val m = s.monitors.get(g)
    TYPES.forall(t => m.kept.get(t).targets.size() <= AGENT_CAP) and everyList.forall(((p, t, list)) =>
      if (t == InterTor) list.targets.size() <= SAMPLE
      else (p.tor == 0 and MESH_CAP > 0) implies list.targets.size() <= MESH_CAP)
  })

  // Nothing is left out without a reason: the mesh has every eligible RNIC, up to
  // the cap, and the inter-ToR list an RNIC from every ToR that has one, up to
  // SAMPLE. The rule is stated for the response, before the agent cuts it.
  pure def reachable(q: Row, me: Requester, t: ListType, rows: Set[Row]): Set[Row] = rows.filter(r => and {
    not(r.gid == q.gid),
    me.host != 0 implies r.host != me.host,
    r.family == q.family,
    (planeMatters(q, t) and me.plane != 0) implies r.plane == me.plane,
    if (t == TorMesh) r.tor == q.tor else r.tor != q.tor,
  })
  pure def complete(q: Row, t: ListType, list: Pinglist, rows: Set[Row]): bool = {
    val wanted = reachable(q, list.me, t, rows)
    if (t == InterTor) tors(list.targets).size() == least(SAMPLE, tors(wanted).size())
    else if (q.tor == 0 and MESH_CAP > 0) list.targets.size() == least(MESH_CAP, wanted.size())
    else list.targets == wanted
  }
  val FullCoverage: bool = REQUESTERS.keys().forall(g => {
    val m = s.monitors.get(g)
    m.at == Answered implies complete(REQUESTERS.get(g), m.fetching, m.answer, m.answer.from)
  })

  // A list is never replaced by one from an older state of the registry.
  val NoRollback: bool = REQUESTERS.keys().forall(g => not(s.monitors.get(g).rolledBack))

  // A failure takes no list away: once one has arrived, the agent has one.
  val FailureKeepsList: bool = REQUESTERS.keys().forall(g => TYPES.forall(t =>
    s.monitors.get(g).fetched.get(t) implies s.monitors.get(g).kept.get(t).made))

  // --------------------------------------------------------------- liveness

  action asks(g: Gid): bool = begin(g)
  action queries(g: Gid): bool = readsCandidates(g, false)
  action chooses(g: Gid): bool = selects(g, true, false)

  // The assumptions. The timer of every monitor fires again and again, and a call
  // ends, with a response or without:
  temporal MonitorsRun: bool = REQUESTERS.keys().forall(g => and {
    asks(g).weakFair(s),
    any { monitorStep(g), fails(g) }.weakFair(s),
  })
  // Of the calls for each list, again and again one is answered:
  action answersFor(g: Gid, t: ListType, stage: At): bool = all {
    s.monitors.get(g).fetching == t,
    s.monitors.get(g).at == stage,
    any { queries(g), chooses(g), receives(g) },
  }
  temporal CallsSucceed: bool = REQUESTERS.keys().forall(g => TYPES.forall(t => and {
    answersFor(g, t, Asking).strongFair(s),
    answersFor(g, t, Selecting).strongFair(s),
    answersFor(g, t, Answered).strongFair(s),
  }))

  // What the prober probes is right for the registry as it is now: valid targets
  // with their present responders, and no RNIC or ToR missing.
  def converged(g: Gid): bool = TYPES.forall(t => {
    val list = s.monitors.get(g).using.get(t)
    val q = REQUESTERS.get(g)
    list.targets.subseteq(reachable(q, lookup(s.rows, q), t, s.rows))
      and complete(q, t, { ...list, me: lookup(s.rows, q) }, s.rows)
  })

  // Every rqlite node learns who the leader is:
  temporal LeaderKnown: bool = settles.weakFair(s)

  // The registry stops to change after CHANGES changes, or before. From some time
  // after that on, every list is right.
  temporal Converged: bool = REQUESTERS.keys().forall(g => eventually(always(converged(g))))
  temporal EventualConvergence: bool = (MonitorsRun and CallsSucceed and LeaderKnown) implies Converged
  // The claims with one assumption left out: each is false.
  temporal ConvergedWithoutAnswers: bool = (MonitorsRun and LeaderKnown) implies Converged
  temporal ConvergedWithoutTimer: bool = (CallsSucceed and LeaderKnown) implies Converged

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  // The two queries of one request see different states.
  val NeverMixed: bool = REQUESTERS.keys().forall(g =>
    s.monitors.get(g).at == Selecting implies s.monitors.get(g).version == s.version)
  // The two lists in use come from different states.
  val NeverApart: bool = REQUESTERS.keys().forall(g => {
    val lists = s.monitors.get(g).using
    TYPES.forall(t => lists.get(t).targets != Set()) implies
      lists.get(TorMesh).version == lists.get(InterTor).version
  })
  // A target has a new responder, and the prober still uses the old one.
  val NeverOldResponder: bool = REQUESTERS.keys().forall(g => TYPES.forall(t =>
    s.monitors.get(g).using.get(t).targets.forall(r => not(s.rows.exists(o => sameKey(o, r) and o.responder != r.responder)))))
  // The inter-ToR list has as many targets as it may have.
  val NeverFullSample: bool = REQUESTERS.keys().forall(g =>
    s.monitors.get(g).using.get(InterTor).targets.size() < SAMPLE)
  // The mesh was cut.
  val NeverCapped: bool = REQUESTERS.keys().forall(g => not(s.monitors.get(g).using.get(TorMesh).sampled))
  // Two monitors are served at the same time.
  val NeverParallel: bool = REQUESTERS.keys().filter(g => s.monitors.get(g).at == Selecting).size() < 2
}

// ----------------------------------------------------------------- fabrics

// What the instances choose from.
module fabrics {
  // The RNIC that asks.
  pure val ASKING = { gid: 1, text: 0, host: 1, family: 6, tor: 1, plane: 1, responder: 1 }
  // Seven RNICs of four hosts in three ToRs and two planes. RNIC 2 is in the host of
  // the one that asks, 5 on another plane, and 7 has another address family.
  pure val SEVEN = Set(
    ASKING,
    { gid: 2, text: 0, host: 1, family: 6, tor: 2, plane: 1, responder: 1 },
    { gid: 3, text: 0, host: 2, family: 6, tor: 1, plane: 1, responder: 1 },
    { gid: 4, text: 0, host: 3, family: 6, tor: 2, plane: 1, responder: 1 },
    { gid: 5, text: 0, host: 3, family: 6, tor: 3, plane: 2, responder: 1 },
    { gid: 6, text: 0, host: 4, family: 6, tor: 3, plane: 1, responder: 1 },
    { gid: 7, text: 0, host: 2, family: 4, tor: 1, plane: 1, responder: 1 })
  // RNIC 3 after a restart of its agent, and after a move to another ToR.
  pure val RESTARTED = { gid: 3, text: 0, host: 2, family: 6, tor: 1, plane: 1, responder: 2 }
  pure val MOVED = { gid: 3, text: 0, host: 2, family: 6, tor: 2, plane: 1, responder: 2 }
  // The same RNICs without a ToR, except RNIC 7.
  pure val ASKING_UNTAGGED = { gid: 1, text: 0, host: 1, family: 6, tor: 0, plane: 1, responder: 1 }
  pure val UNTAGGED = Set(
    ASKING_UNTAGGED,
    { gid: 2, text: 0, host: 1, family: 6, tor: 0, plane: 1, responder: 1 },
    { gid: 3, text: 0, host: 2, family: 6, tor: 0, plane: 1, responder: 1 },
    { gid: 4, text: 0, host: 3, family: 6, tor: 0, plane: 1, responder: 1 },
    { gid: 5, text: 0, host: 3, family: 6, tor: 0, plane: 2, responder: 1 },
    { gid: 6, text: 0, host: 4, family: 6, tor: 0, plane: 1, responder: 1 },
    { gid: 7, text: 0, host: 5, family: 6, tor: 1, plane: 1, responder: 1 })
  // Three RNICs of three hosts in two ToRs.
  pure val THREE = Set(
    ASKING,
    { gid: 3, text: 0, host: 2, family: 6, tor: 1, plane: 1, responder: 1 },
    { gid: 4, text: 0, host: 3, family: 6, tor: 2, plane: 1, responder: 1 })
  // Four hosts with two rails each, in two racks, each with one ToR for each rail.
  pure val RAILS = tuples(1.to(4), 1.to(2)).map(((h, r)) =>
    { gid: 10 * h + r, text: 0, host: h, family: 6, tor: 10 * r + (if (h <= 2) 1 else 2), plane: r, responder: 1 })
}

// ---------------------------------------------------------------- instances

// The implementation, with one monitor. RNIC 3 can restart and move to another ToR.
module controller {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The same with a larger sample.
module two_samples {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 2, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// No RNIC moves to another ToR.
module fixed_tors {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The controller always finds the row of the requester.
module known_requester {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = false, REQUESTER_LEAVES = false, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// RNICs without a ToR. They form one mesh, which is capped.
module untagged {
  import fabrics.*
  import pinglist(FABRIC = UNTAGGED.union(Set({ gid: 3, text: 0, host: 2, family: 6, tor: 0, plane: 1, responder: 2 })),
    START = UNTAGGED, REQUESTERS = Map(1 -> ASKING_UNTAGGED),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The same without a cap.
module untagged_unlimited {
  import fabrics.*
  import pinglist(FABRIC = UNTAGGED.union(Set({ gid: 3, text: 0, host: 2, family: 6, tor: 0, plane: 1, responder: 2 })),
    START = UNTAGGED, REQUESTERS = Map(1 -> ASKING_UNTAGGED),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 0, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The agent cuts the lists.
module short_agent_cap {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set({ gid: 8, text: 0, host: 5, family: 6, tor: 1, plane: 1, responder: 1 })),
    START = SEVEN.union(Set({ gid: 8, text: 0, host: 5, family: 6, tor: 1, plane: 1, responder: 1 })), REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 1,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Four hosts with two rails each, in two racks, each with one ToR for each rail.
module rails {
  import fabrics.*
  import pinglist(FABRIC = RAILS,
    START = RAILS, REQUESTERS = Map(11 -> { gid: 11, text: 0, host: 1, family: 6, tor: 11, plane: 1, responder: 1 }),
    CHANGES = 1, SAMPLE = 2, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Two hosts ask at the same time.
module two_monitors {
  import fabrics.*
  import pinglist(FABRIC = THREE.union(Set(RESTARTED)),
    START = THREE, REQUESTERS = Map(1 -> ASKING, 4 -> { gid: 4, text: 0, host: 3, family: 6, tor: 2, plane: 1, responder: 1 }),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = false, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// A query can return an earlier state, as rqlite allows by default for less than a
// second after a change of the leader.
module old_reads {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = true,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Smaller, for liveness.
module monitor_live {
  import fabrics.*
  import pinglist(FABRIC = THREE.union(Set(RESTARTED)),
    START = THREE, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = false, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The same with queries that return an earlier state.
module old_reads_live {
  import fabrics.*
  import pinglist(FABRIC = THREE.union(Set(RESTARTED)),
    START = THREE, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 2, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = false, REQUESTER_LEAVES = true, OLD_READS = true,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// An assumption about the registry is violated.

// The registry has rows of another client for RNICs 1 and 3, in another spelling.
module two_spellings {
  import fabrics.*
  import pinglist(FABRIC = THREE.union(Set({ gid: 1, text: 1, host: 9, family: 6, tor: 1, plane: 1, responder: 9 }, { gid: 3, text: 1, host: 9, family: 6, tor: 1, plane: 1, responder: 9 })),
    START = THREE.union(Set({ gid: 1, text: 1, host: 9, family: 6, tor: 1, plane: 1, responder: 9 }, { gid: 3, text: 1, host: 9, family: 6, tor: 1, plane: 1, responder: 9 })), REQUESTERS = Map(1 -> ASKING),
    CHANGES = 0, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// The implementation without one mechanism.

// Keep the requester's own RNIC.
module probe_self {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = false, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Keep the other RNICs of its host.
module probe_own_host {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = false, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Keep targets of another address family.
module any_family {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = false, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Keep targets on another plane.
module any_plane {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = false, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Query the RNICs of all ToRs for both lists.
module any_tor {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = false, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Take several inter-ToR targets from one ToR.
module many_per_tor {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set({ gid: 8, text: 0, host: 5, family: 6, tor: 2, plane: 1, responder: 1 })),
    START = SEVEN.union(Set({ gid: 8, text: 0, host: 5, family: 6, tor: 2, plane: 1, responder: 1 })), REQUESTERS = Map(1 -> ASKING),
    CHANGES = 0, SAMPLE = 3, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = false,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Choose the sample first and filter it then.
module sample_first {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = false, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Take a target from every ToR.
module unlimited {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = false, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Answer from the registry as it was when the controller started.
module cached_registry {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = false, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}

// Drop the list when its RPC fails.
module forget_on_failure {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = false, MATCH_RESPONSES = true).*
}

// Take the response of an earlier call.
module any_response {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED)),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING),
    CHANGES = 1, SAMPLE = 1, MESH_CAP = 2, AGENT_CAP = 9,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = false,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = false).*
}

// Not checked, but replayed against the monitors and the controller
// (pinglist_mbt_test.go): one RNIC in a ToR, whose row can lack the plane, and one
// without a ToR. No list is cut, since the implementation chooses at random then.
module replayed {
  import fabrics.*
  import pinglist(FABRIC = SEVEN.union(Set(RESTARTED, MOVED,
      { gid: 1, text: 0, host: 1, family: 6, tor: 1, plane: 0, responder: 1 },
      { gid: 8, text: 0, host: 5, family: 6, tor: 0, plane: 2, responder: 1 },
      { gid: 9, text: 0, host: 6, family: 6, tor: 0, plane: 1, responder: 1 },
      { gid: 10, text: 0, host: 6, family: 6, tor: 0, plane: 2, responder: 1 },
      { gid: 11, text: 0, host: 5, family: 6, tor: 0, plane: 2, responder: 1 })),
    START = SEVEN, REQUESTERS = Map(1 -> ASKING, 8 -> { gid: 8, text: 0, host: 5, family: 6, tor: 0, plane: 2, responder: 1 }),
    CHANGES = 1000, SAMPLE = 2, MESH_CAP = 0, AGENT_CAP = 99,
    FAILURES = true, LOOKUP_FAILS = true, REQUESTER_LEAVES = true, OLD_READS = true,
    EXCLUDE_SELF = true, EXCLUDE_HOST = true, SAME_FAMILY = true, SAME_PLANE = true, BY_TOR = true, ONE_PER_TOR = true,
    FILTER_FIRST = true, LIMITED = true, FRESH_QUERY = true, KEEP_ON_FAILURE = true, MATCH_RESPONSES = true).*
}
