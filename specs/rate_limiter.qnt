// The rate limiters of the prober and the loop that schedules its sends, while
// pinglists, traced flows, rate caps and the throttle multiplier change.
//
// RATE_LIMITER.md in this directory describes the model, its properties and the
// mapping to the code. checks.json lists every check with its expected outcome.
//
// Time is a number of ticks. The probe loop reads the clock once for each
// iteration and decides everything by that reading. All times in the state are
// therefore relative to the loop's last reading, and "lag" is how much later it is
// now. So the state stays finite although the executions are endless.

// What the model and its instances share.
module choices {
  // The three passes of the probe loop. Each has a limiter of its own.
  type Kind = Mesh | Inter | Service

  // What the implementation does. The first group is true in it. The second one has
  // two repairs, which it does not have.
  type Mechanisms = {
    books: bool,                 // a send takes a slot of its limiter
    no_credit: bool,             // slots that pass unused are lost
    keeps_next: bool,            // a new rate leaves the next slot where it is
    keeps_slow: bool,            // a new pinglist keeps the multiplier
    recounts: bool,              // ... and its rates follow the number of targets
    spaces_restarts: bool,       // a pass cut short by an update still ends its interval
    keeps_other: bool,           // new flows do not restart the pinglist passes
    keeps_failed: bool,          // a failed send gives no slot back
    recovers: bool,              // the watchdog also goes back up
    rotates: bool,               // kinds that are ready take turns

    limits_empty: bool,          // a kind without targets keeps its limiter on
    knows_new: bool,             // the loop wakes up for a pass that an update cut short
  }

  // What can change: the pinglists, the traced flows, the rate caps, and the load of
  // the host, which the watchdog sees.
  type Change = Lists | Flows | Caps | Load
  pure val EVERYTHING: Set[Change] = Set(Lists, Flows, Caps, Load)

  // The implementation.
  pure val AGENT: Mechanisms = {
    books: true, no_credit: true, keeps_next: true, keeps_slow: true, recounts: true, spaces_restarts: true,
    keeps_other: true, keeps_failed: true, recovers: true, rotates: true,
    limits_empty: false, knows_new: false,
  }
}

module rate_limiter {
  import choices.*

  // ------------------------------------------------------------------ types

  // interval: ticks between two sends; 0 is a limiter that is off. owed: ticks until
  // the next send is allowed. As a token bucket: its capacity is one token, a token
  // is worth "interval" ticks, and "owed" is what is missing from a full bucket.
  type Limiter = { interval: int, owed: int }

  // todo: the targets that this pass still has to visit. known: the loop knows that
  // the pass has targets. due: ticks until the next pass may start.
  type Pass = { todo: List[int], known: bool, due: int }

  // Where the loop is in its iteration:
  //   Looking   before it reads the clock and refreshes the passes
  //   Choosing  before it asks the limiters
  //   Allowed   a limiter has allowed a send, which is not booked yet
  //   Booked    the permit is given: the slot is taken
  //   Sending   the send was attempted and has not returned
  //   Asleep    until "wait" ticks after the reading of the clock
  type At = Looking | Choosing | Allowed | Booked | Sending | Asleep
  // wait: of a sleep; in Booked, what the limiter still owed when it was booked.
  type Loop = { at: At, kind: Kind, target: int, wait: int }

  type Reading = Over | Between | Clear

  // What a window of time has seen of one kind. For the properties only.
  type Seen = {
    permits: int,
    free: int,                   // ... of these, not charged, or given before their slot
    attempts: int,               // counted in windows that start at one
    sent: int,                   // ... successful ones
    booked: int, last: int,      // ticks charged for the permits, and for the last one
    before: int,                 // owed before the first permit
    lost: int,                   // ticks that passed with a full bucket
    fastest: int,                // the shortest interval that was set in the window
    granted: int,                // UNIT * the integral of the rate
  }
  // A window starts at any permit (or attempt) and ends after HORIZON ticks.
  type Window = {
    on: bool,
    age: int,                    // the loop's reading of the clock - the start
    seen: Kind -> Seen,
    visits: int,                 // permits for TARGET
    changed: bool,               // a rate or a list has changed, or the loop has just got a list
    emptied: int,                // updates that left a kind without targets
  }

  type State = {
    limits: Kind -> Limiter,
    passes: Kind -> Pass,
    loop: Loop,
    lag: int,
    turn: int,                   // the kind that goes first among those that are ready
    // The configuration, which other goroutines change.
    lists: Kind -> List[int],
    periods: Kind -> int,
    slow: int,                   // 1 / the multiplier that the prober has
    news: { pinglists: bool, flows: bool },   // lists that the loop has not seen
    // The watchdog. pending: it has not told the prober about its level yet.
    level: int, pending: bool,
    // The environment.
    calm: bool,                  // nothing changes any more
    gap: int,                    // ticks since the last update of a list, up to GAP
    window: Window,
  }

  // -------------------------------------------------------------- constants

  const KINDS: List[Kind]        // the kinds that exist, in the order of the loop
  const TICK: Set[int]           // how many ticks pass at once
  const INTERVAL: Kind -> int    // the least time between two passes
  // What the configuration can be. A period is the inverse of a rate cap: of one
  // target for the pinglists, of all flows together for Service. 0 is no cap.
  const PINGLISTS: Set[Kind -> List[int]]
  const FLOWS: Set[List[int]]
  const PERIODS: Set[Kind -> int]
  const LADDER: List[int]        // the inverse multipliers of the watchdog
  // The environment.
  const SLOW: int                // an iteration of the loop takes at most so long
  const LATE: int                // ... and a sleep ends at most so late
  const MAX_SLEEP: int
  const GAP: int                 // updates of the lists are at least so far apart
  const CHANGES: Set[Change]     // what changes
  const CALMS: bool              // ... and stop to change some time
  const CODE: Mechanisms
  // The window. No kind in WATCH: none.
  const WATCH: Set[Kind]
  const FROM_ATTEMPT: bool       // it starts at an attempt, not at a permit
  const TARGET: int              // if not 0, it starts at a permit for this target
  const HORIZON: int
  const UNIT: int                // a multiple of every interval, or 0

  // ---------------------------------------------------------------- helpers

  var s: State

  pure val kinds: Set[Kind] = KINDS.indices().map(i => KINDS[i])
  pure def least(a: int, b: int): int = if (a < b) a else b
  pure def most(a: int, b: int): int = if (a > b) a else b
  pure def elements(l: List[int]): Set[int] = l.indices().map(i => l[i])
  pure def without(l: List[int], x: int): List[int] = l.select(y => y != x)

  // scaledRate, serviceAggregateRate and RateLimiter.SetRate: the interval is the
  // inverse of the rate, rounded down.
  pure def intervalOf(k: Kind, targets: int, period: int, slow: int): int =
    if (k == Service) period * slow
    else if (targets > 0) most(period, INTERVAL.get(k)) * slow / targets
    else if (CODE.limits_empty) most(period, INTERVAL.get(k)) * slow
    else 0

  pure def intervals(lists: Kind -> List[int], periods: Kind -> int, slow: int): Kind -> int =
    kinds.mapBy(k => intervalOf(k, lists.get(k).length(), periods.get(k), slow))

  pure val NOTHING: Seen = { permits: 0, free: 0, attempts: 0, sent: 0, booked: 0, last: 0, before: 0, lost: 0, fastest: 0, granted: 0 }
  pure val NO_WINDOW: Window = { on: false, age: 0, seen: WATCH.mapBy(_ => NOTHING), visits: 0, changed: false, emptied: 0 }
  pure def at(where: At): Loop = { at: where, kind: KINDS[0], target: 0, wait: 0 }

  action init = {
    nondet pinglists = oneOf(PINGLISTS)
    nondet flows = oneOf(FLOWS)
    nondet periods = oneOf(PERIODS)
    val lists = kinds.mapBy(k => if (k == Service) flows else pinglists.get(k))
    s' = {
      limits: kinds.mapBy(k => { interval: intervals(lists, periods, LADDER[0]).get(k), owed: 0 }),
      passes: kinds.mapBy(_ => { todo: [], known: false, due: 0 }),
      loop: at(Looking), lag: 0,
      lists: lists, periods: periods, slow: LADDER[0], news: { pinglists: true, flows: true },
      level: 0, pending: false, calm: CHANGES == Set(), gap: GAP, turn: 0, window: NO_WINDOW,
    }
  }

  // ---- time

  // The sleep is over, or the next step of the loop is due.
  def latest: int = if (s.loop.at == Asleep) s.loop.wait + LATE else SLOW

  action tick(d: int): bool = all {
    s.lag < latest,
    s' = { ...s, lag: s.lag + d, gap: least(GAP, s.gap + d), window: grants(d) },
  }

  // The rates of now for the next d ticks.
  def grants(d: int): Window =
    if (not(s.window.on) or UNIT == 0) s.window
    else { ...s.window, seen: WATCH.mapBy(k => {
      val w = s.window.seen.get(k)
      val interval = s.limits.get(k).interval
      { ...w, granted: w.granted + (if (interval > 0) d * UNIT / interval else 0) }
    }) }

  // ---- the probe loop

  // It reads the clock: "lag" ticks have passed since it did so before.
  pure def paid(l: Limiter, ticks: int): Limiter =
    { ...l, owed: if (CODE.no_credit) most(0, l.owed - ticks) else most(-(2 * l.interval), l.owed - ticks) }

  def aged: Window = {
    val age = s.window.age + s.lag
    if (not(s.window.on) or age > HORIZON) NO_WINDOW
    else { ...s.window, age: age, seen: WATCH.mapBy(k => {
      val w = s.window.seen.get(k)
      { ...w, lost: w.lost + most(0, s.lag - most(0, s.limits.get(k).owed)) }
    }) }
  }

  // refreshPasses
  def cut(k: Kind): bool =
    if (CODE.keeps_other) (if (k == Service) s.news.flows else s.news.pinglists)
    else s.news.flows or s.news.pinglists

  def refreshed(k: Kind): Pass = {
    val p = s.passes.get(k)
    val due = if (cut(k) and not(CODE.spaces_restarts)) 0 else most(0, p.due - s.lag)
    val todo = if (cut(k)) [] else p.todo
    if (todo != [] or due > 0)
      { todo: todo, due: due, known: if (not(cut(k))) p.known else CODE.knows_new and s.lists.get(k) != [] }
    else
      { todo: s.lists.get(k), known: s.lists.get(k) != [], due: INTERVAL.get(k) }
  }

  action looks: bool = all {
    s.loop.at == Looking,
    s' = { ...s, lag: 0, loop: at(Choosing), news: { pinglists: false, flows: false }, window: aged,
      limits: kinds.mapBy(k => paid(s.limits.get(k), s.lag)), passes: kinds.mapBy(k => refreshed(k)) },
  }

  // sendDelay, by the loop's reading of the clock.
  def delay(k: Kind): int = {
    val l = s.limits.get(k)
    if (l.interval == 0) 0 else most(0, l.owed)
  }

  // nextSend after refreshPasses: the first of the kinds whose slot comes soonest,
  // or how long to sleep.
  def active(k: Kind): bool = s.passes.get(k).todo != []
  def soonest(delays: Set[int]): int = delays.fold(-1, (a, b) => if (a < 0 or b < a) b else a)

  // The rank of a kind among those with the same delay.
  def rank(i: int): int = if (CODE.rotates) (i - s.turn + KINDS.length()) % KINDS.length() else i
  def isBest(i: int): bool = and {
    active(KINDS[i]),
    KINDS.indices().forall(j => active(KINDS[j]) implies or {
      delay(KINDS[i]) < delay(KINDS[j]),
      delay(KINDS[i]) == delay(KINDS[j]) and rank(i) <= rank(j),
    }),
  }
  def sendWait: int = soonest(kinds.filter(k => active(k)).map(k => delay(k)))
  def startWait: int = soonest(kinds.filter(k => not(active(k)) and s.passes.get(k).known).map(k => s.passes.get(k).due))
  def emptyWait: int = soonest(kinds.filter(k => not(active(k))).map(k => s.passes.get(k).due))
  def nextWait: int =
    if (sendWait < 0) (if (startWait >= 0) startWait else emptyWait)
    else if (startWait >= 0 and startWait < sendWait) startWait
    else sendWait

  // The pinglist passes visit their targets in the order of the list. Those of the
  // flows have a new random order each time: any flow that is left can be next.
  action chooses(x: int): bool = all {
    s.loop.at == Choosing,
    nextWait == 0,
    KINDS.indices().exists(i => isBest(i) and nextOf(KINDS[i]).contains(x)),
    val i = KINDS.indices().filter(i => isBest(i)).fold(0, (_, j) => j)
    s' = { ...s, loop: { at: Allowed, kind: KINDS[i], target: x, wait: 0 },
      passes: s.passes.setBy(KINDS[i], p => { ...p, todo: without(p.todo, x) }),
      turn: if (CODE.rotates) (i + 1) % KINDS.length() else 0 },
  }
  def nextOf(k: Kind): Set[int] = {
    val todo = s.passes.get(k).todo
    if (todo == []) Set() else if (k == Service) elements(todo) else Set(todo[0])
  }

  action sleeps: bool = all {
    s.loop.at == Choosing,
    nextWait != 0,
    s' = { ...s, loop: { ...at(Asleep), wait: least(nextWait, MAX_SLEEP) } },
  }

  action wakes: bool = all {
    s.loop.at == Asleep,
    s.lag >= s.loop.wait,
    s' = { ...s, loop: at(Looking) },
  }

  // reserveSend, RateLimiter.Reserve. opens: a window starts with this permit.
  action books(opens: bool): bool = all {
    s.loop.at == Allowed,
    val k = s.loop.kind
    val l = s.limits.get(k)
    val starts = and { opens, not(s.window.on), not(FROM_ATTEMPT), WATCH.contains(k), TARGET == 0 or TARGET == s.loop.target }
    val window = if (starts) opened(0) else s.window
    s' = { ...s, loop: { ...s.loop, at: Booked, wait: most(0, l.owed) },
      limits: s.limits.set(k, if (CODE.books) { ...l, owed: l.owed + l.interval } else l),
      window: if (not(window.on) or not(WATCH.contains(k))) window else { ...window,
        visits: window.visits + (if (TARGET == s.loop.target) 1 else 0),
        seen: window.seen.setBy(k, w => { ...w, permits: w.permits + 1, free: w.free + (if (l.interval == 0 or l.owed > 0) 1 else 0),
          booked: w.booked + l.interval, last: l.interval }) } },
  }
  def opened(age: int): Window = { ...NO_WINDOW, on: true, age: age,
    changed: s.news.pinglists or s.news.flows, seen: WATCH.mapBy(k => {
      val l = s.limits.get(k)
      // The time since the loop's reading of the clock belongs to the window.
      { ...NOTHING, before: l.owed, fastest: l.interval, granted: if (UNIT > 0 and l.interval > 0) s.lag * UNIT / l.interval else 0 }
    }) }

  // sendProbe hands the probe to the RNIC, or rejects a malformed target.
  action transmits(opens: bool): bool = all {
    s.loop.at == Booked,
    val k = s.loop.kind
    val starts = opens and FROM_ATTEMPT and not(s.window.on) and WATCH.contains(k)
    val window = if (starts) opened(-s.lag) else s.window
    s' = { ...s, loop: { ...s.loop, at: Sending, wait: 0 },
      window: if (not(window.on) or not(FROM_ATTEMPT) or not(WATCH.contains(k))) window
        else { ...window, seen: window.seen.setBy(k, w => { ...w, attempts: w.attempts + 1 }) } },
  }
  action rejects: bool = all { s.loop.at == Booked, s' = { ...s, loop: at(Looking) } }

  // The send completion arrives, or an error or a timeout ends the wait for it.
  action returns(ok: bool): bool = all {
    s.loop.at == Sending,
    val k = s.loop.kind
    s' = { ...s, loop: at(Looking),
      limits: if (ok or CODE.keeps_failed) s.limits else s.limits.setBy(k, l => { ...l, owed: most(0, l.owed - l.interval) }),
      window: if (not(s.window.on) or not(ok) or not(FROM_ATTEMPT) or not(WATCH.contains(k))) s.window
        else { ...s.window, seen: s.window.seen.setBy(k, w => { ...w, sent: w.sent + 1 }) } },
  }

  action loopStep: bool = any {
    looks,
    nondet x = oneOf(kinds.map(k => nextOf(k)).flatten())
    chooses(x),
    sleeps, wakes,
    nondet opens = oneOf(Set(true, false))
    books(opens),
    nondet opens = oneOf(Set(true, false))
    transmits(opens),
    rejects,
    nondet ok = oneOf(Set(true, false))
    returns(ok),
  }

  // ---- the configuration

  // applyRatesLocked. Every change is one step: it holds rateMu, and the loop sees a
  // new list only when targetsMu is free again.
  def applied(n: State, slow: int): State = {
    val news = intervals(if (CODE.recounts) n.lists else s.lists, n.periods, slow)
    { ...n,
      limits: kinds.mapBy(k => { interval: news.get(k), owed: if (CODE.keeps_next) s.limits.get(k).owed else 0 }),
      window: if (not(s.window.on)) s.window else { ...s.window,
        changed: true,
        // More updates than ticks change nothing: a pass has one early permit at most.
        emptied: least(HORIZON, s.window.emptied + kinds.filter(k => n.lists.get(k) == [] and s.lists.get(k) != []).size()),
        seen: WATCH.mapBy(k => {
          val w = s.window.seen.get(k)
          { ...w, fastest: if (news.get(k) == 0) w.fastest else if (w.fastest == 0) news.get(k) else least(w.fastest, news.get(k)) }
        }) } }
  }

  // UpdateTargets
  action updatesPinglists(lists: Kind -> List[int]): bool = all {
    not(s.calm), CHANGES.contains(Lists),
    s.gap >= GAP,
    s' = applied({ ...s, news: { ...s.news, pinglists: true }, gap: 0,
      lists: kinds.mapBy(k => if (k == Service) s.lists.get(k) else lists.get(k)) }, if (CODE.keeps_slow) s.slow else 1),
  }

  // UpdateServiceTargets does not touch the limiters.
  action updatesFlows(flows: List[int]): bool = all {
    not(s.calm), CHANGES.contains(Flows), kinds.contains(Service),
    s.gap >= GAP,
    s' = { ...s, news: { ...s.news, flows: true }, gap: 0, lists: s.lists.set(Service, flows),
      window: if (s.window.on) { ...s.window, changed: true } else s.window },
  }

  // SetPerTypeRateLimit
  action setsCaps(periods: Kind -> int): bool = all {
    not(s.calm), CHANGES.contains(Caps),
    periods != s.periods,
    s' = applied({ ...s, periods: periods }, s.slow),
  }

  // ---- the watchdog

  // Watchdog.tick: one step of the ladder at a time.
  pure def nextLevel(level: int, r: Reading): int =
    if (r == Over) least(level + 1, LADDER.length() - 1)
    else if (r == Clear and CODE.recovers) most(level - 1, 0)
    else level

  action samples(r: Reading): bool = all {
    not(s.pending),
    (s.calm or not(CHANGES.contains(Load))) implies r == Clear,
    val level = nextLevel(s.level, r)
    s' = { ...s, level: level, pending: level != s.level },
  }

  // SetRateMultiplier
  action throttles: bool = all {
    s.pending,
    s' = applied({ ...s, pending: false, slow: LADDER[s.level] }, LADDER[s.level]),
  }

  action calms: bool = all { CALMS, not(s.calm), s' = { ...s, calm: true } }

  action configStep: bool = any {
    nondet lists = oneOf(PINGLISTS)
    updatesPinglists(lists),
    nondet flows = oneOf(FLOWS)
    updatesFlows(flows),
    nondet periods = oneOf(PERIODS)
    setsCaps(periods),
    nondet r = oneOf(Set(Over, Between, Clear))
    samples(r),
    throttles,
    calms,
  }

  action step = any {
    nondet d = oneOf(TICK)
    tick(d),
    loopStep,
    configStep,
  }

  // The same steps for random sampling, which picks an alternative at random. Those of
  // the loop and of the watchdog are listed again, so that a trace is not mostly
  // updates. Not used by the model checkers.
  action sampleStep = any {
    loopStep, loopStep, loopStep,
    nondet r = oneOf(Set(Over, Between, Clear))
    samples(r),
    throttles,
    step,
  }

  // ----------------------------------------------------------------- safety
  //
  // Those about a window hold for every window of up to HORIZON ticks, wherever it
  // starts. Windows start at a permit: any other one has no more permits than the one
  // that starts at its first permit.

  def seen(k: Kind): Seen = s.window.seen.get(k)
  // Holds for all watched kinds while there is a window.
  def always_seen(claim: (Seen) => bool): bool = s.window.on implies WATCH.forall(k => claim(seen(k)))

  // The limiter gives one permit, and one more for each interval that passes. If the
  // rate changes in the window, the shortest interval counts.
  val RateBound: bool = always_seen(w => (w.permits - 1) * w.fastest <= s.window.age)

  // The exact bound when the rate changes: every permit but the last is paid for with
  // the interval that was set when it was given.
  val ChargeBound: bool = always_seen(w => w.booked - w.last <= s.window.age)

  // A bucket holds one token at most: no two permits at once, and no credit.
  val BurstBound: bool = and {
    kinds.forall(k => s.limits.get(k).owed >= 0),
    always_seen(w => s.window.age == 0 implies w.permits <= 1),
  }

  // Every tick pays for one tick of a permit or is lost because the bucket was full.
  val TokenConservation: bool = s.window.on implies WATCH.forall(k =>
    seen(k).before + seen(k).booked + seen(k).lost == s.window.age + s.limits.get(k).owed)

  // All kinds together: the sum of what the configuration allows each of them.
  val AggregateRateBound: bool = s.window.on implies
    WATCH.fold(0, (sum, k) => sum + seen(k).permits)
      <= WATCH.fold(0, (sum, k) => sum + 1 + (if (seen(k).fastest > 0) s.window.age / seen(k).fastest else 0))

  // A permit is given only when the slot has come, whatever was changed before.
  val ReconfigurationSafety: bool = s.loop.at == Booked implies s.loop.wait == 0

  // What is left of RateBound when a list can become empty: each time, one permit
  // may escape the limiter.
  val BoundedExcess: bool = always_seen(w => and {
    w.free <= s.window.emptied + 1,
    (w.permits - 1 - w.free) * w.fastest <= s.window.age,
  })

  // Every limiter has the rate that follows from the lists, the caps and the
  // multiplier, and the multiplier is that of the watchdog, once it has told.
  val MultiplierConsistency: bool = and {
    s.pending or s.slow == LADDER[s.level],
    kinds.forall(k => s.limits.get(k).interval == intervalOf(k, s.lists.get(k).length(), s.periods.get(k), s.slow)),
  }

  // The multiplier slows probing and never stops it.
  val FailSlow: bool = kinds.forall(k => and {
    s.limits.get(k).interval <= intervalOf(k, s.lists.get(k).length(), s.periods.get(k), LADDER[LADDER.length() - 1]),
    s.limits.get(k).interval >= intervalOf(k, s.lists.get(k).length(), s.periods.get(k), 1),
  })

  // A permit is not an attempt, and an attempt not a success. The attempts are less
  // regular than the permits, by one.
  val AttemptsNeedPermits: bool = always_seen(w => and {
    w.sent <= w.attempts,
    w.attempts <= w.permits + 1, // the window starts at an attempt, after its permit
  })
  val AttemptBound: bool = always_seen(w => (w.attempts - 2) * w.fastest <= s.window.age + s.lag)
  // Not true: attempts as regular as the permits.
  val AttemptSpacing: bool = always_seen(w => (w.attempts - 1) * w.fastest <= s.window.age + s.lag)

  // One target. A pass visits it once, and passes start INTERVAL apart, so any
  // window has one visit for each interval and up to two more.
  def targetKind: Kind = kinds.filter(k => s.lists.get(k).indices().exists(i => s.lists.get(k)[i] == TARGET)).fold(KINDS[0], (_, k) => k)
  val PerTargetBound: bool = (s.window.on and s.window.visits > 0) implies
    (s.window.visits - 2) * INTERVAL.get(targetKind) <= s.window.age
  // While nothing changes, visits of a pinglist target are as far apart as its rate
  // says, and those of a flow are so on average.
  val SteadyTargetRate: bool = (s.window.on and s.window.visits > 0 and not(s.window.changed)) implies {
    val visits = s.window.visits - (if (targetKind == Service) 2 else 1)
    visits * s.lists.get(targetKind).length() * s.limits.get(targetKind).interval <= s.window.age
  }
  // Not true: never two visits within an interval.
  val TargetSpacing: bool = (s.window.on and s.window.visits > 0) implies
    (s.window.visits - 1) * INTERVAL.get(targetKind) <= s.window.age

  // The loop does not sleep past the time when a pass could start.
  val NoOversleep: bool = (s.loop.at == Asleep and s.news == { pinglists: false, flows: false }) implies
    kinds.forall(k => (s.lists.get(k) != [] and not(active(k))) implies s.loop.wait <= s.passes.get(k).due)

  // Not true when rates change: no more permits than the integral of the rate, plus
  // one. A permit is charged the rate of its moment, not the rates of the time until
  // the next one.
  val FluidBound: bool = always_seen(w => (w.permits - 1) * UNIT <= w.granted)

  // The exact, not rounded, interval of a pinglist kind: n intervals are shorter than
  // the period by less than n ticks.
  val RoundingBound: bool = kinds.forall(k => {
    val n = s.lists.get(k).length()
    val exact = most(s.periods.get(k), INTERVAL.get(k)) * s.slow
    (k != Service and n > 0) implies and { n * s.limits.get(k).interval <= exact, exact < n * (s.limits.get(k).interval + 1) }
  })
  // Not true: no rounding.
  val ExactRate: bool = kinds.forall(k => {
    val n = s.lists.get(k).length()
    (k != Service and n > 0) implies n * s.limits.get(k).interval == most(s.periods.get(k), INTERVAL.get(k)) * s.slow
  })

  // --------------------------------------------------------------- liveness

  // The assumptions. The clock runs:
  temporal TimePasses: bool = tickOne.weakFair(s)
  action tickOne: bool = { nondet d = oneOf(TICK) tick(d) }
  // The loop goes on. That a send returns is part of this:
  temporal LoopRuns: bool = loopStep.weakFair(s)
  // The changes end, and with them the pressure on the host:
  temporal ChangesEnd: bool = calms.weakFair(s)
  // The watchdog keeps sampling and tells the prober:
  temporal WatchdogRuns: bool = any { samples(Clear), throttles }.weakFair(s)
  // The random order of the flows leaves none behind for ever:
  temporal OrderIsRandom: bool = flowTargets.forall(x => chooses(x).strongFair(s))

  pure val targets: Set[int] = PINGLISTS.map(l => l.keys().map(k => elements(l.get(k))).flatten()).flatten()
    .union(FLOWS.map(l => elements(l)).flatten())
  // Those that are in every list that there can be.
  pure val pinglistTargets: Set[int] = targets.filter(x => PINGLISTS.forall(l => l.keys().exists(k => elements(l.get(k)).contains(x))))
  pure val flowTargets: Set[int] = targets.filter(x => FLOWS.forall(l => elements(l).contains(x)))

  def given(x: int): bool = s.loop.at == Booked and s.loop.target == x
  def listed(x: int): bool = kinds.exists(k => elements(s.lists.get(k)).contains(x))

  // Once the changes have ended, every target gets permits again and again.
  temporal AllServed: bool = targets.forall(x => always((s.calm and listed(x)) implies eventually(given(x))))
  temporal NoStarvation: bool = (TimePasses and LoopRuns and ChangesEnd) implies AllServed
  temporal ServedWithoutTime: bool = (LoopRuns and ChangesEnd) implies AllServed
  temporal ServedWithoutLoop: bool = (TimePasses and ChangesEnd) implies AllServed

  // The loop starts another iteration again and again, whatever changes and however
  // slow the sends are. The sweep of stale probes relies on it.
  temporal LooksAgain: bool = (TimePasses and LoopRuns) implies always(eventually(s.loop.at == Looking))

  // The same while the changes go on for ever.
  temporal PinglistsServed: bool = (TimePasses and LoopRuns) implies
    pinglistTargets.forall(x => always(eventually(given(x))))
  temporal FlowsServed: bool = (TimePasses and LoopRuns and OrderIsRandom) implies
    flowTargets.forall(x => always(eventually(given(x))))
  temporal FlowsServedInAnyOrder: bool = (TimePasses and LoopRuns) implies
    flowTargets.forall(x => always(eventually(given(x))))

  // After the pressure has ended, the full rates come back and stay, and every target
  // is served.
  def nominal: bool = s.slow == 1 and s.level == 0 and
    kinds.forall(k => s.limits.get(k).interval == intervalOf(k, s.lists.get(k).length(), s.periods.get(k), 1))
  temporal EventualRecovery: bool = (TimePasses and LoopRuns and ChangesEnd and WatchdogRuns) implies
    (eventually(always(nominal)) and AllServed)
  temporal RecoveredWithoutWatchdog: bool = (TimePasses and LoopRuns and ChangesEnd) implies eventually(always(nominal))

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated.

  // The rate changes between the check of a limiter and the booking of the slot.
  val NeverChangedBetween: bool = not(s.loop.at == Allowed and s.limits.get(s.loop.kind).interval != 0
    and s.news.pinglists)
  // The multiplier recovers while the loop sleeps by the old one.
  val NeverSleepsThroughRecovery: bool = not(s.loop.at == Asleep and s.slow == 1 and s.loop.wait > s.limits.get(s.loop.kind).interval)
  // A window with the most permits that RateBound allows.
  val NeverFull: bool = always_seen(w => w.permits < 3 or (w.permits - 1) * w.fastest < s.window.age)
  // A failed attempt.
  val NeverFailed: bool = always_seen(w => w.permits < 2 or w.attempts < 2 or w.sent > 0)
  // The slowest rate of the ladder.
  val NeverSlowest: bool = s.slow < LADDER[LADDER.length() - 1]
}

// ---------------------------------------------------------------- instances

// The two pinglist kinds. Lists grow, shrink and change their order, but no kind loses
// all its targets.
module pinglists {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3]), Map(Mesh -> [2, 1], Inter -> [3]), Map(Mesh -> [1], Inter -> [3])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0, Inter -> 6)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// All three kinds.
module three_kinds {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3])),
    FLOWS = Set([], [4, 5]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0, Service -> 2)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists, Flows), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// One kind, with a window: every sequence of permits within 8 ticks.
module mesh_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The same when the cap changes, too, and is lower or higher than the pass interval.
module caps_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0), Map(Mesh -> 6)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The whole ladder of the watchdog.
module ladder_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2, 4, 10],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The flows of the applications, which share one rate.
module service_window {
  import choices.*
  import rate_limiter(KINDS = [Service], TICK = Set(1), INTERVAL = Map(Service -> 2),
    PINGLISTS = Set(Map()),
    FLOWS = Set([], [4], [4, 5]), PERIODS = Set(Map(Service -> 2)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Service), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Two kinds in one window.
module pair_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh, Inter), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 6, UNIT = 0).*
}

// A window that starts at an attempt.
module attempts_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = true, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A window that starts at a permit for target 1.
module target_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 1, HORIZON = 12, UNIT = 0).*
}

// The same for flow 4.
module flow_window {
  import choices.*
  import rate_limiter(KINDS = [Service], TICK = Set(1), INTERVAL = Map(Service -> 4),
    PINGLISTS = Set(Map()),
    FLOWS = Set([4], [4, 5]), PERIODS = Set(Map(Service -> 2)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Service), FROM_ATTEMPT = false, TARGET = 4, HORIZON = 10, UNIT = 0).*
}

// Nothing changes.
module steady_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(), CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 1, HORIZON = 8, UNIT = 8).*
}

// An interval that is not a whole number of ticks.
module rounded_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2, 3])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The integral of the rate is counted, too.
module fluid_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 8).*
}

// The implementation as it is: a kind can lose all its targets.


// Its limiter is off then.
module emptied_window {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = false, CODE = AGENT,
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Liveness.


// Changes that end some time.
module pinglists_live {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3]), Map(Mesh -> [2, 1], Inter -> [])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = true, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// One kind, and a host that is overloaded for a while.
module recovery_live {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists, Load), CALMS = true, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// All three kinds.
module three_live {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1], Inter -> [3])),
    FLOWS = Set([], [4, 5]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0, Service -> 4)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Flows), CALMS = true, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A send can take as long as the interval of the mesh.
module slow_sends {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3])),
    FLOWS = Set([4]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0, Service -> 2)), LADDER = [1, 2],
    SLOW = 2, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = true, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Endless updates of the pinglist, each after the pass that the last one cut.
module spaced_updates {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 8, CHANGES = Set(Lists), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Endless updates at any time.
module endless_updates {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Endless changes of the traced flows. With two kinds only, the flows would always get
// their turn before the next change.
module flow_churn {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1], Inter -> [3])),
    FLOWS = Set([4, 5], [5, 4]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0, Service -> 3)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Flows), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The same, but a pass can begin before the next change.
module spaced_flows {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1], Inter -> [3])),
    FLOWS = Set([4, 5], [5, 4]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0, Service -> 3)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 8, CHANGES = Set(Flows), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A pass can begin, but not always end, before the next change.
module cut_flows {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([4, 5], [5, 4]), PERIODS = Set(Map(Mesh -> 0, Service -> 4)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 5, CHANGES = Set(Flows), CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Repairs. The implementation does not have them.


// A kind without targets keeps the limiter of one target.
module limits_empty {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = false, CODE = { ...AGENT, limits_empty: true },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The loop wakes up for a pass that an update cut short.
module knows_new {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3]), Map(Mesh -> [2, 1], Inter -> [3]), Map(Mesh -> [1], Inter -> [3])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0, Inter -> 6)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, knows_new: true },
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The implementation without one mechanism.


// A send takes no slot.
module unbooked {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, books: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Unused slots can be used later.
module credit {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, no_credit: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A new rate starts with a free slot.
module fresh_start {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, keeps_next: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A new pinglist gets the full rate.
module forgets_multiplier {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, keeps_slow: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The rate does not follow the number of targets.
module old_count {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, recounts: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// An update starts a new pass at once.
module early_restart {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [2, 1]), Map(Mesh -> [1])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, spaces_restarts: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = false, TARGET = 1, HORIZON = 12, UNIT = 0).*
}

// New flows restart the pinglist passes.
module restarts_all {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Service], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Service -> 2),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([4, 5], [5, 4]), PERIODS = Set(Map(Mesh -> 0, Service -> 3)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Flows), CALMS = false, CODE = { ...AGENT, keeps_other: false },
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// A failed send gives its slot back.
module refunds {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = { ...AGENT, keeps_failed: false },
    WATCH = Set(Mesh), FROM_ATTEMPT = true, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Among the kinds that are ready, the first one always goes first.
module mesh_first {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter], TICK = Set(1), INTERVAL = Map(Mesh -> 4, Inter -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2], Inter -> [3])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0, Inter -> 0)), LADDER = [1, 2],
    SLOW = 2, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists), CALMS = true, CODE = { ...AGENT, rotates: false },
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The watchdog never goes back up.
module stays_slow {
  import choices.*
  import rate_limiter(KINDS = [Mesh], TICK = Set(1), INTERVAL = Map(Mesh -> 4),
    PINGLISTS = Set(Map(Mesh -> [1, 2]), Map(Mesh -> [])),
    FLOWS = Set([]), PERIODS = Set(Map(Mesh -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = Set(Lists, Load), CALMS = true, CODE = { ...AGENT, recovers: false },
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// The flows have no cap, which the configuration refuses.
module uncapped_flows {
  import choices.*
  import rate_limiter(KINDS = [Service], TICK = Set(1), INTERVAL = Map(Service -> 2),
    PINGLISTS = Set(Map()),
    FLOWS = Set([], [4], [4, 5]), PERIODS = Set(Map(Service -> 0)), LADDER = [1, 2],
    SLOW = 1, LATE = 1, MAX_SLEEP = 10, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(Service), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// Not checked, but replayed against the prober and the watchdog
// (rate_limiter_mbt_test.go). A tick is 10 ms, and every interval is a whole number of
// ticks.
module replayed {
  import choices.*
  import rate_limiter(KINDS = [Mesh, Inter, Service], TICK = Set(1, 4, 12, 40, 1000), INTERVAL = Map(Mesh -> 12, Inter -> 12, Service -> 2),
    PINGLISTS = tuples(Set([], [1], [1, 2], [3, 1, 2]), Set([], [4], [6, 5, 4])).map(((m, i)) => Map(Mesh -> m, Inter -> i)),
    FLOWS = Set([], [7], [7, 8, 9]), PERIODS = tuples(Set(0, 6, 24), Set(0, 1200)).map(((m, i)) => Map(Mesh -> m, Inter -> i, Service -> 5)), LADDER = [1, 2, 4, 10],
    SLOW = 100, LATE = 5, MAX_SLEEP = 1000, GAP = 0, CHANGES = EVERYTHING, CALMS = false, CODE = AGENT,
    WATCH = Set(), FROM_ATTEMPT = false, TARGET = 0, HORIZON = 8, UNIT = 0).*
}

// ------------------------------------------------------------------- proof

// RateBound, ChargeBound and TokenConservation of one limiter for all intervals,
// rates and lengths of the window, by induction. Apalache checks both halves with
// integers that have no bound: "window_starts" that a new window has Induction,
// and "window_goes_on" that any step from any state with Induction keeps it. Both
// have only one step, and the names of the state are those of Seen above.
module bucket_proof {
  const ANY_STATE: bool      // start in any state with Induction
  const EARLY: bool          // give permits before their slot, too

  // counted is (permits - 1) * fastest. As a sum it is easier for the solver.
  type Bucket = { interval: int, owed: int, age: int, booked: int, last: int, lost: int, fastest: int, counted: int }
  var b: Bucket

  pure def inductive(x: Bucket): bool = and {
    x.fastest >= 1, x.interval >= x.fastest, x.last >= x.fastest, x.age >= 0, x.lost >= 0,
    0 <= x.owed, x.owed <= x.last,
    x.booked + x.lost == x.age + x.owed,
    x.counted <= x.booked - x.last,
  }

  action init = {
    nondet interval = oneOf(Int)
    nondet owed = oneOf(Int)
    nondet age = oneOf(Int)
    nondet booked = oneOf(Int)
    nondet last = oneOf(Int)
    nondet lost = oneOf(Int)
    nondet fastest = oneOf(Int)
    nondet counted = oneOf(Int)
    val any_bucket = { interval: interval, owed: owed, age: age, booked: booked, last: last, lost: lost, fastest: fastest, counted: counted }
    // A window starts with a permit for a free slot.
    val new_window = { interval: interval, owed: interval, age: 0, booked: interval, last: interval, lost: 0, fastest: fastest, counted: 0 }
    all {
      if (ANY_STATE) inductive(any_bucket) else 1 <= fastest and fastest <= interval,
      b' = if (ANY_STATE) any_bucket else new_window,
    }
  }

  action passes(ticks: int): bool = all {
    ticks >= 0,
    b' = { ...b, age: b.age + ticks, owed: if (b.owed > ticks) b.owed - ticks else 0,
      lost: b.lost + (if (b.owed > ticks) 0 else ticks - b.owed) },
  }
  // "fastest" is the shortest interval of the whole window.
  action changes(interval: int): bool = all { interval >= b.fastest, b' = { ...b, interval: interval } }
  action books: bool = all {
    EARLY or b.owed == 0,
    b' = { ...b, owed: b.owed + b.interval, booked: b.booked + b.interval, last: b.interval, counted: b.counted + b.fastest },
  }

  action step = any {
    nondet ticks = oneOf(Int)
    passes(ticks),
    nondet interval = oneOf(Int)
    changes(interval),
    books,
  }

  val Induction: bool = inductive(b)
  val AnyRateBound: bool = b.counted <= b.age
  val AnyChargeBound: bool = b.booked - b.last <= b.age
}

module window_starts { import bucket_proof(ANY_STATE = false, EARLY = false).* }
module window_goes_on { import bucket_proof(ANY_STATE = true, EARLY = false).* }
module early_permits { import bucket_proof(ANY_STATE = true, EARLY = true).* }

// The intervals that the agent can set, in nanoseconds, for every number of targets
// up to the agent's limit, every pass interval from 1 ms, and a multiplier of 1 or
// less: the interval is never rounded down to 0, which would turn the limiter off.
module interval_proof {
  type Rates = { period: int, targets: int, interval: int }
  var r: Rates

  action init = {
    nondet period = oneOf(Int)
    nondet targets = oneOf(1.to(4096))
    nondet interval = oneOf(Int)
    all {
      period >= 1000000,
      // period / targets, rounded down
      interval * targets <= period,
      period < (interval + 1) * targets,
      r' = { period: period, targets: targets, interval: interval },
    }
  }
  action step = r' = r

  val NeverOff: bool = r.interval >= 244
  // The rate is above the configured one by less than 1 / 244.
  val NearlyExact: bool = r.period - r.targets * r.interval < r.targets and 244 * (r.period - r.targets * r.interval) < r.period
}
