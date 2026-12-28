// The registration of agents and their RNICs: how the controllers replace the
// rows of an agent in the shared database, and how heartbeats, restarts, delayed
// requests and expiry act on them.
//
// The model is independent of pinglist.qnt; they meet only in the assumptions
// and guarantees that CONTROLLER.md in this directory lists, with the properties
// and the mapping to the code. checks.json lists every check with its expected
// outcome.
//
// These parties take steps in any order: the agent hosts, the network that
// carries their requests, the controllers with their cleanup loop, the
// transactions in the database, and the clock.

module registration {

  // ------------------------------------------------------------------ types

  // A machine that runs an agent. Its agent_id is idOf(host).
  type HostId = int
  type AgentId = int
  type ControllerId = int

  // The primary key of the table is the text of a GID. "text" names the
  // spelling: 0 is the one that agents send. NO_KEY is none.
  type Key = { gid: int, text: int }

  // What one agent process registers. A process has the same RNICs, with the
  // same responder queue pairs, for its whole life, so "inc", the number of the
  // process on its host, stands for the contents of its registrations.
  type Content = { host: HostId, inc: int, keys: Set[Key] }

  // A row of the table rnics. "age" is the time since last_updated_epoch, by a
  // reference clock; it is negative when a fast clock stamped the row.
  // host 0: there is no such row.
  type Row = { host: HostId, inc: int, age: int }

  // Sent: on its way to a controller. Stamped: a controller has read its clock
  // and has yet to begin the transaction. Deleting, Inserting: in the
  // transaction, only under READ COMMITTED. Replied: committed, the response is
  // on its way.
  type Stage = Sent | Stamped | Deleting | Inserting | Replied

  // The transaction of a request under READ COMMITTED. "todo" are the rows that
  // its DELETE found and has not locked yet. The rest are its uncommitted
  // changes; it holds the locks of all of these keys.
  type Tx = { todo: Set[Key], deleted: Set[Key], written: Set[Key], skipped: Set[Key], left: Set[Key] }

  // One RegisterAgent request. "waited": its sender still waits for it.
  // "again": it may be executed once more after a commit.
  type Request = { content: Content, controller: ControllerId, age: int, stage: Stage, waited: bool,
    again: bool, tx: Tx }

  // The registration that the process of a host last saw succeed, and the time
  // since its stamp, whatever clock made it.
  type Ack = { valid: bool, age: int, skipped: Set[Key] }

  type Host = { up: bool, content: Content, ack: Ack }

  type State = {
    hosts: HostId -> Host,
    requests: int -> Request,        // the slots in use
    rows: Key -> Row,                // the committed table
    running: Set[ControllerId],
    // The newest process of each host that registered, and the youngest stamp of
    // its registrations. For the properties, and for the fence.
    newest: HostId -> { inc: int, age: int },
    wrongSkips: bool,                // a key was skipped that no other active agent held
  }

  // -------------------------------------------------------------- constants

  // The size of the instance.
  const HOSTS: Set[HostId]
  const CONTROLLERS: Set[ControllerId]
  const GIDS: Set[int]
  const PROCESSES: int                      // agent processes on each host
  const REQUESTS: Set[int]                  // requests that can be under way
  // The RNICs that a process on a host can find when it starts.
  const DEVICES: HostId -> Set[Set[int]]
  // active_threshold_sec and stale_threshold_sec, in ticks.
  const ACTIVE: int
  const STALE: int
  // The time after which a process gives up its request (rpcTimeout). It has to
  // be shorter than ACTIVE.
  const DEADLINE: int

  // What the environment may do.
  const OFFSET: ControllerId -> int         // how far a controller's clock is ahead
  const REPEATS: bool                       // a request is executed twice
  const OUTLIVES: bool                      // a request goes on after its sender gave up
  const SHARED_ID: bool                     // all hosts have the same agent_id
  const SHARED_GIDS: bool                   // two running hosts can have the same GID
  const TEXTS: Set[int]                     // spellings of a GID that clients use

  // The database runs one transaction after another (rqlite), or interleaves
  // their statements as PostgreSQL does under READ COMMITTED.
  const SERIAL: bool

  // Mechanisms of the implementation. Every one is true in it, except the last
  // two, which it lacks.
  const REPLACE_SET: bool        // delete the agent's rows before inserting
  const ONE_TRANSACTION: bool    // ... in one transaction
  const KEEP_ACTIVE: bool        // do not take over the row of an active agent
  const TAKE_INACTIVE: bool      // ... but that of an inactive one
  const DURABLE: bool            // the rows survive a restart of the controllers
  const HEARTBEAT: bool          // a registered process registers again and again
  const ACTIVE_ONLY: bool        // reads leave out rows older than ACTIVE
  const FENCE: bool              // refuse the registration of an older process
  const CANONICAL: bool          // store every spelling of a GID as the same text

  // ---------------------------------------------------------------- helpers

  var s: State

  // Ages stop where nothing distinguishes them any more, whichever clock is used.
  pure val OFFSETS: Set[int] = CONTROLLERS.map(c => OFFSET.get(c))
  pure val SPREAD: int = OFFSETS.fold(0, (m, x) => if (x > m) x else if (-x > m) -x else m)
  pure def most(a: int, b: int): int = if (a > b) a else b
  // A request is executed within this time after its stamp, or not at all. With
  // OUTLIVES it can be so late that the rows it writes are stale already.
  pure val LATEST: int = SPREAD + (if (OUTLIVES) STALE + 1 else DEADLINE)
  pure val OLDEST: int = most(most(STALE, ACTIVE) + 1 + SPREAD, LATEST + ACTIVE)

  pure val KEYS: Set[Key] = tuples(GIDS, TEXTS).map(((g, t)) => { gid: g, text: t })
  pure val NO_ROW: Row = { host: 0, inc: 0, age: 0 }
  pure val NO_TX: Tx = { todo: Set(), deleted: Set(), written: Set(), skipped: Set(), left: Set() }
  pure val NO_ACK: Ack = { valid: false, age: 0, skipped: Set() }

  pure def idOf(h: HostId): AgentId = if (SHARED_ID) 1 else h
  pure def older(age: int): int = if (age < OLDEST) age + 1 else age

  // The two conditions of the SQL, by the clock of controller c:
  // last_updated_epoch > now - ACTIVE, and last_updated_epoch < now - STALE.
  pure def activeFor(r: Row, c: ControllerId): bool = r.age + OFFSET.get(c) < ACTIVE
  pure def staleFor(r: Row, c: ControllerId): bool = r.age + OFFSET.get(c) > STALE

  // RegisterRNICs computes its cut-off when it stamps the request, not when the
  // statement runs: a row counts as inactive if it was at that time.
  pure def activeAtStamp(r: Row, q: Request): bool = r.age - q.age < ACTIVE
  pure def rowOf(q: Request): Row = { host: q.content.host, inc: q.content.inc, age: q.age }

  pure def mayWrite(old: Row, q: Request): bool = or {
    old.host == 0,
    not(KEEP_ACTIVE),
    TAKE_INACTIVE and not(activeAtStamp(old, q)),
  }

  // RegisterRNICs as one transaction: DELETE every row of the agent, then one
  // INSERT ... ON CONFLICT DO UPDATE WHERE the old row is inactive for each RNIC.
  type Outcome = { rows: Key -> Row, skipped: Set[Key] }
  pure def register(rows: Key -> Row, q: Request): Outcome = {
    val cleared = if (REPLACE_SET) KEYS.mapBy(k =>
      if (rows.get(k).host != 0 and idOf(rows.get(k).host) == idOf(q.content.host)) NO_ROW else rows.get(k)) else rows
    { rows: KEYS.mapBy(k =>
        if (q.content.keys.contains(k) and mayWrite(cleared.get(k), q)) rowOf(q) else cleared.get(k)),
      skipped: q.content.keys.filter(k => not(mayWrite(cleared.get(k), q))) }
  }

  // Another agent holds a row that was active when q was stamped.
  pure def heldByOther(rows: Key -> Row, k: Key, q: Request): bool =
    rows.get(k).host != 0 and idOf(rows.get(k).host) != idOf(q.content.host) and activeAtStamp(rows.get(k), q)

  def freeSlots: Set[int] = REQUESTS.filter(i => not(s.requests.keys().contains(i)))

  pure def without(requests: int -> Request, i: int): int -> Request =
    requests.keys().exclude(Set(i)).mapBy(j => requests.get(j))

  // Whether h's process waits for a response.
  def waits(h: HostId): bool = s.requests.keys().exists(i =>
    s.requests.get(i).waited and s.requests.get(i).content.host == h)

  // Nobody waits for the requests of h any more. Without OUTLIVES this ends them,
  // unless they are committed: then only the response is lost.
  pure def abandoned(requests: int -> Request, h: HostId): int -> Request = {
    val kept = requests.keys().filter(i => requests.get(i).content.host != h or not(requests.get(i).waited)
      or OUTLIVES and requests.get(i).stage != Replied)
    kept.mapBy(i => if (requests.get(i).content.host == h) { ...requests.get(i), waited: false } else requests.get(i))
  }

  pure val NOBODY: Content = { host: 0, inc: 0, keys: Set() }

  action init = s' = {
    hosts: HOSTS.mapBy(_ => { up: false, content: NOBODY, ack: NO_ACK }),
    requests: Set().mapBy(i => { content: NOBODY, controller: 0, age: 0, stage: Sent, waited: false, again: false, tx: NO_TX }),
    rows: KEYS.mapBy(_ => NO_ROW),
    running: CONTROLLERS,
    newest: HOSTS.mapBy(_ => { inc: 0, age: 0 }),
    wrongSkips: false,
  }

  // ---- the hosts

  // An agent process starts on h with the RNICs it finds, and new responder queue
  // pairs. A GID belongs to one RNIC, and an RNIC is in one running host.
  action start(h: HostId, gids: Set[int], text: int): bool = all {
    not(s.hosts.get(h).up),
    s.hosts.get(h).content.inc < PROCESSES,
    DEVICES.get(h).contains(gids),
    SHARED_GIDS or HOSTS.forall(o => o != h and s.hosts.get(o).up implies
      s.hosts.get(o).content.keys.map(k => k.gid).intersect(gids) == Set()),
    val content = { host: h, inc: s.hosts.get(h).content.inc + 1,
      keys: gids.map(g => { gid: g, text: if (CANONICAL) 0 else text }) }
    s' = { ...s, hosts: s.hosts.set(h, { up: true, content: content, ack: NO_ACK }) },
  }

  // It ends, by a stop, a crash or a loss of power.
  action end(h: HostId): bool = all {
    s.hosts.get(h).up,
    s' = { ...s, hosts: s.hosts.setBy(h, x => { ...x, up: false, ack: NO_ACK }), requests: abandoned(s.requests, h) },
  }

  // The process sends its registration: at its start, again after a failure, or
  // as a heartbeat. It has one request at a time. i is the first free slot.
  action send(h: HostId, c: ControllerId, i: int): bool = all {
    s.hosts.get(h).up,
    not(waits(h)),
    HEARTBEAT or not(s.hosts.get(h).ack.valid),
    freeSlots.contains(i),
    freeSlots.forall(j => i <= j),
    s' = { ...s, requests: s.requests.put(i,
      { content: s.hosts.get(h).content, controller: c, age: 0, stage: Sent, waited: true, again: REPEATS, tx: NO_TX }) },
  }

  // The RPC fails for the process: after 10 s, or with an error.
  action giveUp(h: HostId): bool = all {
    waits(h),
    s' = { ...s, requests: abandoned(s.requests, h) },
  }

  // The response arrives.
  action receive(i: int): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Replied,
      q.waited,
      s' = { ...s, requests: without(s.requests, i),
        hosts: s.hosts.setBy(q.content.host, x => { ...x, ack: { valid: true, age: q.age + OFFSET.get(q.controller), skipped: q.tx.skipped } }) },
    },
  }

  // ---- the controllers

  // The controller takes the request and reads its clock.
  action stamp(i: int): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Sent,
      s.running.contains(q.controller),
      s' = { ...s, requests: s.requests.set(i, { ...q, stage: Stamped, age: -OFFSET.get(q.controller) }) },
    },
  }

  // A request that nobody waits for vanishes somewhere on its way. (One that
  // somebody waits for does so with giveUp.)
  action vanish(i: int): bool = all {
    s.requests.keys().contains(i),
    not(s.requests.get(i).waited),
    s' = { ...s, requests: without(s.requests, i) },
  }

  action crash(c: ControllerId): bool = all {
    s.running.contains(c),
    // The requests it had not passed on to the database die with it.
    val dead = s.requests.keys().filter(i => s.requests.get(i).controller == c
      and (not(OUTLIVES) or Set(Sent, Replied).contains(s.requests.get(i).stage)))
    s' = { ...s, running: s.running.exclude(Set(c)),
      requests: s.requests.keys().exclude(dead).mapBy(i => s.requests.get(i)),
      rows: if (DURABLE) s.rows else KEYS.mapBy(_ => NO_ROW) },
  }

  action restart(c: ControllerId): bool = all {
    not(s.running.contains(c)),
    s' = { ...s, running: s.running.union(Set(c)) },
  }

  // CleanupStaleEntries: one DELETE statement, every 5 minutes. A transaction
  // that holds a row makes it wait; it then looks at the new version of the row.
  action cleanup(c: ControllerId): bool = all {
    s.running.contains(c),
    val gone = KEYS.filter(k => s.rows.get(k).host != 0 and staleFor(s.rows.get(k), c))
    all {
      gone.size() > 0,
      gone.forall(k => not(locked(k, 0))),
      s' = { ...s, rows: KEYS.mapBy(k => if (gone.contains(k)) NO_ROW else s.rows.get(k)),
        requests: s.requests.keys().mapBy(i => forget(s.requests.get(i), gone)) },
    },
  }

  // ---- the database

  pure def held(q: Request): Set[Key] = q.tx.deleted.union(q.tx.written).union(q.tx.skipped)

  // A transaction other than that of request i holds the lock of k.
  def locked(k: Key, i: int): bool = s.requests.keys().exists(j => j != i
    and Set(Deleting, Inserting).contains(s.requests.get(j).stage) and held(s.requests.get(j)).contains(k))

  // A DELETE that waited for a row skips it when the other transaction has
  // deleted it, also if that one inserted a new row with the same key: its
  // snapshot does not have the new one.
  pure def forget(q: Request, changed: Set[Key]): Request =
    { ...q, tx: { ...q.tx, todo: q.tx.todo.exclude(changed) } }

  // A later registration of the same host is in the table already.
  def outdated(q: Request): bool = {
    val n = s.newest.get(q.content.host)
    q.content.inc < n.inc or q.content.inc == n.inc and q.age > n.age
  }

  // The state after request i has committed.
  def committed(i: int, result: Outcome, changed: Set[Key], wrong: bool): State = {
    val q = s.requests.get(i)
    val h = q.content.host
    // Executed again: another copy of the request is still under way.
    val done = if (q.again) { ...q, stage: Sent, again: false, tx: NO_TX, age: 0 }
      else { ...q, stage: Replied, tx: { ...NO_TX, skipped: result.skipped } }
    val others = s.requests.keys().mapBy(j => if (j == i) done else forget(s.requests.get(j), changed))
    { ...s, rows: result.rows,
      requests: if (q.waited or q.again) others else without(others, i),
      newest: if (outdated(q)) s.newest else s.newest.set(h, { inc: q.content.inc, age: q.age }),
      wrongSkips: s.wrongSkips or wrong }
  }

  // The fence: the database has executed a registration of a later process of this
  // agent, or one of the same process with a later stamp.
  def fenced(q: Request): bool = FENCE and outdated(q)

  action refuse(i: int): bool = all {
    s.requests.keys().contains(i),
    s.requests.get(i).stage == Stamped,
    fenced(s.requests.get(i)),
    s' = { ...s, requests: without(s.requests, i) },
  }

  // rqlite: the statements of a request are one entry of the Raft log.
  action executeAll(i: int): bool = all {
    SERIAL,
    ONE_TRANSACTION,
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Stamped,
      not(fenced(q)),
      val result = register(s.rows, q)
      s' = committed(i, result, Set(), result.skipped.exists(k => not(heldByOther(s.rows, k, q)))),
    },
  }

  // PostgreSQL: the snapshot of the DELETE statement.
  action beginDelete(i: int): bool = all {
    not(SERIAL),
    ONE_TRANSACTION,
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Stamped,
      not(fenced(q)),
      // The fence locks the agent, so its transactions run one after another.
      FENCE implies not(s.requests.keys().exists(j => Set(Deleting, Inserting).contains(s.requests.get(j).stage)
        and idOf(s.requests.get(j).content.host) == idOf(q.content.host))),
      val mine = KEYS.filter(k => s.rows.get(k).host != 0 and idOf(s.rows.get(k).host) == idOf(q.content.host))
      s' = { ...s, requests: s.requests.set(i, { ...q, stage: Deleting,
        tx: { ...NO_TX, todo: if (REPLACE_SET) mine else Set(), left: q.content.keys } }) },
    },
  }

  // The DELETE locks the next row that it found, and waits while another
  // transaction holds it.
  action deleteRow(i: int, k: Key): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Deleting,
      q.tx.todo.contains(k),
      not(locked(k, i)),
      s' = { ...s, requests: s.requests.set(i,
        { ...q, tx: { ...q.tx, todo: q.tx.todo.exclude(Set(k)), deleted: q.tx.deleted.union(Set(k)) } }) },
    },
  }

  action endDelete(i: int): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Deleting,
      q.tx.todo == Set(),
      s' = { ...s, requests: s.requests.set(i, { ...q, stage: Inserting }) },
    },
  }

  // One INSERT. It waits while another transaction holds the key, and sees what
  // is committed by then, whatever its snapshot.
  action insertRow(i: int, k: Key): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Inserting,
      q.tx.left.contains(k),
      not(locked(k, i)),
      val old = if (q.tx.deleted.contains(k)) NO_ROW else s.rows.get(k)
      val left = q.tx.left.exclude(Set(k))
      s' = { ...s, requests: s.requests.set(i, { ...q, tx:
        if (mayWrite(old, q)) { ...q.tx, left: left, written: q.tx.written.union(Set(k)) }
        else { ...q.tx, left: left, skipped: q.tx.skipped.union(Set(k)) } }) },
    },
  }

  action commit(i: int): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Inserting,
      q.tx.left == Set(),
      val rows = KEYS.mapBy(k => if (q.tx.written.contains(k)) rowOf(q)
        else if (q.tx.deleted.contains(k)) NO_ROW else s.rows.get(k))
      s' = committed(i, { rows: rows, skipped: q.tx.skipped }, q.tx.deleted.union(q.tx.written),
        q.tx.skipped.exists(k => not(heldByOther(s.rows, k, q)))),
    },
  }

  // PostgreSQL aborts it, because of a deadlock or a lost connection, and
  // execTx begins it again with the same stamp.
  action abort(i: int): bool = all {
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      Set(Deleting, Inserting).contains(q.stage),
      s' = { ...s, requests: s.requests.set(i, { ...q, stage: Stamped, tx: NO_TX }) },
    },
  }

  // Only without ONE_TRANSACTION: the DELETE and all INSERTs commit apart.
  action executeDelete(i: int): bool = all {
    not(ONE_TRANSACTION),
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Stamped,
      s' = { ...s, rows: register(s.rows, { ...q, content: { ...q.content, keys: Set() } }).rows,
        requests: s.requests.set(i, { ...q, stage: Deleting }) },
    },
  }

  action executeInserts(i: int): bool = all {
    not(ONE_TRANSACTION),
    s.requests.keys().contains(i),
    val q = s.requests.get(i)
    all {
      q.stage == Deleting,
      s' = committed(i, register(s.rows, q), Set(), false),
    },
  }

  action databaseStep(i: int): bool = any {
    refuse(i),
    executeAll(i),
    beginDelete(i),
    nondet k = oneOf(KEYS)
    deleteRow(i, k),
    endDelete(i),
    nondet k = oneOf(KEYS)
    insertRow(i, k),
    commit(i),
    executeDelete(i),
    executeInserts(i),
  }

  // ---- the clock

  // The deadline of the RPC travels with the request.
  pure def late(q: Request): bool = q.waited and q.stage != Sent and q.age + OFFSET.get(q.controller) > DEADLINE
  pure def expire(requests: int -> Request): int -> Request = {
    val kept = requests.keys().filter(i => {
      val q = requests.get(i)
      q.stage == Sent or q.age <= LATEST and (not(late(q)) or OUTLIVES and q.stage != Replied)
    })
    kept.mapBy(i => if (late(requests.get(i))) { ...requests.get(i), waited: false } else requests.get(i))
  }

  action tick: bool = all {
    KEYS.exists(k => s.rows.get(k).host != 0 and s.rows.get(k).age < OLDEST)
      or s.requests.keys().exists(i => s.requests.get(i).stage != Sent and s.requests.get(i).age < OLDEST),
    s' = { ...s,
      rows: KEYS.mapBy(k => if (s.rows.get(k).host == 0) NO_ROW else { ...s.rows.get(k), age: older(s.rows.get(k).age) }),
      requests: expire(s.requests.keys().mapBy(i =>
        if (s.requests.get(i).stage == Sent) s.requests.get(i) else { ...s.requests.get(i), age: older(s.requests.get(i).age) })),
      hosts: HOSTS.mapBy(h => if (s.hosts.get(h).ack.valid)
        { ...s.hosts.get(h), ack: { ...s.hosts.get(h).ack, age: older(s.hosts.get(h).ack.age) } } else s.hosts.get(h)),
      newest: HOSTS.mapBy(h => if (s.newest.get(h).inc == 0) s.newest.get(h)
        else { ...s.newest.get(h), age: older(s.newest.get(h).age) }) },
  }

  action step = any {
    nondet h = oneOf(HOSTS)
    nondet gids = oneOf(DEVICES.get(h))
    nondet text = oneOf(TEXTS)
    start(h, gids, text),
    nondet h = oneOf(HOSTS)
    end(h),
    nondet h = oneOf(HOSTS)
    nondet c = oneOf(CONTROLLERS)
    nondet i = oneOf(REQUESTS)
    send(h, c, i),
    nondet h = oneOf(HOSTS)
    giveUp(h),
    nondet i = oneOf(REQUESTS)
    receive(i),
    nondet i = oneOf(REQUESTS)
    stamp(i),
    nondet i = oneOf(REQUESTS)
    vanish(i),
    nondet i = oneOf(REQUESTS)
    databaseStep(i),
    nondet i = oneOf(REQUESTS)
    abort(i),
    nondet c = oneOf(CONTROLLERS)
    crash(c),
    nondet c = oneOf(CONTROLLERS)
    restart(c),
    nondet c = oneOf(CONTROLLERS)
    cleanup(c),
    tick,
  }

  // The same steps for random sampling, which picks an alternative at random: the
  // steps that take a registration to the table are listed once more. Not used by
  // the model checkers.
  action sampleStep = any {
    nondet h = oneOf(HOSTS)
    nondet c = oneOf(CONTROLLERS)
    nondet i = oneOf(REQUESTS)
    send(h, c, i),
    nondet i = oneOf(REQUESTS)
    stamp(i),
    nondet i = oneOf(REQUESTS)
    executeAll(i),
    nondet i = oneOf(REQUESTS)
    receive(i),
    nondet i = oneOf(REQUESTS)
    receive(i),
    tick,
    step,
  }

  // ----------------------------------------------------------------- safety

  def present: Set[Key] = KEYS.filter(k => s.rows.get(k).host != 0)
  // The rows that a read by controller c returns.
  def visible(c: ControllerId): Set[Key] = present.filter(k => ACTIVE_ONLY implies activeFor(s.rows.get(k), c))

  // At most one row is active for a GID, however it is spelled.
  val UniqueRegistration: bool = CONTROLLERS.forall(c => visible(c).forall(k => visible(c).forall(o =>
    k.gid == o.gid implies k == o)))

  // Executing a registration twice leaves the table as executing it once, and
  // gives the same answer. So does a later one with the same contents, apart
  // from the time of the rows, unless the row of another agent expired meanwhile.
  pure def contents(rows: Key -> Row): Key -> Row = KEYS.mapBy(k => { ...rows.get(k), age: 0 })
  val IdempotentRegistration: bool = s.requests.keys().forall(i => {
    val q = s.requests.get(i)
    val fresh = { ...q, age: q.age - 1 }
    val once = register(s.rows, q)
    val later = register(once.rows, fresh)
    q.stage == Stamped implies and {
      once == register(once.rows, q),
      KEYS.forall(k => heldByOther(s.rows, k, q) == heldByOther(s.rows, k, fresh)) implies
        once.skipped == later.skipped and contents(once.rows) == contents(later.rows),
    }
  })

  // No registration replaces a later one of the same host: neither that of a later
  // process nor one with a later time.
  val NoStaleOverwrite: bool = present.forall(k => {
    val x = s.rows.get(k)
    x.inc == s.newest.get(x.host).inc and x.age <= s.newest.get(x.host).age
  })

  // The rows of an agent come from one registration: it replaces the whole set.
  val WholeSetReplaced: bool = present.forall(k => present.forall(o =>
    s.rows.get(k).host == s.rows.get(o).host implies s.rows.get(k).inc == s.rows.get(o).inc))

  // An RNIC is skipped only because another agent holds an active row for it.
  val SkipsAreJustified: bool = not(s.wrongSkips)

  // A registration that succeeded is in the table until it is older than ACTIVE:
  // no crash, cleanup or other agent takes it away.
  val AckedIsRegistered: bool = HOSTS.forall(h => {
    val x = s.hosts.get(h)
    (x.up and x.ack.valid) implies x.content.keys.exclude(x.ack.skipped).forall(k => or {
      s.rows.get(k).host == h and s.rows.get(k).inc == x.content.inc,
      x.ack.age >= ACTIVE,
    })
  })

  // A process that has registered does not lose an RNIC between two of its
  // heartbeats while a new one is executed.
  val NoGapDuringUpdate: bool = HOSTS.forall(h => {
    val x = s.hosts.get(h)
    (x.up and x.ack.valid and x.ack.age < ACTIVE) implies
      x.content.keys.exclude(x.ack.skipped).forall(k => s.rows.get(k).host != 0)
  })

  // Reads return no row older than ACTIVE.
  val ReadsAreActive: bool = CONTROLLERS.forall(c => visible(c).forall(k => activeFor(s.rows.get(k), c)))

  // --------------------------------------------------------------- liveness

  // The request that h waits for takes a step towards the table: the
  // controller stamps it, and the database begins, locks a row, ends the DELETE,
  // inserts a row and commits. rqlite does all but the first at once.
  type Progress = Stamping | Beginning | Locking | Locked | Writing | Committing
  action advances(h: HostId, kind: Progress): bool = {
    nondet i = oneOf(REQUESTS)
    nondet k = oneOf(KEYS)
    all {
      s.requests.keys().contains(i),
      s.requests.get(i).content.host == h,
      s.requests.get(i).waited,
      match kind {
        | Stamping => stamp(i)
        | Beginning => if (SERIAL) executeAll(i) else beginDelete(i)
        | Locking => deleteRow(i, k)
        | Locked => endDelete(i)
        | Writing => insertRow(i, k)
        | Committing => commit(i)
      },
    }
  }
  action sends(h: HostId): bool = {
    nondet c = oneOf(CONTROLLERS)
    nondet i = oneOf(REQUESTS)
    send(h, c, i)
  }
  action ends(i: int): bool = any { vanish(i), databaseStep(i), stamp(i) }
  action cleans: bool = {
    nondet c = oneOf(CONTROLLERS)
    cleanup(c)
  }

  // The assumptions. The clock runs:
  temporal TimePasses: bool = tick.weakFair(s)
  // A request that is under way gets somewhere or vanishes:
  temporal RequestsEnd: bool = REQUESTS.forall(i => ends(i).weakFair(s))
  // A call ends, with a response or without:
  temporal CallsEnd: bool = REQUESTS.forall(i => receive(i).weakFair(s))
  // A process that can send its heartbeat again and again does so:
  temporal HeartbeatsRecur: bool = HOSTS.forall(h => sends(h).strongFair(s))
  // A step that a heartbeat can take again and again happens in the end: the
  // network, the controller and the database do not fail for ever.
  temporal HeartbeatsGetThrough: bool = HOSTS.forall(h => and {
    advances(h, Stamping).strongFair(s),
    advances(h, Beginning).strongFair(s),
    SERIAL or and {
      advances(h, Locking).strongFair(s),
      advances(h, Locked).strongFair(s),
      advances(h, Writing).strongFair(s),
      advances(h, Committing).strongFair(s),
    },
  })
  // The controllers do not crash for ever: they run from some time on.
  temporal ControllersRun: bool = CONTROLLERS.forall(c => eventually(always(s.running.contains(c))))
  // The cleanup of some controller runs again and again:
  temporal CleanupRecurs: bool = cleans.strongFair(s)

  def activeOf(h: HostId): Set[Key] = present.filter(k => s.rows.get(k).host == h
    and CONTROLLERS.exists(c => visible(c).contains(k)))

  // Every RNIC of h is registered with h's present process, as long as no other
  // agent holds an active row for it.
  def registered(h: HostId): bool = s.hosts.get(h).content.keys.forall(k =>
    s.rows.get(k).host == h and s.rows.get(k).inc == s.hosts.get(h).content.inc
      and CONTROLLERS.forall(c => activeFor(s.rows.get(k), c)))

  // The rows of a host that has gone for good leave the reads.
  temporal Expired: bool = HOSTS.forall(h =>
    eventually(always(not(s.hosts.get(h).up))) implies eventually(always(activeOf(h) == Set())))
  temporal EventualExpiration: bool = (TimePasses and RequestsEnd) implies Expired

  // They also leave the table.
  temporal Removed: bool = HOSTS.forall(h => eventually(always(not(s.hosts.get(h).up))) implies
    eventually(always(present.forall(k => s.rows.get(k).host != h))))
  temporal EventualRemoval: bool = (TimePasses and RequestsEnd and ControllersRun and CleanupRecurs) implies Removed

  // A process that keeps running is registered again and again, whatever
  // happened before: a failure, a restart, an expiry, or an RNIC that came from
  // another host.
  temporal Recovered: bool = HOSTS.forall(h =>
    eventually(always(s.hosts.get(h).up)) implies always(eventually(registered(h))))
  temporal EventualRecovery: bool =
    (TimePasses and RequestsEnd and CallsEnd and ControllersRun and HeartbeatsRecur and HeartbeatsGetThrough) implies Recovered

  // The claims with one assumption left out: each is false.
  temporal ExpiredWithoutTime: bool = RequestsEnd implies Expired
  temporal RemovedWithoutCleanup: bool = (TimePasses and RequestsEnd and ControllersRun) implies Removed
  temporal RecoveredWithoutController: bool =
    (TimePasses and RequestsEnd and CallsEnd and HeartbeatsRecur and HeartbeatsGetThrough) implies Recovered
  temporal RecoveredWithoutHeartbeats: bool =
    (TimePasses and RequestsEnd and CallsEnd and ControllersRun and HeartbeatsGetThrough) implies Recovered
  temporal RecoveredWithoutService: bool =
    (TimePasses and RequestsEnd and CallsEnd and ControllersRun and HeartbeatsRecur) implies Recovered
  temporal RecoveredWithoutTime: bool =
    (RequestsEnd and CallsEnd and ControllersRun and HeartbeatsRecur and HeartbeatsGetThrough) implies Recovered

  // -------------------------------------------------------------- witnesses
  //
  // Each says that a situation never occurs, and must be violated: the
  // properties above do not hold only because the model cannot get there.

  // An RNIC moved: its row has passed from one host to another.
  val NeverMoves: bool = not(HOSTS.exists(h => s.hosts.get(h).ack.valid and s.hosts.get(h).ack.skipped == Set()
    and HOSTS.exists(o => o != h and s.newest.get(o).inc > 0 and not(s.hosts.get(o).up)
      and s.hosts.get(o).content.keys.intersect(s.hosts.get(h).content.keys) != Set())))
  // A registration succeeds although an RNIC is still held by its former host.
  val NeverSkips: bool = HOSTS.forall(h => s.hosts.get(h).ack.skipped == Set())
  // A committed registration of a running process whose response was lost.
  val NeverUnanswered: bool = HOSTS.forall(h => (s.hosts.get(h).up and not(s.hosts.get(h).ack.valid)
    and not(waits(h))) implies present.forall(k => s.rows.get(k).host != h or s.rows.get(k).inc != s.hosts.get(h).content.inc))
  // The rows outlive a time without any controller.
  val NeverSurvives: bool = not(s.running == Set() and present.size() > 0)
  // A row that no read returns waits for the cleanup.
  val NeverInactive: bool = CONTROLLERS.forall(c => visible(c) == present)
  // Two transactions are under way, and one waits for the other.
  val NeverWaits: bool = not(s.requests.keys().exists(i => s.requests.get(i).stage == Inserting
    and s.requests.get(i).tx.left.exists(k => locked(k, i))))
  // Two registrations of one host are under way.
  val NeverTwoOfOneHost: bool = not(s.requests.keys().exists(i => s.requests.keys().exists(j => i != j
    and s.requests.get(i).content.host == s.requests.get(j).content.host
    and s.requests.get(i).content.inc != s.requests.get(j).content.inc)))
}

// ---------------------------------------------------------------- instances

// The implementation with rqlite: two hosts, between which an RNIC can move.
module rqlite {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The implementation with PostgreSQL.
module postgres {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = false, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// A request can be executed twice, as when the rqlite client tries the next node.
module repeated {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = true, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Two controllers share the database.
module two_controllers {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1, 2), GIDS = Set(1, 2), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0, 2 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Longer thresholds.
module long_ttl {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 3, STALE = 5, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Smaller, for liveness: one RNIC that moves between two hosts.
module rqlite_live {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The same with PostgreSQL.
module postgres_live {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = false, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The environment is worse than the implementation assumes.

// A registration can be executed after its sender has given up or ended. One host,
// whose RNICs can change when the agent starts again.
module rqlite_late {
  import registration(HOSTS = Set(1), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(2), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The same with PostgreSQL.
module postgres_late {
  import registration(HOSTS = Set(1), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(2), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = false, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The same for liveness: the RNIC stays.
module rqlite_late_live {
  import registration(HOSTS = Set(1), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The clocks of two controllers differ by more than the threshold.
module skewed_clocks {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1, 2), GIDS = Set(1, 2), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0, 2 -> 4), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Two hosts have the same agent_id.
module shared_agent_id {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = true, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Two running hosts have the same GID.
module shared_gid {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = true, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// A client spells a GID in another way than the agents do.
module two_spellings {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = true, TEXTS = Set(0, 1),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// The mechanisms that the implementation lacks.

// The database refuses registrations of an earlier process.
module rqlite_fenced {
  import registration(HOSTS = Set(1), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(2), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = true, CANONICAL = false).*
}

// The same with PostgreSQL. The fence is a row of the agent, which also makes its
// transactions run one after another.
module postgres_fenced {
  import registration(HOSTS = Set(1), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(2), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = false, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = true, CANONICAL = false).*
}

// The controller stores every spelling as the same text.
module canonical_gids {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = true, TEXTS = Set(0, 1),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = true).*
}

// The implementation without one mechanism.

// Insert the RNICs without deleting the rows of the agent first.
module merge_set {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = false, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Commit the DELETE before the INSERTs.
module two_transactions {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1, 2), PROCESSES = 2, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = false, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Take over a row whatever its age.
module take_over_active {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = true, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = false, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Never take over a row. The cleanup would remove it later, but no assumption says so.
module never_take_over {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = false,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Keep the rows in the memory of the controller.
module volatile_rows {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = false, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Register once.
module no_heartbeat {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = false, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Read rows of any age.
module reads_everything {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = false, FENCE = false, CANONICAL = false).*
}

// Remove rows that are still active: stale_threshold_sec below active_threshold_sec.
module early_cleanup {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 3, STALE = 1, DEADLINE = 1,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Give up a request only after its registration has become inactive.
module slow_requests {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1), GIDS = Set(1), PROCESSES = 1, REQUESTS = Set(1, 2),
    DEVICES = Map(1 -> Set(Set(1)), 2 -> Set(Set(1))), ACTIVE = 2, STALE = 3, DEADLINE = 3,
    OFFSET = Map(1 -> 0), REPEATS = false, OUTLIVES = false, SHARED_ID = false, SHARED_GIDS = false, TEXTS = Set(0),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}

// Not checked, but replayed against the registry (registration_mbt_test.go): the
// worst environment, with two controllers whose clocks differ.
module replayed {
  import registration(HOSTS = Set(1, 2), CONTROLLERS = Set(1, 2), GIDS = Set(1, 2), PROCESSES = 3, REQUESTS = Set(1, 2, 3),
    DEVICES = Map(1 -> Set(Set(1), Set(1, 2)), 2 -> Set(Set(2), Set(1, 2))), ACTIVE = 2, STALE = 3, DEADLINE = 1,
    OFFSET = Map(1 -> 0, 2 -> 1), REPEATS = true, OUTLIVES = true, SHARED_ID = false, SHARED_GIDS = true, TEXTS = Set(0, 1),
    SERIAL = true, REPLACE_SET = true, ONE_TRANSACTION = true, KEEP_ACTIVE = true, TAKE_INACTIVE = true,
    DURABLE = true, HEARTBEAT = true, ACTIVE_ONLY = true, FENCE = false, CANONICAL = false).*
}
