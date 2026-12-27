package registry

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rqlite/gorqlite"
	quintconnect "github.com/senna-lang/quint-connect-go"
	"github.com/senna-lang/quint-connect-go/mbt"
	"github.com/yuuki/rpingmesh/internal/mbttest"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Model-based test of the registry: executions of the Quint model
// specs/registration.qnt are replayed against RnicRegistry on a real database,
// and the table is compared with the model's after every step. See
// specs/CONTROLLER.md.
//
// The model's transactions run one after another here, on both databases;
// overlap_test.go has the overlapping ones of PostgreSQL. The tests skip without
// a database: RPINGMESH_TEST_POSTGRES_URI, and RPINGMESH_TEST_RQLITE_URI, whose
// table rnics they empty.

const testRqliteEnv = "RPINGMESH_TEST_RQLITE_URI"

var registrationSuite = mbttest.Suite{
	Model:   "../../../specs/registration.qnt",
	Dir:     "testdata/registration",
	Observe: []string{"rows", "hosts"},
	Instances: []mbttest.Instance{{Name: "replayed", Situations: []string{
		"RNIC skipped: another agent holds an active row",
		"RNIC taken over: the row of another agent is inactive",
		"RNIC taken over as soon as its row is inactive",
		"registration without an RNIC that the agent had before",
		"registration of an ended process replaces that of its successor",
		"registration executed twice",
		"response received",
		"table read after a restart of the controller",
		"cleanup removes a row", "cleanup keeps an inactive row", "cleanup keeps an active row",
		"read leaves out an inactive row",
		"row active for one controller only",
		"one GID in two spellings",
	}}},
}

func TestRegistrationTracesPostgres(t *testing.T) { onPostgres(t).TestTraces(t) }
func TestRegistrationTracesRqlite(t *testing.T)   { onRqlite(t).TestTraces(t) }

// TestRegistrationModel… sample fresh executions (make test-mbt).
func TestRegistrationModelPostgres(t *testing.T) { onPostgres(t).TestModel(t) }
func TestRegistrationModelRqlite(t *testing.T)   { onRqlite(t).TestModel(t) }

// TestUpdateRegistrationTraces chooses the committed executions anew (make
// update-mbt-traces).
func TestUpdateRegistrationTraces(t *testing.T) {
	if os.Getenv("RPINGMESH_MBT_UPDATE") == "" {
		t.Skip("run make update-mbt-traces")
	}
	onPostgres(t).Update(t)
}

// tableRow is what the test compares of a row of rnics.
type tableRow struct {
	gid, agentID string
	qpn, epoch   int64
}

const tableQuery = "SELECT rnic_gid, agent_id, qpn, last_updated_epoch FROM rnics"

func onPostgres(t *testing.T) mbttest.Suite {
	db := newPgTestDB(t)
	return replayedOn(db.uri, func(ctx context.Context, reg *RnicRegistry) ([]tableRow, error) {
		rows, err := reg.store.(*pgStore).pool.Query(ctx, tableQuery)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (r tableRow, err error) {
			return r, row.Scan(&r.gid, &r.agentID, &r.qpn, &r.epoch)
		})
	})
}

func onRqlite(t *testing.T) mbttest.Suite {
	uri := os.Getenv(testRqliteEnv)
	if uri == "" {
		t.Skipf("%s is not set", testRqliteEnv)
	}
	return replayedOn(uri, func(ctx context.Context, reg *RnicRegistry) ([]tableRow, error) {
		result, err := reg.store.(*rqliteStore).conn.QueryOneParameterizedContext(ctx, gorqlite.ParameterizedStatement{Query: tableQuery})
		if err != nil {
			return nil, err
		}
		var out []tableRow
		for result.Next() {
			var r tableRow
			if err := result.Scan(&r.gid, &r.agentID, &r.qpn, &r.epoch); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	})
}

func replayedOn(uri string, table func(context.Context, *RnicRegistry) ([]tableRow, error)) mbttest.Suite {
	suite := registrationSuite
	suite.Replay = func(t *testing.T, instance mbttest.Instance, opts mbt.Options) map[string]int {
		t.Helper()
		seen := map[string]int{}
		var last *registrationDriver
		defer func() {
			if last != nil {
				last.close()
			}
		}()
		mbt.Run(t, func() quintconnect.Driver {
			if last != nil {
				last.close()
			}
			last = &registrationDriver{uri: uri, table: table, seen: seen}
			return last
		}, opts)
		return seen
	}
	return suite
}

// The parameters of the instance that the driver needs.
const (
	mbtActive = 2
	mbtStale  = 3
	mbtOldest = mbtStale + 2 + mbtActive // OLDEST: ages stop there
)

// mbtOffsets is OFFSET: how far the clocks of the controllers are ahead.
var mbtOffsets = map[int64]int64{1: 0, 2: 1}

type mbtKey struct{ gid, text int64 }

// mbtGIDs are the spellings of the model's GIDs.
var mbtGIDs = map[mbtKey]string{
	{1, 0}: "fe80::1", {1, 1}: "fe80:0:0:0:0:0:0:1",
	{2, 0}: "fe80::2", {2, 1}: "FE80::2",
}

type mbtContent struct {
	host, inc int64
	keys      []mbtKey
}

type mbtHost struct {
	up      bool
	content mbtContent
	// The registration it last saw succeed.
	acked   bool
	stamped int64 // by the reference clock
	skipped []mbtKey
}

type mbtRequest struct {
	content    mbtContent
	controller int64
	stamped    int64
	skipped    []mbtKey
	executed   int
}

// registrationDriver makes registries take the steps of one execution. It plays
// the agents and the network; each controller is a registry of its own.
type registrationDriver struct {
	uri         string
	table       func(context.Context, *RnicRegistry) ([]tableRow, error)
	reader      *RnicRegistry
	controllers map[int64]*RnicRegistry // the running ones
	clock       int64                   // the reference clock, in ticks of 1 s
	hosts       map[int64]*mbtHost
	requests    map[int64]*mbtRequest

	// For the situations only.
	seen      map[string]int
	restarted bool
}

func (d *registrationDriver) close() {
	for _, reg := range d.controllers {
		_ = reg.Close()
	}
	if d.reader != nil {
		_ = d.reader.Close()
	}
	d.controllers, d.reader = nil, nil
}

// open starts a controller. Its clock is at the given time by the reference clock.
func (d *registrationDriver) open(c int64) (*RnicRegistry, error) {
	reg, err := NewRnicRegistry(context.Background(), d.uri, mbtActive, mbtStale, 0)
	if err != nil {
		return nil, err
	}
	d.setClock(reg, c, d.clock)
	return reg, nil
}

func (d *registrationDriver) setClock(reg *RnicRegistry, c, at int64) {
	reg.now = func() time.Time { return time.Unix(testNowUnix+at+mbtOffsets[c], 0) }
}

// Step implements quintconnect.Driver.
func (d *registrationDriver) Step(action string, picks map[string]quintconnect.Value) error {
	ctx := context.Background()
	number := func(name string) int64 {
		n, _ := picks[name].AsInt64()
		return n
	}
	h, c, i := number("h"), number("c"), number("i")
	switch action {
	case "init":
		return d.init(ctx)
	case "start":
		gids, err := mbttest.Elements(picks["gids"])
		if err != nil {
			return err
		}
		content := mbtContent{host: h, inc: d.hosts[h].content.inc + 1}
		for _, value := range gids {
			gid, err := value.AsInt64()
			if err != nil {
				return err
			}
			content.keys = append(content.keys, mbtKey{gid, number("text")})
		}
		d.hosts[h] = &mbtHost{up: true, content: content}
	case "end":
		d.hosts[h].up, d.hosts[h].acked = false, false
	case "send":
		d.requests[i] = &mbtRequest{content: d.hosts[h].content, controller: c}
	case "stamp":
		d.requests[i].stamped = d.clock
	case "executeAll":
		return d.register(ctx, d.requests[i])
	case "receive":
		q := d.requests[i]
		host := d.hosts[q.content.host]
		host.acked, host.stamped, host.skipped = true, q.stamped, q.skipped
		d.seen["response received"]++
	case "giveUp", "vanish": // the registry sees nothing of it
	case "crash":
		_ = d.controllers[c].Close()
		delete(d.controllers, c)
	case "restart":
		reg, err := d.open(c)
		if err != nil {
			return err
		}
		d.controllers[c], d.restarted = reg, true
	case "cleanup":
		return d.cleanup(ctx, c)
	case "tick":
		d.clock++
		for c, reg := range d.controllers {
			d.setClock(reg, c, d.clock)
		}
	default:
		return fmt.Errorf("the model has a step %q that the driver lacks", action)
	}
	return nil
}

func (d *registrationDriver) init(ctx context.Context) error {
	d.hosts = map[int64]*mbtHost{1: {}, 2: {}}
	d.requests = map[int64]*mbtRequest{}
	d.controllers = map[int64]*RnicRegistry{}
	var err error
	if d.reader, err = d.open(0); err != nil {
		return err
	}
	if _, err := d.reader.store.exec(ctx, statement{query: "DELETE FROM rnics"}); err != nil {
		return err
	}
	for c := range mbtOffsets {
		if d.controllers[c], err = d.open(c); err != nil {
			return err
		}
	}
	return nil
}

// register executes a registration that its controller has stamped before. The
// controller may have ended meanwhile, with the transaction on its way to the
// database, so the reader executes it.
func (d *registrationDriver) register(ctx context.Context, q *mbtRequest) error {
	d.setClock(d.reader, q.controller, q.stamped)
	before, err := d.table(ctx, d.reader)
	if err != nil {
		return err
	}
	var rnics []*controller_agent.RnicInfo
	for _, key := range q.content.keys {
		rnics = append(rnics, pgRnic(mbtGIDs[key], fmt.Sprintf("tor-%d", q.content.host), fmt.Sprintf("host-%d", q.content.host), uint32(qpnOf(q.content.host, q.content.inc))))
	}
	skipped, err := d.reader.RegisterRNICs(ctx, agentOf(q.content.host), "192.0.2.1", rnics)
	if err != nil {
		return err
	}
	q.skipped = nil
	for _, gid := range skipped {
		q.skipped = append(q.skipped, keyOf(gid))
	}
	q.executed++
	d.noteRegistration(q, before)
	return nil
}

func (d *registrationDriver) cleanup(ctx context.Context, c int64) error {
	before, err := d.table(ctx, d.reader)
	if err != nil {
		return err
	}
	if err := d.controllers[c].CleanupStaleEntries(ctx); err != nil {
		return err
	}
	after, err := d.table(ctx, d.reader)
	if err != nil {
		return err
	}
	if len(after) < len(before) {
		d.seen["cleanup removes a row"]++
	}
	for _, row := range after {
		if d.active(row, c) {
			d.seen["cleanup keeps an active row"]++
		} else {
			d.seen["cleanup keeps an inactive row"]++
		}
	}
	return nil
}

func (d *registrationDriver) noteRegistration(q *mbtRequest, before []tableRow) {
	agent := agentOf(q.content.host)
	if len(q.skipped) > 0 {
		d.seen["RNIC skipped: another agent holds an active row"]++
	}
	if q.executed > 1 {
		d.seen["registration executed twice"]++
	}
	for _, row := range before {
		registers := slices.Contains(q.content.keys, keyOf(row.gid))
		switch {
		case row.agentID != agent && registers && !slices.Contains(q.skipped, keyOf(row.gid)):
			d.seen["RNIC taken over: the row of another agent is inactive"]++
			if row.epoch == testNowUnix+q.stamped+mbtOffsets[q.controller]-mbtActive {
				d.seen["RNIC taken over as soon as its row is inactive"]++
			}
		case row.agentID == agent && !registers:
			d.seen["registration without an RNIC that the agent had before"]++
		case row.agentID == agent && row.qpn > qpnOf(q.content.host, q.content.inc):
			d.seen["registration of an ended process replaces that of its successor"]++
		}
	}
}

// active is the documented condition of an active row, by the clock of c.
func (d *registrationDriver) active(row tableRow, c int64) bool {
	return row.epoch > testNowUnix+d.clock+mbtOffsets[c]-mbtActive
}

// Observe implements quintconnect.Driver: the table and the agents in the terms
// of the model. It also checks that the reads of every controller return the
// active rows and no others.
func (d *registrationDriver) Observe() (map[string]quintconnect.Value, error) {
	ctx := context.Background()
	table, err := d.table(ctx, d.reader)
	if err != nil {
		return nil, err
	}
	for c, reg := range d.controllers {
		if err := d.checkReads(ctx, c, reg, table); err != nil {
			return nil, fmt.Errorf("controller %d: %w", c, err)
		}
	}
	if d.restarted && len(table) > 0 {
		d.seen["table read after a restart of the controller"]++
		d.restarted = false
	}

	rows := map[mbtKey]quintconnect.Value{}
	for key := range mbtGIDs {
		rows[key] = rowValue(0, 0, 0)
	}
	for _, row := range table {
		key := keyOf(row.gid)
		other := mbtKey{key.gid, 1 - key.text}
		if slices.ContainsFunc(table, func(o tableRow) bool { return keyOf(o.gid) == other }) {
			d.seen["one GID in two spellings"]++
		}
		var host int64
		if _, err := fmt.Sscanf(row.agentID, "agent-%d", &host); err != nil {
			return nil, err
		}
		rows[key] = rowValue(host, row.qpn-qpnOf(host, 0), min(testNowUnix+d.clock-row.epoch, mbtOldest))
	}
	var rowPairs, hostPairs []quintconnect.Value
	for key, row := range rows {
		rowPairs = append(rowPairs, keyValue(key), row)
	}
	for h, host := range d.hosts {
		hostPairs = append(hostPairs, quintconnect.Int64(h), d.hostValue(host))
	}
	rowMap, err := quintconnect.Map(rowPairs...)
	if err != nil {
		return nil, err
	}
	hostMap, err := quintconnect.Map(hostPairs...)
	if err != nil {
		return nil, err
	}
	return map[string]quintconnect.Value{"rows": rowMap, "hosts": hostMap}, nil
}

// checkReads compares every read of the registry with the table.
func (d *registrationDriver) checkReads(ctx context.Context, c int64, reg *RnicRegistry, table []tableRow) error {
	want := map[string]int64{} // queue pair number by GID
	byTor := map[string]map[string]int64{"tor-1": {}, "tor-2": {}}
	for _, row := range table {
		if !d.active(row, c) {
			d.seen["read leaves out an inactive row"]++
			if d.active(row, 3-c) {
				d.seen["row active for one controller only"]++
			}
			continue
		}
		want[row.gid] = row.qpn
		byTor["tor-"+row.agentID[len("agent-"):]][row.gid] = row.qpn
	}
	check := func(name string, got []*controller_agent.RnicInfo, err error, want map[string]int64) error {
		if err != nil {
			return err
		}
		have := map[string]int64{}
		for _, r := range got {
			have[r.GetGid()] = int64(r.GetQpn())
		}
		if len(got) != len(want) || !maps.Equal(have, want) {
			return fmt.Errorf("%s returned %v, want %v", name, have, want)
		}
		return nil
	}
	for tor, other := range map[string]string{"tor-1": "tor-2", "tor-2": "tor-1"} {
		got, err := reg.GetRNICsByToR(ctx, tor)
		if err := check("GetRNICsByToR", got, err, byTor[tor]); err != nil {
			return err
		}
		got, err = reg.GetActiveRNICsInOtherToRs(ctx, tor)
		if err := check("GetActiveRNICsInOtherToRs", got, err, byTor[other]); err != nil {
			return err
		}
	}
	gids := slices.Collect(maps.Values(mbtGIDs))
	byGID, err := reg.GetRNICsByGIDs(ctx, gids)
	if err := check("GetRNICsByGIDs", slices.Collect(maps.Values(byGID)), err, want); err != nil {
		return err
	}
	for _, gid := range gids {
		row, err := reg.GetRNICByGID(ctx, gid)
		if err != nil {
			return err
		}
		if qpn, active := want[gid]; active != (row != nil) || int64(row.GetQpn()) != qpn {
			return fmt.Errorf("GetRNICByGID(%s) = %v, want queue pair %d", gid, row, qpn)
		}
	}
	return nil
}

func agentOf(host int64) string { return fmt.Sprintf("agent-%d", host) }

// qpnOf is the queue pair of a host's process number inc; no two are the same.
func qpnOf(host, inc int64) int64 { return 100*host + inc }

func keyOf(gid string) mbtKey {
	for key, spelling := range mbtGIDs {
		if spelling == gid {
			return key
		}
	}
	return mbtKey{} // matches no key of the model
}

func keyValue(k mbtKey) quintconnect.Value {
	return quintconnect.Record(map[string]quintconnect.Value{"gid": quintconnect.Int64(k.gid), "text": quintconnect.Int64(k.text)})
}

func keySet(keys []mbtKey) quintconnect.Value {
	var values []quintconnect.Value
	for _, key := range keys {
		values = append(values, keyValue(key))
	}
	return quintconnect.Set(values...)
}

func rowValue(host, inc, age int64) quintconnect.Value {
	return quintconnect.Record(map[string]quintconnect.Value{
		"host": quintconnect.Int64(host), "inc": quintconnect.Int64(inc), "age": quintconnect.Int64(age),
	})
}

func (d *registrationDriver) hostValue(h *mbtHost) quintconnect.Value {
	ack := map[string]quintconnect.Value{
		"valid": quintconnect.Bool(h.acked), "age": quintconnect.Int64(0), "skipped": keySet(nil),
	}
	if h.acked {
		ack["age"], ack["skipped"] = quintconnect.Int64(min(d.clock-h.stamped, mbtOldest)), keySet(h.skipped)
	}
	return quintconnect.Record(map[string]quintconnect.Value{
		"up": quintconnect.Bool(h.up),
		"content": quintconnect.Record(map[string]quintconnect.Value{
			"host": quintconnect.Int64(h.content.host), "inc": quintconnect.Int64(h.content.inc), "keys": keySet(h.content.keys),
		}),
		"ack": quintconnect.Record(ack),
	})
}
