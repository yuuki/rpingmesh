package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	quintconnect "github.com/senna-lang/quint-connect-go"
	"github.com/senna-lang/quint-connect-go/mbt"
	"github.com/yuuki/rpingmesh/internal/controller"
	"github.com/yuuki/rpingmesh/internal/controller/pinglist"
	"github.com/yuuki/rpingmesh/internal/mbttest"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Model-based test of the pinglists: executions of the Quint model
// specs/pinglist.qnt are replayed against ClusterMonitors that ask a
// ControllerService, and the targets of their probers are compared with the
// model's after every step. See specs/CONTROLLER.md.
//
// The RPC and the registry are replaced: the driver plays both, so it decides when
// a query is answered, from which state, and whether a call fails. The replay of
// specs/registration.qnt covers the registry's own queries.

var pinglistSuite = mbttest.Suite{
	Model:   "../../specs/pinglist.qnt",
	Dir:     "testdata/pinglist",
	Observe: []string{"probed"},
	Instances: []mbttest.Instance{{Name: "replayed", MaxTraces: 400, Situations: []string{
		"mesh of a ToR", "mesh without a ToR", "inter-ToR list as long as the sample", "inter-ToR list shorter than the sample",
		"the registry changed between the two queries", "query answered from an old state",
		"requester found", "requester not registered", "lookup of the requester failed", "plane taken from the request",
		"RNIC of the requester's own host in a list", "RNIC in both lists", "queue pair of an earlier process in use",
		"call failed at Asking", "call failed at Selecting", "call failed at Answered",
		"list kept after a failure, the other one replaced", "two calls at the same time",
	}}},
	Replay: func(t *testing.T, _ mbttest.Instance, opts mbt.Options) map[string]int {
		t.Helper()
		seen := map[string]int{}
		var last *pinglistDriver
		defer func() {
			if last != nil {
				last.close()
			}
		}()
		mbt.Run(t, func() quintconnect.Driver {
			if last != nil {
				last.close()
			}
			last = newPinglistDriver(seen)
			return last
		}, opts)
		return seen
	},
}

// TestPinglistTraces replays the committed executions of the model.
func TestPinglistTraces(t *testing.T) { pinglistSuite.TestTraces(t) }

// TestPinglistModel samples fresh executions (make test-mbt).
func TestPinglistModel(t *testing.T) { pinglistSuite.TestModel(t) }

// TestUpdatePinglistTraces chooses the committed executions anew (make
// update-mbt-traces).
func TestUpdatePinglistTraces(t *testing.T) { pinglistSuite.Update(t) }

// mbtSample is SAMPLE of the instance.
const mbtSample = 2

// mbtRnic is a row of the registry in the model.
type mbtRnic struct{ gid, text, host, family, tor, plane, responder int64 }

var mbtRnicFields = []string{"gid", "text", "host", "family", "tor", "plane", "responder"}

func (r *mbtRnic) fields() []*int64 {
	return []*int64{&r.gid, &r.text, &r.host, &r.family, &r.tor, &r.plane, &r.responder}
}

func rnicFromModel(v quintconnect.Value) (r mbtRnic, err error) {
	for i, to := range r.fields() {
		field, _ := v.Field(mbtRnicFields[i])
		if *to, err = field.AsInt64(); err != nil {
			return r, err
		}
	}
	return r, nil
}

func (r mbtRnic) value() quintconnect.Value {
	fields := map[string]quintconnect.Value{}
	for i, from := range r.fields() {
		fields[mbtRnicFields[i]] = quintconnect.Int64(*from)
	}
	return quintconnect.Record(fields)
}

// numbered names number n of a kind; 0 is unknown.
func numbered(kind string, n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%s-%d", kind, n)
}

func (r mbtRnic) gidText() string {
	if r.family == 4 {
		return fmt.Sprintf("::ffff:192.0.2.%d", r.gid)
	}
	return fmt.Sprintf("fe80::%d", r.gid)
}

// info is the row as the registry returns it. Every field differs between two
// rows of the model, except those that the model says are the same.
func (r mbtRnic) info() *controller_agent.RnicInfo {
	return &controller_agent.RnicInfo{
		Gid: r.gidText(), Qpn: uint32(1000*r.gid + r.responder), IpAddress: fmt.Sprintf("192.0.2.%d", r.gid),
		HostName: numbered("host", r.host), TorId: numbered("tor", r.tor), PlaneId: numbered("rail", r.plane),
		DeviceName: fmt.Sprintf("mlx5_%d", r.gid), Netdev: numbered("ens", r.plane),
	}
}

// pinglistDriver plays the registry and the network of one execution.
type pinglistDriver struct {
	service  *controller.ControllerService
	rows     []mbtRnic
	before   []mbtRnic // the same before the last change
	version  int
	known    map[string]mbtRnic // every row there has been, by the targets made of it
	monitors map[int64]*monitorRun
	seen     map[string]int
}

// monitorRun is the ClusterMonitor of one RNIC with its call that is under way.
type monitorRun struct {
	driver  *pinglistDriver
	self    mbtRnic
	monitor *ClusterMonitor

	entered chan *pinglistCall // calls of GetPinglist
	done    chan struct{}      // updateTargets returned
	call    *pinglistCall      // nil between two fetches
	failed  bool               // the first call of this fetch
}

// pinglistCall is one blocked GetPinglist RPC of a monitor.
type pinglistCall struct {
	request *controller_agent.PinglistRequest
	answer  chan pinglistAnswer // to the monitor

	// The controller, once it has the request.
	cancel  context.CancelFunc
	rows    []*controller_agent.RnicInfo // the answer to the first query
	version int
	looking chan struct{} // the second query has begun
	found   chan rnicAnswer
	result  chan pinglistAnswer // of the controller
	made    *pinglistAnswer     // the result, on its way to the monitor
}

type pinglistAnswer struct {
	targets []*controller_agent.PingTarget
	err     error
}

type rnicAnswer struct {
	row *controller_agent.RnicInfo
	err error
}

// The rows of the instance: the registry at the start, and the requesters.
func mbtFabric() (start []mbtRnic, requesters map[int64]mbtRnic) {
	start = []mbtRnic{
		{1, 0, 1, 6, 1, 1, 1}, {2, 0, 1, 6, 2, 1, 1}, {3, 0, 2, 6, 1, 1, 1}, {4, 0, 3, 6, 2, 1, 1},
		{5, 0, 3, 6, 3, 2, 1}, {6, 0, 4, 6, 3, 1, 1}, {7, 0, 2, 4, 1, 1, 1},
	}
	return start, map[int64]mbtRnic{1: start[0], 8: {8, 0, 5, 6, 0, 2, 1}}
}

func newPinglistDriver(seen map[string]int) *pinglistDriver {
	start, requesters := mbtFabric()
	d := &pinglistDriver{rows: start, before: start, known: map[string]mbtRnic{}, monitors: map[int64]*monitorRun{}, seen: seen}
	d.service = controller.NewControllerService(mbtRegistry{}, pinglist.ECMPConfig{}, mbtSample, 0)
	for _, r := range start {
		d.known[targetID(r.info().Gid, r.info().Qpn, r.info().TorId, r.info().Netdev)] = r
	}
	for g, self := range requesters {
		m := &monitorRun{driver: d, self: self, entered: make(chan *pinglistCall)}
		m.monitor = NewClusterMonitor(m, fakeProber(0), "agent-1", numbered("tor", self.tor), self.gidText(), 30)
		m.monitor.SetPlaneID(numbered("rail", self.plane))
		d.monitors[g] = m
	}
	return d
}

// close ends what is still blocked at the end of a trace.
func (d *pinglistDriver) close() {
	for _, m := range d.monitors {
		for m.call != nil {
			if err := m.fail(); err != nil {
				panic(err)
			}
		}
	}
}

// Step implements quintconnect.Driver.
func (d *pinglistDriver) Step(action string, picks map[string]quintconnect.Value) error {
	g, _ := picks["g"].AsInt64()
	old, _ := picks["old"].AsBool()
	m := d.monitors[g]
	switch action {
	case "init", "settles": // which state a query sees is a choice of its own
		return nil
	case "register", "expire":
		row, err := rnicFromModel(picks["r"])
		if err != nil {
			return err
		}
		d.before = d.rows
		d.rows = slices.DeleteFunc(slices.Clone(d.rows), func(o mbtRnic) bool { return o.gid == row.gid })
		if action == "register" {
			d.rows = append(d.rows, row)
			d.known[targetID(row.info().Gid, row.info().Qpn, row.info().TorId, row.info().Netdev)] = row
		}
		d.version++
		return nil
	case "begin":
		return m.begin()
	case "readsCandidates":
		return m.query(old)
	case "selects":
		found, _ := picks["found"].AsBool()
		values, err := mbttest.Elements(picks["chosen"])
		if err != nil {
			return err
		}
		var chosen []mbtRnic
		for _, value := range values {
			row, err := rnicFromModel(value)
			if err != nil {
				return err
			}
			chosen = append(chosen, row)
		}
		return m.choose(found, old, chosen)
	case "receives":
		return m.receive()
	case "fails":
		return m.fail()
	}
	return fmt.Errorf("the model has a step %q that the driver lacks", action)
}

func (d *pinglistDriver) state(old bool) ([]mbtRnic, int) {
	if old {
		d.seen["query answered from an old state"]++
		return d.before, d.version - 1
	}
	return d.rows, d.version
}

// GetPinglist implements ControllerClient: the call waits for the driver.
func (m *monitorRun) GetPinglist(_ context.Context, agentID, torID, requesterGID, planeID string, ptype controller_agent.PinglistType) ([]*controller_agent.PingTarget, error) {
	call := &pinglistCall{
		request: &controller_agent.PinglistRequest{AgentId: agentID, TorId: torID, RequesterGid: requesterGID, PlaneId: planeID, Type: ptype},
		answer:  make(chan pinglistAnswer),
	}
	m.entered <- call
	answer := <-call.answer
	return answer.targets, answer.err
}

func (m *monitorRun) begin() error {
	m.failed = false
	done := make(chan struct{})
	m.done = done
	go func() {
		defer close(done)
		m.monitor.updateTargets(context.Background())
	}()
	return m.next(controller_agent.PinglistType_TOR_MESH)
}

// next waits for the monitor's next call.
func (m *monitorRun) next(want controller_agent.PinglistType) error {
	select {
	case m.call = <-m.entered:
		if got := m.call.request.Type; got != want {
			return fmt.Errorf("the monitor asks for %v, want %v", got, want)
		}
		return nil
	case <-m.done:
		return fmt.Errorf("the monitor does not ask for %v", want)
	}
}

// query lets the controller take the request and answers its first query.
func (m *monitorRun) query(old bool) error {
	rows, version := m.driver.state(old)
	if other := m.driver.monitors[9-m.self.gid]; other.call != nil && other.call.result != nil && other.call.made == nil {
		m.driver.seen["two calls at the same time"]++
	}
	call := m.call
	call.version = version
	for _, r := range rows {
		if (r.tor == m.self.tor) == (call.request.Type == controller_agent.PinglistType_TOR_MESH) {
			call.rows = append(call.rows, r.info())
		}
	}
	call.looking, call.found = make(chan struct{}), make(chan rnicAnswer, 1)
	call.result = make(chan pinglistAnswer, 1)
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), mbtCallKey{}, call))
	call.cancel = cancel
	go func() {
		response, err := m.driver.service.GetPinglist(ctx, call.request)
		call.result <- pinglistAnswer{response.GetTargets(), err}
	}()
	select {
	case <-call.looking:
		return nil
	case answer := <-call.result:
		call.made = &answer
		return fmt.Errorf("the controller answered %v before it looked up the requester", answer)
	}
}

// choose answers the second query. The database returns the rows in a random
// order, from which the controller takes the first of each ToR; that of the model
// is settled here, before the controller goes on.
func (m *monitorRun) choose(found, old bool, chosen []mbtRnic) error {
	d, call := m.driver, m.call
	if call.request.Type == controller_agent.PinglistType_INTER_TOR {
		isChosen := func(row *controller_agent.RnicInfo) int {
			if slices.ContainsFunc(chosen, func(r mbtRnic) bool { return r.info().Gid == row.Gid }) {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(call.rows, func(a, b *controller_agent.RnicInfo) int { return isChosen(a) - isChosen(b) })
	}
	answer := rnicAnswer{err: errors.New("the lookup failed")}
	if found {
		rows, version := d.state(old)
		answer = rnicAnswer{}
		if i := slices.IndexFunc(rows, func(r mbtRnic) bool { return r.gid == m.self.gid }); i >= 0 {
			answer.row = rows[i].info()
		}
		if version != call.version {
			d.seen["the registry changed between the two queries"]++
		}
	}
	m.noteLookup(answer)
	call.found <- answer
	made := <-call.result
	call.cancel()
	call.made = &made
	if made.err != nil {
		return made.err
	}
	m.noteList(chosen)
	// The model has the same choice, and the targets say what the rows said.
	if len(made.targets) != len(chosen) {
		return fmt.Errorf("the controller chose %v, the model %v", made.targets, chosen)
	}
	for _, target := range made.targets {
		r, ok := d.known[targetID(target.TargetGid, target.TargetQpn, target.TargetTorId, target.TargetNetdev)]
		if !ok || !slices.Contains(chosen, r) {
			return fmt.Errorf("the controller chose %v, the model %v", target, chosen)
		}
		row := r.info()
		if target.TargetIp != row.IpAddress || target.TargetHostname != row.HostName || target.TargetDeviceName != row.DeviceName ||
			target.PinglistType != call.request.Type || target.Sampled != (call.request.Type == controller_agent.PinglistType_INTER_TOR) {
			return fmt.Errorf("target %v is not the row %v", target, row)
		}
	}
	return nil
}

// receive lets the response arrive.
func (m *monitorRun) receive() error {
	return m.goOn(*m.call.made)
}

// fail ends the call for the monitor, wherever it is.
func (m *monitorRun) fail() error {
	stage := "Asking"
	if m.call.result != nil {
		stage = "Selecting"
		if m.call.made != nil {
			stage = "Answered"
		} else {
			// The controller goes on without anybody who waits.
			m.call.cancel()
			<-m.call.result
		}
	}
	m.driver.seen["call failed at "+stage]++
	if m.call.request.Type == controller_agent.PinglistType_TOR_MESH {
		m.failed = true
	}
	return m.goOn(pinglistAnswer{err: errors.New("the call failed")})
}

func (m *monitorRun) goOn(answer pinglistAnswer) error {
	call := m.call
	call.answer <- answer
	if call.request.Type == controller_agent.PinglistType_TOR_MESH {
		return m.next(controller_agent.PinglistType_INTER_TOR)
	}
	select {
	case m.call = <-m.entered:
		return fmt.Errorf("the monitor asks a third time: %v", m.call.request)
	case <-m.done:
		m.call = nil
	}
	if m.failed && answer.err == nil && len(m.monitor.lastTorMeshTargets) > 0 {
		m.driver.seen["list kept after a failure, the other one replaced"]++
	}
	return nil
}

func (m *monitorRun) noteLookup(answer rnicAnswer) {
	seen := m.driver.seen
	switch {
	case answer.err != nil:
		seen["lookup of the requester failed"]++
	case answer.row == nil:
		seen["requester not registered"]++
	default:
		seen["requester found"]++
		if answer.row.PlaneId == "" {
			seen["plane taken from the request"]++
		}
	}
}

func (m *monitorRun) noteList(chosen []mbtRnic) {
	seen := m.driver.seen
	switch {
	case len(chosen) == 0:
	case m.call.request.Type == controller_agent.PinglistType_TOR_MESH && m.self.tor == 0:
		seen["mesh without a ToR"]++
	case m.call.request.Type == controller_agent.PinglistType_TOR_MESH:
		seen["mesh of a ToR"]++
	case len(chosen) == mbtSample:
		seen["inter-ToR list as long as the sample"]++
	default:
		seen["inter-ToR list shorter than the sample"]++
	}
	if slices.ContainsFunc(chosen, func(r mbtRnic) bool { return r.host == m.self.host }) {
		seen["RNIC of the requester's own host in a list"]++
	}
}

// Observe implements quintconnect.Driver: what every prober probes.
func (d *pinglistDriver) Observe() (map[string]quintconnect.Value, error) {
	var probers []quintconnect.Value
	for g, m := range d.monitors {
		prober := m.monitor.prober
		prober.targetsMu.RLock()
		targets := slices.Clone(prober.targets)
		prober.targetsMu.RUnlock()
		lists := map[controller_agent.PinglistType][]quintconnect.Value{}
		gids := map[int64]bool{}
		for _, target := range targets {
			row, ok := d.known[targetID(target.TargetGid, target.TargetQpn, target.TargetTorId, target.TargetNetdev)]
			if !ok {
				return nil, fmt.Errorf("target %v of RNIC %d was never registered", target, g)
			}
			lists[target.PinglistType] = append(lists[target.PinglistType], row.value())
			if gids[row.gid] {
				d.seen["RNIC in both lists"]++
			}
			gids[row.gid] = true
			if slices.ContainsFunc(d.rows, func(r mbtRnic) bool { return r.gid == row.gid && r.responder > row.responder }) {
				d.seen["queue pair of an earlier process in use"]++
			}
		}
		byType, err := quintconnect.Map(
			listType("TorMesh"), quintconnect.Set(lists[controller_agent.PinglistType_TOR_MESH]...),
			listType("InterTor"), quintconnect.Set(lists[controller_agent.PinglistType_INTER_TOR]...))
		if err != nil {
			return nil, err
		}
		probers = append(probers, quintconnect.Int64(g), byType)
	}
	probed, err := quintconnect.Map(probers...)
	return map[string]quintconnect.Value{"probed": probed}, err
}

func listType(name string) quintconnect.Value {
	return quintconnect.Record(map[string]quintconnect.Value{"tag": quintconnect.String(name), "value": quintconnect.Tuple()})
}

// targetID tells the rows of the fabric apart by what a target has of them.
func targetID(gid string, qpn uint32, torID, netdev string) string {
	return fmt.Sprintf("%s %d %q %q", gid, qpn, torID, netdev)
}

// mbtRegistry is the registry of the ControllerService. The call that a query
// belongs to comes with its context.
type mbtRegistry struct{ pinglist.RnicSource }

type mbtCallKey struct{}

func (mbtRegistry) RegisterRNICs(context.Context, string, string, []*controller_agent.RnicInfo) ([]string, error) {
	return nil, errors.New("not part of the model")
}

func (mbtRegistry) candidates(ctx context.Context, torID string, mesh bool) ([]*controller_agent.RnicInfo, error) {
	call := ctx.Value(mbtCallKey{}).(*pinglistCall)
	if torID != probe.CanonicalTorID(call.request.TorId) || mesh != (call.request.Type == controller_agent.PinglistType_TOR_MESH) {
		return nil, fmt.Errorf("query for ToR %q (mesh: %t) for the request %v", torID, mesh, call.request)
	}
	return call.rows, nil
}

func (r mbtRegistry) GetRNICsByToR(ctx context.Context, torID string) ([]*controller_agent.RnicInfo, error) {
	return r.candidates(ctx, torID, true)
}

func (r mbtRegistry) GetActiveRNICsInOtherToRs(ctx context.Context, torID string) ([]*controller_agent.RnicInfo, error) {
	return r.candidates(ctx, torID, false)
}

func (mbtRegistry) GetRNICByGID(ctx context.Context, gid string) (*controller_agent.RnicInfo, error) {
	call := ctx.Value(mbtCallKey{}).(*pinglistCall)
	if gid != call.request.RequesterGid {
		return nil, fmt.Errorf("lookup of %s for the request %v", gid, call.request)
	}
	close(call.looking)
	select {
	case answer := <-call.found:
		return answer.row, answer.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
