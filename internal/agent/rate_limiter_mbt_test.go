package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	quintconnect "github.com/senna-lang/quint-connect-go"
	"github.com/senna-lang/quint-connect-go/mbt"
	"github.com/yuuki/rpingmesh/internal/mbttest"
	"github.com/yuuki/rpingmesh/internal/probe"
	"github.com/yuuki/rpingmesh/internal/rdmabridge"
	"github.com/yuuki/rpingmesh/proto/controller_agent"
)

// Model-based test of the rate limiters and the send schedule: executions of the
// Quint model specs/rate_limiter.qnt are replayed against the Prober and the
// Watchdog, and their state is compared with the model's after every step. See
// specs/RATE_LIMITER.md.
//
// The driver takes the steps of probeLoop one by one, so that updates come between
// them, and passes its own clock to them. TestProbeLoopKeepsRates runs probeLoop
// itself.

var rateSuite = mbttest.Suite{
	Model:     "../../specs/rate_limiter.qnt",
	Dir:       "testdata/rate_limiter",
	Observe:   []string{"limits", "passes", "loop", "slow", "level", "pending"},
	Instances: []mbttest.Instance{{Name: "replayed", Situations: rateSituations()}},
	Replay: func(t *testing.T, _ mbttest.Instance, opts mbt.Options) map[string]int {
		t.Helper()
		seen := map[string]int{}
		var last *rateDriver
		defer func() {
			if last != nil {
				last.close()
			}
		}()
		mbt.Run(t, func() quintconnect.Driver {
			if last != nil {
				last.close()
			}
			last = newRateDriver(seen)
			return last
		}, opts)
		return seen
	},
}

// TestRateLimiterTraces replays the committed executions of the model.
func TestRateLimiterTraces(t *testing.T) { rateSuite.TestTraces(t) }

// TestRateLimiterModel samples fresh executions (make test-mbt).
func TestRateLimiterModel(t *testing.T) { rateSuite.TestModel(t) }

// TestUpdateRateLimiterTraces chooses the committed executions anew (make
// update-mbt-traces).
func TestUpdateRateLimiterTraces(t *testing.T) { rateSuite.Update(t) }

// The constants of the instance.
const (
	rateTick            = 10 * time.Millisecond
	rateProbeInterval   = 12 * rateTick
	rateServiceInterval = 2 * rateTick
	rateServicePeriod   = 5 * rateTick
	rateMaxSleep        = 1000 * rateTick // not the prober's constant, which could be wrong
	// rateRounding is how much the durations of the prober, which are computed from
	// rates, may differ from whole ticks.
	rateRounding = time.Microsecond
)

// rateKinds are the kinds of the model, in the order of probeLoop.
var rateKinds = []string{"Mesh", "Inter", "Service"}

func rateType(kind string) controller_agent.PinglistType {
	switch kind {
	case "Inter":
		return controller_agent.PinglistType_INTER_TOR
	case "Service":
		return controller_agent.PinglistType_SERVICE_TRACING
	}
	return controller_agent.PinglistType_TOR_MESH
}

func rateSituations() []string {
	out := []string{
		"slept until a slot", "slept until a pass", "slept for the longest time", "slept without targets",
		"slept past the start of a pass that an update had cut",
		"several kinds ready at the same time", "a kind went before an earlier one that was ready", "flows in another order than their list",
		"multiplier changed between check and booking", "caps changed between check and booking", "pinglist changed between check and booking",
		"permit before its slot", "permit of a limiter that was off",
		"pinglist update cut a pass", "pinglist update kept the pass of the flows",
		"flow update cut a pass", "flow update kept a pass of the pinglist",
		"cap above the pass interval", "cap below the pass interval",
		"target rejected", "send failed", "multiplier changed during a sleep", "multiplier changed during a send",
	}
	for _, kind := range rateKinds {
		out = append(out, "sent to "+kind)
	}
	for _, reading := range []string{"Over", "Between", "Clear"} {
		for level := range throttleLadder {
			out = append(out, fmt.Sprintf("%s at level %d", reading, level))
		}
	}
	return out
}

// rateDriver makes a Prober and a Watchdog take the steps of one execution. The
// prober is the first of two; the second one has no targets and only shows that the
// watchdog reaches it, too.
type rateDriver struct {
	prober, other *Prober
	watchdog      *Watchdog
	told          []*toldThrottler

	now    time.Time // the clock
	read   time.Time // the loop's last reading of it
	passes [3]sendPass
	seenG  seenGens

	at     string
	kind   string
	target int64
	wait   int64
	call   *sendCall // of Sending

	samples int
	busy    uint64 // CPU time so far
	entered chan *sendCall
	seen    map[string]int
}

// toldThrottler keeps what the watchdog says until the model lets it reach the
// prober.
type toldThrottler struct {
	prober *Prober
	mult   []float64
}

func (t *toldThrottler) SetRateMultiplier(mult float64) { t.mult = append(t.mult, mult) }

func newRateDriver(seen map[string]int) *rateDriver {
	d := &rateDriver{prober: fakeProber(resultChanSize), other: fakeProber(0), now: time.Unix(1_000_000, 0),
		at: "Looking", kind: "Mesh", entered: make(chan *sendCall), seen: seen}
	d.read = d.now
	for i, kind := range rateKinds {
		d.passes[i].ptype = rateType(kind)
	}
	for _, p := range []*Prober{d.prober, d.other} {
		p.probeInterval = rateProbeInterval
		p.SetServiceTracingRate(rateOf(rateServicePeriod), uint32(rateServiceInterval/time.Millisecond))
		d.told = append(d.told, &toldThrottler{prober: p})
	}
	d.prober.transmit = func(gid [16]byte, qpn uint32, seq uint64, flowLabel uint32, timeoutMS uint32) rdmabridge.SendResult {
		call := &sendCall{gid: gid, qpn: qpn, seq: seq, flowLabel: flowLabel, timeoutMS: timeoutMS, result: make(chan rdmabridge.SendResult)}
		d.entered <- call
		return <-call.result
	}
	d.watchdog, _ = newTestWatchdog(rateMemHigh, rateCPUHigh)
	d.watchdog.throttlers = []rateThrottler{d.told[0], d.told[1]}
	// The first sample has no CPU reading yet.
	d.watchdog.tick(resourceSample{gomaxprocs: rateCores}, d.watchdogTime())
	return d
}

func (d *rateDriver) close() {
	if d.call != nil {
		d.call.result <- rdmabridge.SendResult{Error: errors.New("end of trace")}
		<-d.call.returned
		d.call = nil
	}
}

// rateOf is the inverse of a period; 0 is no cap.
func rateOf(period time.Duration) float64 {
	if period == 0 {
		return 0
	}
	return float64(time.Second) / float64(period)
}

// ticks converts a duration, which has to be a whole number of ticks.
func ticks(what string, dur time.Duration) (int64, error) {
	n := dur.Round(rateTick)
	if (dur - n).Abs() > rateRounding {
		return 0, fmt.Errorf("%s is %v, not a whole number of ticks", what, dur)
	}
	return int64(n / rateTick), nil
}

// limiterState returns the interval of a limiter and what it owes at now. It works on
// a copy.
func limiterState(limiter probe.RateLimiter, now time.Time) (interval, owed time.Duration) {
	if limiter.Enabled() {
		later := limiter
		at := now.Add(1000 * time.Hour)
		later.Reserve(at)
		interval = later.Delay(at)
	}
	limiter.SetRate(1) // Delay says nothing about a limiter that is off
	return interval, limiter.Delay(now)
}

// Step implements quintconnect.Driver.
func (d *rateDriver) Step(action string, picks map[string]quintconnect.Value) error {
	switch action {
	case "init":
		if err := d.setCaps(picks["periods"]); err != nil {
			return err
		}
		if err := d.updateFlows(picks["flows"]); err != nil {
			return err
		}
		return d.updatePinglists(picks["pinglists"])
	case "tick":
		n, err := picks["d"].AsInt64()
		d.now = d.now.Add(time.Duration(n) * rateTick)
		return err
	case "looks":
		d.read = d.now
		d.prober.refreshPasses(d.passes[:], &d.seenG, d.read)
		d.loop("Choosing", "Mesh", 0, 0)
		return nil
	case "chooses":
		x, err := picks["x"].AsInt64()
		if err != nil {
			return err
		}
		return d.choose(x)
	case "sleeps":
		return d.sleep()
	case "wakes", "rejects":
		if action == "rejects" {
			d.seen["target rejected"]++
			malformed := &controller_agent.PingTarget{TargetGid: "not a GID"}
			if call := d.send(malformed); call != nil {
				return errors.New("the prober sent a probe to a malformed GID")
			}
		}
		d.loop("Looking", "Mesh", 0, 0)
		return nil
	case "books":
		return d.book()
	case "transmits":
		target := rateTarget(d.target, rateType(d.kind))
		if d.call = d.send(target); d.call == nil {
			return fmt.Errorf("target %d was not sent", d.target)
		}
		if d.call.qpn != target.TargetQpn {
			return fmt.Errorf("the probe for target %d went to %+v", d.target, d.call)
		}
		d.seen["sent to "+d.kind]++
		d.loop("Sending", d.kind, d.target, 0)
		return nil
	case "returns":
		ok, _ := picks["ok"].AsBool()
		result := rdmabridge.SendResult{T1NS: 1, T2NS: 2}
		if !ok {
			d.seen["send failed"]++
			result = rdmabridge.SendResult{T1NS: 1, Error: errors.New("send completion timeout")}
		}
		d.call.result <- result
		<-d.call.returned
		d.call = nil
		d.loop("Looking", "Mesh", 0, 0)
		return nil
	case "updatesPinglists":
		return d.updatePinglists(picks["lists"])
	case "updatesFlows":
		return d.updateFlows(picks["flows"])
	case "setsCaps":
		d.noteChange("caps")
		return d.setCaps(picks["periods"])
	case "samples":
		return d.sample(variant(picks["r"]))
	case "throttles":
		d.noteChange("multiplier")
		for _, told := range d.told {
			if len(told.mult) != 1 {
				return fmt.Errorf("the watchdog told a prober %v", told.mult)
			}
			told.prober.SetRateMultiplier(told.mult[0])
			told.mult = nil
		}
		return nil
	}
	return fmt.Errorf("the model has a step %q that the driver lacks", action)
}

func (d *rateDriver) loop(at, kind string, target, wait int64) {
	d.at, d.kind, d.target, d.wait = at, kind, target, wait
}

func (d *rateDriver) noteChange(what string) {
	switch d.at {
	case "Allowed":
		d.seen[what+" changed between check and booking"]++
	case "Asleep":
		d.seen[what+" changed during a sleep"]++
	case "Sending":
		d.seen[what+" changed during a send"]++
	}
}

// choose lets the prober choose the next probe, which has to be the one for target x.
// The order of the flows is random, so x is moved to the front of theirs.
func (d *rateDriver) choose(x int64) error {
	ps := &d.passes[2]
	if left := ps.targets[ps.next:]; len(left) > 0 {
		i := slices.IndexFunc(left, func(t *controller_agent.PingTarget) bool { return rateTargetID(t) == x })
		if i >= 0 {
			left[0], left[i] = left[i], left[0]
			if len(left) > 1 && x > min(rateTargetID(left[1]), rateTargetID(left[len(left)-1])) {
				d.seen["flows in another order than their list"]++
			}
		}
	}
	ready, first := 0, -1
	for i := range d.passes {
		if d.passes[i].active() && d.prober.sendDelay(d.passes[i].ptype, d.read) == 0 {
			ready++
			if first < 0 {
				first = i
			}
		}
	}
	if ready > 1 {
		d.seen["several kinds ready at the same time"]++
	}
	pass, wait := d.prober.chooseSend(d.passes[:], d.read)
	if pass == nil || wait > 0 {
		return fmt.Errorf("the prober sleeps for %v instead of a probe for target %d", wait, x)
	}
	target := pass.targets[pass.next]
	pass.next++
	i := slices.IndexFunc(d.passes[:], func(ps sendPass) bool { return ps.ptype == pass.ptype })
	if i > first {
		d.seen["a kind went before an earlier one that was ready"]++
	}
	d.loop("Allowed", rateKinds[i], rateTargetID(target), 0)
	return nil
}

func (d *rateDriver) sleep() error {
	pass, wait := d.prober.chooseSend(d.passes[:], d.read)
	if wait <= 0 {
		return fmt.Errorf("the prober does not sleep, but chooses %v", pass)
	}
	switch {
	case wait > rateMaxSleep:
		d.seen["slept for the longest time"]++
	case pass != nil:
		d.seen["slept until a slot"]++
	case slices.ContainsFunc(d.passes[:], func(ps sendPass) bool { return len(ps.targets) > 0 }):
		d.seen["slept until a pass"]++
	default:
		d.seen["slept without targets"]++
	}
	for i := range d.passes {
		if ps := &d.passes[i]; ps.targets == nil && ps.notBefore.Sub(d.read) < wait && len(d.lists(ps.ptype)) > 0 {
			d.seen["slept past the start of a pass that an update had cut"]++
		}
	}
	if _, left := d.prober.chooseSend(d.passes[:], d.read.Add(wait-2*rateRounding)); left <= 0 {
		return fmt.Errorf("the prober says %v, but would send earlier", wait)
	}
	n, err := ticks("the sleep", min(wait, stalePendingCleanupPeriod))
	d.loop("Asleep", "Mesh", 0, n)
	return err
}

func (d *rateDriver) lists(ptype controller_agent.PinglistType) []*controller_agent.PingTarget {
	d.prober.targetsMu.RLock()
	defer d.prober.targetsMu.RUnlock()
	return d.prober.passTargetsLocked(ptype)
}

func (d *rateDriver) book() error {
	ptype := rateType(d.kind)
	interval, owed := limiterState(d.prober.rateForType(ptype).limiter, d.read)
	if owed > rateRounding {
		d.seen["permit before its slot"]++
	}
	if interval == 0 {
		d.seen["permit of a limiter that was off"]++
	}
	d.prober.reserveSend(ptype, d.read)
	n, err := ticks("the debt", owed)
	d.loop("Booked", d.kind, d.target, n)
	return err
}

// send runs sendProbe, as probeLoop does. It returns the call of transmit, or nil when
// sendProbe returned without one.
func (d *rateDriver) send(target *controller_agent.PingTarget) *sendCall {
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		d.prober.sendProbe(target, 0, nil)
	}()
	select {
	case call := <-d.entered:
		call.returned = returned
		return call
	case <-returned:
		return nil
	}
}

// ---- the configuration

func rateTarget(id int64, ptype controller_agent.PinglistType) *controller_agent.PingTarget {
	return &controller_agent.PingTarget{TargetGid: fmt.Sprintf("fe80::%d", id), TargetQpn: uint32(id), PinglistType: ptype}
}

func rateTargetID(t *controller_agent.PingTarget) int64 { return int64(t.TargetQpn) }

func rateTargets(ids []int64, ptype controller_agent.PinglistType) []*controller_agent.PingTarget {
	var out []*controller_agent.PingTarget
	for _, id := range ids {
		out = append(out, rateTarget(id, ptype))
	}
	return out
}

func (d *rateDriver) updatePinglists(value quintconnect.Value) error {
	lists, err := byKind[[]quintconnect.Value](value)
	if err != nil {
		return err
	}
	d.noteChange("pinglist")
	d.noteCut("pinglist update", 0, 1)
	var targets []*controller_agent.PingTarget
	// The prober has to tell the kinds apart in any order.
	for _, kind := range []string{"Inter", "Mesh"} {
		ids, err := integers(lists[kind])
		if err != nil {
			return err
		}
		targets = append(targets, rateTargets(ids, rateType(kind))...)
	}
	d.prober.UpdateTargets(append(targets, nil)) // a nil target counts for nothing
	return nil
}

func (d *rateDriver) updateFlows(value quintconnect.Value) error {
	var values []quintconnect.Value
	if err := decodeValue(value, &values); err != nil {
		return err
	}
	ids, err := integers(values)
	if err != nil {
		return err
	}
	d.noteCut("flow update", 2)
	d.prober.UpdateServiceTargets(rateTargets(ids, controller_agent.PinglistType_SERVICE_TRACING), nil)
	return nil
}

// noteCut notes which passes an update cuts and keeps.
func (d *rateDriver) noteCut(what string, cut ...int) {
	for i := range d.passes {
		switch {
		case !d.passes[i].active():
		case slices.Contains(cut, i):
			d.seen[what+" cut a pass"]++
		case i == 2:
			d.seen[what+" kept the pass of the flows"]++
		default:
			d.seen[what+" kept a pass of the pinglist"]++
		}
	}
}

func (d *rateDriver) setCaps(value quintconnect.Value) error {
	periods, err := byKind[quintconnect.Value](value)
	if err != nil {
		return err
	}
	var pps [2]float64
	for i, kind := range rateKinds[:2] {
		n, err := periods[kind].AsInt64()
		if err != nil {
			return err
		}
		period := time.Duration(n) * rateTick
		pps[i] = rateOf(period)
		switch {
		case period > rateProbeInterval:
			d.seen["cap below the pass interval"]++
		case period > 0:
			d.seen["cap above the pass interval"]++
		}
	}
	d.prober.SetPerTypeRateLimit(pps[0], pps[1])
	return nil
}

// ---- the watchdog

const (
	rateMemHigh = 1000.0
	rateCPUHigh = 80.0
	rateCores   = 2
)

func (d *rateDriver) watchdogTime() time.Time {
	return time.Unix(0, 0).Add(time.Duration(d.samples) * time.Second)
}

// sample gives the watchdog a reading: one or both resources are over the threshold,
// between the thresholds or clear of both, also exactly at them.
func (d *rateDriver) sample(reading string) error {
	d.seen[fmt.Sprintf("%s at level %d", reading, d.watchdog.levelIdx)]++
	d.samples++
	choice := d.samples % 3
	// In percent of the thresholds.
	mem, cpu := [3]float64{75, 10, 0}[choice], [3]float64{0, 75, 20}[choice]
	switch reading {
	case "Over":
		mem, cpu = [3]float64{100, 10, 150}[choice], [3]float64{0, 100, 80}[choice]
	case "Between":
		mem, cpu = [3]float64{76, 10, 99}[choice], [3]float64{0, 76, 99}[choice]
	}
	d.busy += uint64(math.Round(cpu / 100 * rateCPUHigh / 100 * rateCores * float64(time.Second)))
	d.watchdog.tick(resourceSample{memInUseBytes: uint64(mem / 100 * rateMemHigh), cpuNanos: d.busy, gomaxprocs: rateCores}, d.watchdogTime())
	if got, want := d.watchdog.CurrentMultiplier(), throttleLadder[d.watchdog.levelIdx]; got != want {
		return fmt.Errorf("the watchdog publishes the multiplier %v at level %d", got, d.watchdog.levelIdx)
	}
	return nil
}

// ---- the state

// Observe implements quintconnect.Driver.
func (d *rateDriver) Observe() (map[string]quintconnect.Value, error) {
	var limits, passes []quintconnect.Value
	for i, kind := range rateKinds {
		interval, owed := limiterState(d.prober.rateForType(rateType(kind)).limiter, d.read)
		limit, err := tickRecord(map[string]time.Duration{"interval": interval, "owed": owed})
		if err != nil {
			return nil, fmt.Errorf("limiter of %s: %w", kind, err)
		}
		limits = append(limits, listType(kind), quintconnect.Record(limit))

		ps := &d.passes[i]
		pass, err := tickRecord(map[string]time.Duration{"due": max(0, ps.notBefore.Sub(d.read))})
		if err != nil {
			return nil, fmt.Errorf("pass of %s: %w", kind, err)
		}
		var todo []int64
		for _, target := range ps.targets[ps.next:] {
			todo = append(todo, rateTargetID(target))
		}
		if kind == "Service" {
			slices.Sort(todo) // as in the lists of the model
		}
		pass["todo"], pass["known"] = integerList(todo), quintconnect.Bool(len(ps.targets) > 0)
		passes = append(passes, listType(kind), quintconnect.Record(pass))
	}
	limitMap, err := quintconnect.Map(limits...)
	if err != nil {
		return nil, err
	}
	passMap, err := quintconnect.Map(passes...)
	if err != nil {
		return nil, err
	}
	if d.prober.rateMultiplier != d.other.rateMultiplier {
		return nil, fmt.Errorf("the probers have the multipliers %v and %v", d.prober.rateMultiplier, d.other.rateMultiplier)
	}
	return map[string]quintconnect.Value{
		"limits": limitMap,
		"passes": passMap,
		"loop": quintconnect.Record(map[string]quintconnect.Value{
			"at": listType(d.at), "kind": listType(d.kind), "target": quintconnect.Int64(d.target), "wait": quintconnect.Int64(d.wait),
		}),
		"slow":    quintconnect.Int64(int64(math.Round(1 / d.prober.rateMultiplier))),
		"level":   quintconnect.Int64(int64(d.watchdog.levelIdx)),
		"pending": quintconnect.Bool(len(d.told[0].mult) > 0),
	}, nil
}

func tickRecord(durations map[string]time.Duration) (map[string]quintconnect.Value, error) {
	out := map[string]quintconnect.Value{}
	for name, dur := range durations {
		n, err := ticks(name, dur)
		if err != nil {
			return nil, err
		}
		out[name] = quintconnect.Int64(n)
	}
	return out, nil
}

// ---- values of the model

func decodeValue(value quintconnect.Value, to any) error {
	raw, err := value.MarshalJSON()
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, to)
}

// byKind decodes a map from kinds.
func byKind[T any](value quintconnect.Value) (map[string]T, error) {
	var decoded struct {
		Map [][2]json.RawMessage `json:"#map"`
	}
	if err := decodeValue(value, &decoded); err != nil {
		return nil, err
	}
	out := map[string]T{}
	for _, entry := range decoded.Map {
		var key struct{ Tag string }
		var item T
		if err := errors.Join(json.Unmarshal(entry[0], &key), json.Unmarshal(entry[1], &item)); err != nil {
			return nil, err
		}
		out[key.Tag] = item
	}
	if len(out) != len(rateKinds) && len(out) != len(rateKinds)-1 {
		return nil, fmt.Errorf("not a map from kinds: %v", strings.TrimSpace(value.String()))
	}
	return out, nil
}

func integers(values []quintconnect.Value) ([]int64, error) {
	var out []int64
	for _, value := range values {
		n, err := value.AsInt64()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func integerList(ids []int64) quintconnect.Value {
	var values []quintconnect.Value
	for _, id := range ids {
		values = append(values, quintconnect.Int64(id))
	}
	return quintconnect.List(values...)
}
