// Package mbttest holds what the model-based tests share: the committed
// executions of a model, their update, and the sampling of new ones. A model is
// written in Quint (specs/README.md) or in Lean (lean/README.md). Only tests import it.
package mbttest

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	quintconnect "github.com/senna-lang/quint-connect-go"
	"github.com/senna-lang/quint-connect-go/mbt"
)

const (
	quintVersion = "0.35.0" // as in specs/package.json
	defaultSteps = 40
	// maxSampled bounds the executions of one run of Quint, which holds them all in
	// memory: 400 of the pinglist model exhaust the 4 GB that Node.js allows itself.
	maxSampled = 200
)

// Suite is a model whose executions are replayed against the implementation.
type Suite struct {
	Model string // the .qnt or .lean file
	Dir   string // the committed executions, below testdata
	// Observe are the parts of the model's state that are compared.
	Observe []string
	// Instances are the instances of the model that are replayed.
	Instances []Instance
	// Replay calls mbt.Run with opts, and returns how often the executions reached
	// each situation.
	Replay func(t *testing.T, instance Instance, opts mbt.Options) map[string]int
}

// Instance is an instance of the model.
type Instance struct {
	Name string
	// Dir is the subdirectory of its committed executions; "" is Suite.Dir.
	Dir string
	// Situations have to occur: otherwise a pass could mean that nothing
	// interesting happened.
	Situations []string
	// Rare are those that random executions may miss: the committed ones must
	// reach them.
	Rare []string
}

// ForEach runs test as a subtest for every instance.
func (s Suite) ForEach(t *testing.T, test func(*testing.T, Instance)) {
	for _, instance := range s.Instances {
		t.Run(instance.Name, func(t *testing.T) { test(t, instance) })
	}
}

// Committed returns the options that replay the committed executions of instance.
func (s Suite) Committed(t *testing.T, instance Instance) mbt.Options {
	t.Helper()
	return s.files(instance, itfFiles(t, filepath.Join(s.Dir, instance.Dir)))
}

func (s Suite) files(instance Instance, files []string) mbt.Options {
	return mbt.Options{FixtureOnly: true, Fixtures: files, Replay: s.config(instance)}
}

// module is the name of the model, and in Quint of the module that has its state.
func (s Suite) module() string { return filepath.Base(s.Dir) }

func (s Suite) inLean() bool { return filepath.Ext(s.Model) == ".lean" }

func (s Suite) config(instance Instance) quintconnect.Config {
	return quintconnect.Config{StatePath: []string{instance.Name + "::" + s.module() + "::s"}, Observe: s.Observe}
}

// TestTraces replays the committed executions of the model. Together they must
// reach every situation of their instance.
func (s Suite) TestTraces(t *testing.T) {
	if want, err := os.ReadFile(s.digestFile()); err != nil || string(want) != s.digest(t) {
		t.Errorf("the committed executions are not of the current model: run make update-mbt-traces (%v)", err)
	}
	s.ForEach(t, func(t *testing.T, instance Instance) {
		requireSituations(t, instance.Situations, s.Replay(t, instance, s.Committed(t, instance)))
	})
}

// TestModel samples fresh executions of the model and replays them. It needs
// Quint or Lean: `make test-mbt` installs Quint, builds the sampler of the Lean models
// (RPINGMESH_LEAN_SAMPLER) and sets RPINGMESH_MBT_TRACES, the number of executions of
// each instance, and RPINGMESH_MBT_STEPS. QUINT_SEED repeats one run of Quint, of
// at most maxSampled executions, and RPINGMESH_MBT_SEED one of the Lean sampler.
func (s Suite) TestModel(t *testing.T) {
	traces, err := strconv.Atoi(os.Getenv("RPINGMESH_MBT_TRACES"))
	if err != nil || traces <= 0 {
		t.Skip("set RPINGMESH_MBT_TRACES, or run make test-mbt")
	}
	steps, err := strconv.Atoi(os.Getenv("RPINGMESH_MBT_STEPS"))
	if err != nil || steps <= 0 {
		steps = defaultSteps
	}
	s.ForEach(t, func(t *testing.T, instance Instance) {
		t.Parallel()
		var seen map[string]int
		if s.inLean() {
			seen = s.Replay(t, instance, s.files(instance, s.sampleLean(t, instance, traces, steps)))
		} else {
			seen = s.replayQuint(t, instance, traces, steps)
		}
		requireSituations(t, slices.DeleteFunc(slices.Clone(instance.Situations), func(situation string) bool {
			return slices.Contains(instance.Rare, situation)
		}), seen)
	})
}

func (s Suite) replayQuint(t *testing.T, instance Instance, traces, steps int) map[string]int {
	t.Helper()
	seen := map[string]int{}
	for left := traces; left > 0; left -= maxSampled {
		n := min(left, maxSampled)
		for situation, count := range s.Replay(t, instance, mbt.Options{
			Model: s.Model, Main: instance.Name, Step: "sampleStep", QuintVersion: quintVersion,
			MaxSamples: n, Traces: n, MaxSteps: steps, Replay: s.config(instance),
		}) {
			seen[situation] += count
		}
		if os.Getenv("QUINT_SEED") != "" {
			break // the next run would repeat this one
		}
	}
	return seen
}

// sampleLean runs the sampler of the Lean models (lean/exe/Sample.lean) and returns the
// files of the executions.
func (s Suite) sampleLean(t *testing.T, instance Instance, traces, steps int) []string {
	t.Helper()
	seed := os.Getenv("RPINGMESH_MBT_SEED")
	if seed == "" {
		seed = strconv.FormatInt(time.Now().UnixNano()%1_000_000_000, 10)
	}
	t.Logf("RPINGMESH_MBT_SEED=%s repeats these executions", seed)
	sampler := os.Getenv("RPINGMESH_LEAN_SAMPLER")
	if sampler == "" {
		t.Fatal("RPINGMESH_LEAN_SAMPLER is not set: run make test-mbt")
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), sampler, s.module(), instance.Name, strconv.Itoa(traces), strconv.Itoa(steps), seed, dir) //nolint:gosec // G204: a program chosen by the developer
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sampling the Lean model: %v\n%s", err, out)
	}
	return itfFiles(t, dir)
}

// Update writes, for each instance, a small choice of the executions in
// RPINGMESH_MBT_UPDATE/<model>/<instance> that reaches every situation over the committed
// ones. Run `make update-mbt-traces` after a change of the model.
func (s Suite) Update(t *testing.T) {
	dir := os.Getenv("RPINGMESH_MBT_UPDATE")
	if dir == "" {
		t.Skip("run make update-mbt-traces")
	}
	dir = filepath.Join(dir, s.module())
	s.ForEach(t, func(t *testing.T, instance Instance) { s.updateInstance(t, instance, dir) })
	if t.Failed() {
		return
	}
	if err := os.WriteFile(s.digestFile(), []byte(s.digest(t)), 0o644); err != nil { //nolint:gosec // G306: a file of the repository
		t.Fatal(err)
	}
}

func (s Suite) updateInstance(t *testing.T, instance Instance, dir string) {
	t.Helper()
	files := itfFiles(t, filepath.Join(dir, instance.Name))
	if err := os.MkdirAll(filepath.Join(s.Dir, instance.Dir), 0o755); err != nil { //nolint:gosec // G301: a directory of the repository
		t.Fatal(err)
	}
	reached := map[string]map[string]int{}
	for _, file := range files {
		reached[file] = s.Replay(t, instance, s.files(instance, []string{file}))
	}
	var written []string
	for missing := slices.Clone(instance.Situations); len(missing) > 0; {
		// The execution that reaches the most of what is missing.
		reaches := func(file string) int {
			n := 0
			for _, situation := range missing {
				n += min(reached[file][situation], 1)
			}
			return n
		}
		best := slices.MaxFunc(files, func(a, b string) int { return reaches(a) - reaches(b) })
		if reaches(best) == 0 {
			t.Fatalf("no execution reached: %v", missing)
		}
		missing = slices.DeleteFunc(missing, func(situation string) bool { return reached[best][situation] > 0 })
		raw, err := s.trimmed(instance, best)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(s.Dir, instance.Dir, fmt.Sprintf("trace_%d.itf.json", len(written)))
		if err := os.WriteFile(name, raw, 0o644); err != nil { //nolint:gosec // G306: a file of the repository
			t.Fatal(err)
		}
		written = append(written, name)
	}
	for _, file := range itfFiles(t, filepath.Join(s.Dir, instance.Dir)) {
		if !slices.Contains(written, file) {
			t.Errorf("%s is left from an earlier choice: remove it", file)
		}
	}
}

// trimmed returns the execution in file without the parts of the state that no
// test compares, which can be large.
func (s Suite) trimmed(instance Instance, file string) ([]byte, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var trace map[string]json.RawMessage
	var states []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &trace); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(trace["states"], &states); err != nil {
		return nil, err
	}
	path := s.config(instance).StatePath[0]
	for _, state := range states {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(state[path], &fields); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		maps.DeleteFunc(fields, func(name string, _ json.RawMessage) bool { return !slices.Contains(s.Observe, name) })
		if state[path], err = json.Marshal(fields); err != nil {
			return nil, err
		}
	}
	if trace["states"], err = json.Marshal(states); err != nil {
		return nil, err
	}
	return json.Marshal(trace)
}

func (s Suite) digestFile() string { return filepath.Join(s.Dir, "model.sha256") }

// digest identifies the model without its comments and layout.
func (s Suite) digest(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(s.Model)
	if err != nil {
		t.Fatal(err)
	}
	comments := `//[^\n]*`
	if s.inLean() {
		comments = `(?s:/-.*?-/)|--[^\n]*`
	}
	code := regexp.MustCompile(comments).ReplaceAllString(string(raw), "")
	return fmt.Sprintf("%x\n", sha256.Sum256([]byte(strings.Join(strings.Fields(code), " "))))
}

func itfFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.itf.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no execution of the model in %s: %v", dir, err)
	}
	return files
}

func requireSituations(t *testing.T, situations []string, seen map[string]int) {
	t.Helper()
	for _, situation := range situations {
		if seen[situation] == 0 {
			t.Errorf("no execution reached: %s", situation)
		}
		t.Logf("%6d  %s", seen[situation], situation)
	}
}

// Elements returns the elements of a set of the model.
func Elements(set quintconnect.Value) ([]quintconnect.Value, error) {
	raw, err := set.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Set []quintconnect.Value `json:"#set"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("not a set: %s: %w", raw, err)
	}
	return decoded.Set, nil
}
