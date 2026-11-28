//go:build linux

package pathheal

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestExampleConsumer runs the documented example consumer
// (docs/examples/path_healing_consumer.py) against a real publisher, so the
// example cannot drift from the stream it claims to read. It is skipped
// where python3 is not installed.
func TestExampleConsumer(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "docs", "examples", "path_healing_consumer.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(filepath.Dir(script))); err != nil {
		t.Skip("this source tree has no docs/ directory (a container build context leaves it out)")
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("example consumer: %v", err)
	}
	p, path := startPublisher(t)

	cmd := exec.Command(python, script, "--socket", path, "--count", "2")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the example consumer: %v", err)
	}
	exited := make(chan error, 1)
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		exited <- cmd.Wait()
	}()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	next := func() string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the example consumer exited early; stderr: %s", stderr.String())
			}
			return line
		case <-time.After(30 * time.Second):
			t.Fatalf("timed out waiting for the example consumer; stderr: %s", stderr.String())
		}
		return ""
	}

	if got, want := next(), "hello agent=node-a001 window_ms=10000 degraded_windows=3"; got != want {
		t.Fatalf("hello line = %q, want %q", got, want)
	}
	waitFor(t, "the example consumer to connect", func() bool { return p.Stats().Consumers == 1 })

	steer, err := EncodeAdvisory(goldenSteer())
	if err != nil {
		t.Fatal(err)
	}
	none, err := EncodeAdvisory(goldenNone())
	if err != nil {
		t.Fatal(err)
	}
	// A message type of a later revision in between must be ignored.
	p.Publish([]byte(`{"schema":"rpingmesh.path_healing","version":1,"type":"heartbeat","time_unix_ns":1}` + "\n"))
	p.Publish(steer)
	p.Publish(none)

	wantSteer := "steer seq=7 dst=fe80:0000:0000:0000:0000:0000:0000:0b01 flow_label=74565 udp_sport=58177 alternates=172033/57355,48879/65261"
	if got := next(); got != wantSteer {
		t.Errorf("steer line = %q, want %q", got, wantSteer)
	}
	wantNone := "none seq=8 dst=fe80:0000:0000:0000:0000:0000:0000:0b01 flow_label=74565 udp_sport=58177 reason=no_healthy_alternate"
	if got := next(); got != wantNone {
		t.Errorf("none line = %q, want %q", got, wantNone)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("the example consumer failed: %v; stderr: %s", err, stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Error("the example consumer did not exit after --count advisories")
	}
}
