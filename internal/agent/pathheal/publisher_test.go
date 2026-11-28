//go:build linux

package pathheal

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// socketDir returns a directory fit for the socket: owned by the test's
// user and writable by nobody else.
func socketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func startPublisher(t *testing.T) (*Publisher, string) {
	t.Helper()
	path := filepath.Join(socketDir(t), "path-healing.sock")
	p, err := Listen(path, 0o660, goldenHello())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(p.Close)
	return p, path
}

// testConsumer is a real consumer on the real transport.
type testConsumer struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func dial(t *testing.T, path string) *testConsumer {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return &testConsumer{t: t, conn: conn, r: bufio.NewReaderSize(conn, MaxLineBytes)}
}

// next reads and decodes the next message, failing the test after timeout.
func (c *testConsumer) next(timeout time.Duration) Message {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(timeout))
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read: %v (partial line %q)", err, line)
	}
	msg, err := Decode(line)
	if err != nil {
		c.t.Fatalf("Decode(%q): %v", line, err)
	}
	return msg
}

func (c *testConsumer) hello() {
	c.t.Helper()
	msg := c.next(5 * time.Second)
	if msg.Type != TypeHello || msg.Hello.AgentID != "node-a001" || msg.Hello.Version != Version || msg.Hello.TimeUnixMs == goldenHello().TimeUnixMs {
		c.t.Fatalf("first message = %+v, want a hello with the connection's time", msg.Hello)
	}
}

// advisoryLine returns an encoded advisory with the given sequence number.
func advisoryLine(t testing.TB, seq uint64) []byte {
	t.Helper()
	a := goldenSteer()
	a.Seq = seq
	line, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPublisher_HelloThenAdvisories(t *testing.T) {
	p, path := startPublisher(t)
	c := dial(t, path)
	c.hello()
	waitFor(t, "the consumer to be registered", func() bool { return p.Stats().Consumers == 1 })

	for seq := uint64(1); seq <= 3; seq++ {
		p.Publish(advisoryLine(t, seq))
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if msg := c.next(5 * time.Second); msg.Type != TypeAdvisory || msg.Advisory.Seq != seq {
			t.Fatalf("message %d = %+v", seq, msg)
		}
	}
	waitFor(t, "the deliveries to be counted", func() bool { return p.Stats().Delivered == 3 })
	if st := p.Stats(); st.Dropped != 0 || st.Unconsumed != 0 || st.Connections != 1 {
		t.Errorf("stats = %+v", st)
	}
}

// With nobody connected, publishing costs a counter increment.
func TestPublisher_AbsentConsumer(t *testing.T) {
	p, _ := startPublisher(t)
	line := advisoryLine(t, 1)
	start := time.Now()
	for i := 0; i < 10000; i++ {
		p.Publish(line)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("10000 publishes without a consumer took %v", d)
	}
	if st := p.Stats(); st.Unconsumed != 10000 || st.Delivered != 0 || st.Dropped != 0 {
		t.Errorf("stats = %+v, want 10000 unconsumed", st)
	}
}

// A consumer that never reads must not delay the publisher or the other
// consumers, and is disconnected once a write to it exceeds the deadline.
func TestPublisher_StalledConsumerNeverBlocks(t *testing.T) {
	p, path := startPublisher(t)
	stalled := dial(t, path) // connects and never reads
	reader := dial(t, path)
	reader.hello()
	waitFor(t, "both consumers", func() bool { return p.Stats().Consumers == 2 })

	// Far more than the stalled consumer's queue and socket buffer hold.
	const batches, perBatch = 40, 100
	line := advisoryLine(t, 1)
	var slowest time.Duration
	seq := uint64(0)
	for b := 0; b < batches; b++ {
		for i := 0; i < perBatch; i++ {
			seq++
			l := advisoryLine(t, seq)
			start := time.Now()
			p.Publish(l)
			slowest = max(slowest, time.Since(start))
		}
		// The reading consumer gets every advisory, in order.
		for i := 0; i < perBatch; i++ {
			want := uint64(b*perBatch + i + 1)
			if msg := reader.next(10 * time.Second); msg.Type != TypeAdvisory || msg.Advisory.Seq != want {
				t.Fatalf("reader got %+v, want advisory %d", msg, want)
			}
		}
	}
	if slowest > 500*time.Millisecond {
		t.Errorf("slowest Publish took %v with a stalled consumer connected", slowest)
	}
	if got := len(line) * batches * perBatch; got < 2<<20 {
		t.Fatalf("test published only %d bytes, not enough to fill a socket buffer", got)
	}
	st := p.Stats()
	if st.Dropped == 0 {
		t.Errorf("stats = %+v, want advisories dropped for the stalled consumer", st)
	}
	// The write deadline evicts the stalled consumer; the reader stays.
	waitFor(t, "the stalled consumer to be disconnected", func() bool { return p.Stats().Consumers == 1 })
	p.Publish(advisoryLine(t, seq+1))
	if msg := reader.next(5 * time.Second); msg.Advisory == nil || msg.Advisory.Seq != seq+1 {
		t.Fatalf("reader got %+v after the eviction", msg)
	}
	_ = stalled
}

// A consumer that falls behind and catches up learns how many advisories it
// missed: delivered advisories plus the counts of the notices add up to
// what was published.
func TestPublisher_DroppedNotice(t *testing.T) {
	p, path := startPublisher(t)
	c := dial(t, path)
	c.hello()
	waitFor(t, "the consumer", func() bool { return p.Stats().Consumers == 1 })

	const published = 6000
	for seq := uint64(1); seq <= published; seq++ {
		p.Publish(advisoryLine(t, seq))
	}
	if p.Stats().Dropped == 0 {
		t.Fatal("nothing was dropped: the test did not overrun the consumer")
	}

	var advisories, dropped uint64
	var lastSeq uint64
	for advisories+dropped < published {
		msg := c.next(10 * time.Second)
		switch msg.Type {
		case TypeAdvisory:
			if msg.Advisory.Seq <= lastSeq {
				t.Fatalf("advisory %d after %d: out of order", msg.Advisory.Seq, lastSeq)
			}
			lastSeq = msg.Advisory.Seq
			advisories++
		case TypeDropped:
			dropped += msg.Dropped.Count
		default:
			t.Fatalf("unexpected message %+v", msg)
		}
	}
	if advisories+dropped != published || dropped != p.Stats().Dropped {
		t.Errorf("%d advisories + %d dropped, want %d in total and %d dropped", advisories, dropped, published, p.Stats().Dropped)
	}
	t.Logf("%d delivered, %d reported as dropped", advisories, dropped)
}

func TestPublisher_DisconnectingConsumers(t *testing.T) {
	p, path := startPublisher(t)
	for i := 0; i < 30; i++ {
		c := dial(t, path)
		if i%2 == 0 {
			c.hello()
		}
		c.conn.Close() // some leave before the hello is read
		p.Publish(advisoryLine(t, uint64(i+1)))
	}
	// Accepting is paced, so the last connections may still be queued.
	waitFor(t, "every consumer to be accepted and gone", func() bool {
		st := p.Stats()
		return st.Connections == 30 && st.Consumers == 0
	})
	// The publisher still serves a new consumer.
	c := dial(t, path)
	c.hello()
	waitFor(t, "the new consumer", func() bool { return p.Stats().Consumers == 1 })
	p.Publish(advisoryLine(t, 99))
	if msg := c.next(5 * time.Second); msg.Advisory == nil || msg.Advisory.Seq != 99 {
		t.Fatalf("got %+v", msg)
	}
}

func TestPublisher_SeveralConsumersAndTheBound(t *testing.T) {
	p, path := startPublisher(t)
	var consumers []*testConsumer
	for i := 0; i < MaxConsumers; i++ {
		c := dial(t, path)
		c.hello()
		consumers = append(consumers, c)
	}
	waitFor(t, "every consumer", func() bool { return p.Stats().Consumers == MaxConsumers })

	// One more is closed at once, without a hello.
	extra := dial(t, path)
	extra.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.r.ReadBytes('\n'); !errors.Is(err, io.EOF) {
		t.Fatalf("consumer beyond the bound read %v, want EOF", err)
	}
	waitFor(t, "the rejection to be counted", func() bool { return p.Stats().Rejected == 1 })

	p.Publish(advisoryLine(t, 5))
	for i, c := range consumers {
		if msg := c.next(5 * time.Second); msg.Advisory == nil || msg.Advisory.Seq != 5 {
			t.Fatalf("consumer %d got %+v", i, msg)
		}
	}

	// A slot frees when a consumer leaves.
	consumers[0].conn.Close()
	waitFor(t, "the slot to free", func() bool { return p.Stats().Consumers == MaxConsumers-1 })
	dial(t, path).hello()
}

// The stream is one-way. A consumer that sends anything, a flood included,
// is disconnected; the agent parses no input.
func TestPublisher_ConsumerThatWritesIsDisconnected(t *testing.T) {
	for name, payload := range map[string][]byte{
		"one byte": []byte("x"),
		"flood":    []byte(strings.Repeat("{\"type\":\"steer\"}\n", 1<<16)),
	} {
		t.Run(name, func(t *testing.T) {
			p, path := startPublisher(t)
			c := dial(t, path)
			c.hello()
			go func() { _, _ = c.conn.Write(payload) }()
			c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.r.ReadBytes('\n'); err == nil {
				t.Fatal("the connection stayed open after the consumer wrote to it")
			}
			waitFor(t, "the consumer to be removed", func() bool { return p.Stats().Consumers == 0 })
			p.Publish(advisoryLine(t, 1)) // still works
		})
	}
}

func TestPublisher_CloseDisconnectsAndRemovesTheSocket(t *testing.T) {
	path := filepath.Join(socketDir(t), "s.sock")
	p, err := Listen(path, 0o660, goldenHello())
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, path)
	c.hello()
	p.Close()
	p.Close() // idempotent
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.r.ReadBytes('\n'); !errors.Is(err, io.EOF) {
		t.Errorf("after Close the consumer read %v, want EOF", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket file still exists after Close (err %v)", err)
	}
	p.Publish(advisoryLine(t, 1)) // harmless after Close
}

func TestListen_ModeAndDirectory(t *testing.T) {
	t.Run("mode is applied", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o600, 0o660, 0o666} {
			path := filepath.Join(socketDir(t), "s.sock")
			p, err := Listen(path, mode, goldenHello())
			if err != nil {
				t.Fatalf("mode %04o: %v", mode, err)
			}
			info, err := os.Lstat(path)
			if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != mode {
				t.Errorf("mode %04o: socket has %v (err %v)", mode, info.Mode(), err)
			}
			p.Close()
		}
	})

	t.Run("directory writable by others is refused", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o770, 0o707, 0o1777} {
			dir := t.TempDir()
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			_, err := Listen(filepath.Join(dir, "s.sock"), 0o660, goldenHello())
			if err == nil || !strings.Contains(err.Error(), "must not be writable") {
				t.Errorf("directory mode %04o: Listen error = %v", mode, err)
			}
		}
	})

	t.Run("directory of another user is refused", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to change a directory's owner")
		}
		dir := socketDir(t)
		if err := os.Chown(dir, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		_, err := Listen(filepath.Join(dir, "s.sock"), 0o660, goldenHello())
		if err == nil || !strings.Contains(err.Error(), "belongs to uid") {
			t.Errorf("Listen error = %v", err)
		}
	})

	// docs/path-healing.md, "Access": a directory with the setgid bit gives
	// the socket a group of its own without the agent calling chown.
	t.Run("setgid directory gives the socket its group", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to give a directory another group")
		}
		dir := socketDir(t)
		if err := os.Chown(dir, os.Geteuid(), 23456); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "s.sock")
		p, err := Listen(path, 0o660, goldenHello())
		if err != nil {
			t.Fatalf("Listen in a setgid directory: %v", err)
		}
		defer p.Close()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Gid != 23456 || info.Mode().Perm() != 0o660 {
			t.Errorf("socket has gid %v and mode %v, want gid 23456 and mode 0660", st, info.Mode())
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		if _, err := Listen(filepath.Join(socketDir(t), "missing", "s.sock"), 0o660, goldenHello()); err == nil {
			t.Error("Listen succeeded in a missing directory")
		}
	})

	t.Run("path too long", func(t *testing.T) {
		path := filepath.Join(socketDir(t), strings.Repeat("x", MaxSocketPathLen))
		if _, err := Listen(path, 0o660, goldenHello()); err == nil || !strings.Contains(err.Error(), "at most") {
			t.Errorf("Listen error = %v", err)
		}
	})
}

func TestListen_ExistingPath(t *testing.T) {
	t.Run("stale socket is replaced", func(t *testing.T) {
		path := filepath.Join(socketDir(t), "s.sock")
		old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		old.SetUnlinkOnClose(false) // as after a kill -9
		old.Close()
		p, err := Listen(path, 0o660, goldenHello())
		if err != nil {
			t.Fatalf("Listen over a stale socket: %v", err)
		}
		defer p.Close()
		dial(t, path).hello()
	})

	t.Run("socket in use is refused and left alone", func(t *testing.T) {
		p, path := startPublisher(t)
		if _, err := Listen(path, 0o660, goldenHello()); err == nil || !strings.Contains(err.Error(), "in use") {
			t.Fatalf("second Listen error = %v", err)
		}
		dial(t, path).hello() // the first publisher still serves
		_ = p
	})

	t.Run("regular file is refused and left alone", func(t *testing.T) {
		path := filepath.Join(socketDir(t), "s.sock")
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Listen(path, 0o660, goldenHello()); err == nil || !strings.Contains(err.Error(), "not a socket") {
			t.Fatalf("Listen error = %v", err)
		}
		if b, _ := os.ReadFile(path); string(b) != "keep" {
			t.Errorf("the file was modified: %q", b)
		}
	})

	t.Run("symlink is refused and left alone", func(t *testing.T) {
		dir := socketDir(t)
		target := filepath.Join(dir, "target")
		path := filepath.Join(dir, "s.sock")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := Listen(path, 0o660, goldenHello()); err == nil {
			t.Fatal("Listen followed a symlink")
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a socket was created at the symlink's target (err %v)", err)
		}
	})
}
