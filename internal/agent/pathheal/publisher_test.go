//go:build linux

package pathheal

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rs/zerolog"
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
			if age := time.Since(time.UnixMilli(msg.Dropped.TimeUnixMs)); age < 0 || age > time.Minute {
				t.Fatalf("dropped notice with time %d, %v ago", msg.Dropped.TimeUnixMs, age)
			}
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
		// The sticky bit, which excuses a directory above, does not excuse
		// the directory of the socket itself.
		for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o777 | os.ModeSticky} {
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

// The directories above the socket's directory count as well: whoever can
// write one of them can swap the directory below it for one of its own.
func TestListen_DirectoriesAbove(t *testing.T) {
	// tree returns base/mid/sock, with mid in the given mode and sock fit
	// for the socket.
	tree := func(t *testing.T, midMode os.FileMode) (base, mid, sock string) {
		t.Helper()
		base = socketDir(t)
		mid = filepath.Join(base, "mid")
		sock = filepath.Join(mid, "sock")
		if err := os.MkdirAll(sock, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(mid, midMode); err != nil {
			t.Fatal(err)
		}
		return base, mid, sock
	}
	listen := func(dir string) error {
		p, err := Listen(filepath.Join(dir, "s.sock"), 0o660, goldenHello())
		if err == nil {
			p.Close()
		}
		return err
	}

	for _, mode := range []os.FileMode{0o777, 0o775, 0o757} {
		_, _, sock := tree(t, mode)
		if err := listen(sock); err == nil || !strings.Contains(err.Error(), "a directory above it") {
			t.Errorf("directory above with mode %04o: Listen error = %v", mode, err)
		}
	}
	// With the sticky bit, as /tmp has it, others cannot rename what they do
	// not own.
	for _, mode := range []os.FileMode{0o755, 0o700, 0o777 | os.ModeSticky} {
		_, _, sock := tree(t, mode)
		if err := listen(sock); err != nil {
			t.Errorf("directory above with mode %v: Listen error = %v", mode, err)
		}
	}

	t.Run("through a symbolic link", func(t *testing.T) {
		base, _, sock := tree(t, 0o755)
		link := filepath.Join(base, "link")
		if err := os.Symlink(sock, link); err != nil {
			t.Fatal(err)
		}
		if err := listen(link); err != nil {
			t.Errorf("Listen through a symbolic link to a fit directory: %v", err)
		}
	})

	t.Run("symbolic link into a tree others can write", func(t *testing.T) {
		base, _, sock := tree(t, 0o777)
		link := filepath.Join(base, "link")
		if err := os.Symlink(sock, link); err != nil {
			t.Fatal(err)
		}
		if err := listen(link); err == nil || !strings.Contains(err.Error(), "a directory above it") {
			t.Errorf("Listen error = %v", err)
		}
	})

	t.Run("directory above of another user", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to change a directory's owner")
		}
		_, mid, sock := tree(t, 0o755)
		if err := os.Chown(mid, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if err := listen(sock); err == nil || !strings.Contains(err.Error(), "belongs to uid 12345") {
			t.Errorf("Listen error = %v", err)
		}
	})

	t.Run("symbolic link of another user", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to change a link's owner")
		}
		base, _, sock := tree(t, 0o755)
		link := filepath.Join(base, "link")
		if err := os.Symlink(sock, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(link, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if err := listen(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("Listen error = %v", err)
		}
	})
}

// A symbolic link at the socket path is never followed, also when it points
// to a socket nobody listens on, which Listen would remove at the path
// itself.
func TestListen_SymlinkToStaleSocket(t *testing.T) {
	dir := socketDir(t)
	target := filepath.Join(dir, "old.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: target, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	old.Close()
	path := filepath.Join(dir, "s.sock")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	p, err := Listen(path, 0o660, goldenHello())
	if err == nil {
		p.Close()
		t.Fatal("Listen replaced a symbolic link")
	}
	if !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("Listen error = %v", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symbolic link is gone (%v, err %v)", info, err)
	}
	if _, err := os.Lstat(target); err != nil {
		t.Errorf("the link's target was removed: %v", err)
	}
}

// dialPatiently connects to the socket and tries again while the kernel's
// queue of connections waiting to be accepted is full: a non-blocking
// connect, which is what Go makes, then fails with EAGAIN.
func dialPatiently(t *testing.T, path string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := net.DialTimeout("unix", path, 10*time.Second)
		if err == nil {
			return c
		}
		if !errors.Is(err, syscall.EAGAIN) || time.Now().After(deadline) {
			t.Fatalf("dial: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Accepted connections are spaced, so a process that connects in a loop
// costs the agent at most a hundred accepts per second.
func TestPublisher_AcceptsAreSpaced(t *testing.T) {
	p, path := startPublisher(t)
	const n = 30
	start := time.Now()
	conns := make([]net.Conn, 0, n)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < n; i++ {
		conns = append(conns, dialPatiently(t, path))
	}
	waitFor(t, "every connection to be accepted", func() bool {
		st := p.Stats()
		return st.Connections+st.Rejected == n
	})
	if elapsed, least := time.Since(start), (n-1)*acceptPause*8/10; elapsed < least {
		t.Errorf("%d connections were accepted within %v, want at least %v", n, elapsed, least)
	}
	if st := p.Stats(); st.Connections != MaxConsumers || st.Rejected != n-MaxConsumers {
		t.Errorf("%d consumers admitted and %d rejected, want %d and %d", st.Connections, st.Rejected, MaxConsumers, n-MaxConsumers)
	}
}

func TestLogLimit(t *testing.T) {
	var l logLimit
	start := time.Unix(1_700_000_000, 0)
	for i := 0; i < connLogBurst; i++ {
		if ok, suppressed := l.allow(start.Add(time.Duration(i) * time.Millisecond)); !ok || suppressed != 0 {
			t.Fatalf("event %d: allowed %v, suppressed %d; want allowed", i, ok, suppressed)
		}
	}
	for i := 0; i < 25; i++ {
		if ok, _ := l.allow(start.Add(time.Second)); ok {
			t.Fatalf("event %d beyond the burst was allowed", i)
		}
	}
	if ok, _ := l.allow(start.Add(connLogPeriod - time.Millisecond)); ok {
		t.Fatal("an event just before the end of the period was allowed")
	}
	// The first event of the next period goes through and reports the
	// events that were left out.
	if ok, suppressed := l.allow(start.Add(connLogPeriod)); !ok || suppressed != 26 {
		t.Fatalf("first event of the next period: allowed %v, suppressed %d; want allowed and 26", ok, suppressed)
	}
	if ok, suppressed := l.allow(start.Add(connLogPeriod + time.Millisecond)); !ok || suppressed != 0 {
		t.Fatalf("second event of the next period: allowed %v, suppressed %d", ok, suppressed)
	}
}

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) lines() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Count(w.b.Bytes(), []byte("\n"))
}

// A process that connects in a loop does not fill the agent's log: the
// lines about connections are limited, the counters are not.
func TestPublisher_ConnectLoopDoesNotFloodTheLog(t *testing.T) {
	out := captureLog(t)

	p, path := startPublisher(t)
	const n = 60
	for i := 0; i < n; i++ {
		dialPatiently(t, path).Close()
	}
	waitFor(t, "every connection to be counted", func() bool {
		st := p.Stats()
		return st.Connections+st.Rejected == n && st.Consumers == 0
	})
	// Each connection logs "connected" and "disconnected": 120 lines
	// without the limit. The loop may cross from one period into the next.
	if got := out.lines(); got == 0 || got > 2*connLogBurst {
		t.Errorf("%d connections wrote %d log lines, want 1 to %d", n, got, 2*connLogBurst)
	}
}

// The bounds of the transport are part of what docs/path-healing.md tells
// the authors of consumers.
func TestPublisherDocumentedBounds(t *testing.T) {
	if MaxConsumers != 8 || ConsumerQueueLen != 256 || WriteTimeout != 2*time.Second || acceptPause != 10*time.Millisecond || listenBacklog != 16 {
		t.Errorf("bounds: %d consumers, a queue of %d, a write deadline of %v, accepts %v apart, a backlog of %d; the document says 8, 256, 2s, 10ms (100 per second) and 16",
			MaxConsumers, ConsumerQueueLen, WriteTimeout, acceptPause, listenBacklog)
	}
	if connLogBurst != 10 || connLogPeriod != 10*time.Second {
		t.Errorf("connection log: %d lines per %v; the document says 10 lines per 10 seconds", connLogBurst, connLogPeriod)
	}
}

// A connection that is accepted while the publisher closes is closed at
// once and gets no goroutine: Close has already collected the consumers it
// waits for.
func TestPublisher_NoConsumerIsAdmittedAfterClose(t *testing.T) {
	p, _ := startPublisher(t)
	p.Close()
	ours, theirs := net.Pipe()
	defer theirs.Close()
	p.admit(ours)
	theirs.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := theirs.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("a connection admitted after Close read %v, want it closed", err)
	}
	if st := p.Stats(); st.Consumers != 0 || st.Connections != 0 || st.Rejected != 0 {
		t.Errorf("stats after Close: %+v; want no consumer, and the connection neither counted nor counted as rejected", st)
	}
}

// A path below something that is not a directory is refused by the check
// of the socket's directory, with a message that says so.
func TestListen_ParentIsNotADirectory(t *testing.T) {
	file := filepath.Join(socketDir(t), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Listen(filepath.Join(file, "s.sock"), 0o660, goldenHello())
	if err == nil || !strings.Contains(err.Error(), "socket directory") || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("Listen error = %v; want the socket directory refused as not a directory", err)
	}
}

// A socket file is removed as stale only when a connection attempt was
// refused, which says that nobody listens. Any other outcome leaves it
// alone: here the socket is alive and its queue of waiting connections is
// full, so the attempt fails with EAGAIN.
func TestListen_BusySocketIsNotTakenForStale(t *testing.T) {
	path := filepath.Join(socketDir(t), "s.sock")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	// Nobody accepts: connect until the queue is full.
	var waiting []net.Conn
	defer func() {
		for _, c := range waiting {
			c.Close()
		}
	}()
	full := false
	for i := 0; i < 64 && !full; i++ {
		c, err := net.DialTimeout("unix", path, time.Second)
		switch {
		case err == nil:
			waiting = append(waiting, c)
		case errors.Is(err, syscall.EAGAIN):
			full = true
		default:
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if !full {
		t.Skip("the kernel queued 64 connections on a socket with backlog 0")
	}
	p, err := Listen(path, 0o660, goldenHello())
	if err == nil {
		p.Close()
		t.Fatal("Listen took a live socket for a stale one and replaced it")
	}
	if !strings.Contains(err.Error(), "cannot be checked") {
		t.Errorf("Listen error = %v", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Errorf("the live socket's file is gone (%v, err %v)", info, err)
	}
}

// The line that follows left-out lines says how many there were.
func TestPublisher_ReportsLeftOutLogLines(t *testing.T) {
	out := captureLog(t)
	p, _ := startPublisher(t)
	// The limit was reached a period ago, with 26 lines left out.
	p.connLogs = logLimit{start: time.Now().Add(-2 * connLogPeriod), n: connLogBurst, suppressed: 26}
	p.connEvent(zerolog.InfoLevel).Msg("first line of a new period")
	p.connEvent(zerolog.InfoLevel).Msg("second line")
	if out.count(`"suppressed_lines":26`) != 1 || out.count("suppressed_lines") != 1 {
		t.Errorf("log: %s; want the first line to report 26 left-out lines, once", out.b.String())
	}
}

// When a step after bind(2) fails, the socket file that bind created is
// removed: a file nobody listens on would only be taken for the socket of a
// dead agent at the next start. A datagram socket binds and cannot listen.
func TestListen_FailureAfterBindLeavesNoFile(t *testing.T) {
	path := filepath.Join(socketDir(t), "s.sock")
	ln, err := listenSocket(path, 0o660, syscall.SOCK_DGRAM)
	if err == nil {
		ln.Close()
		t.Fatal("a datagram socket listened")
	}
	if !strings.Contains(err.Error(), "listen on") {
		t.Errorf("error = %v; want the failure of listen", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket file is still there after the failure (err %v)", err)
	}
	// The path is free for a real listener.
	p, err := Listen(path, 0o660, goldenHello())
	if err != nil {
		t.Fatalf("Listen after the failure: %v", err)
	}
	p.Close()
}
