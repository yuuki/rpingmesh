package pathheal

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	// MaxConsumers bounds the simultaneous connections. Every consumer
	// costs two goroutines and a queue, so the bound is what keeps a local
	// process from growing the agent by connecting in a loop.
	MaxConsumers = 8

	// ConsumerQueueLen is the number of messages queued per consumer. When
	// the queue is full, new advisories are dropped for that consumer only
	// and counted; it later receives a "dropped" notice.
	ConsumerQueueLen = 256

	// WriteTimeout bounds one write to a consumer. A consumer that does not
	// read for this long while its socket buffer is full is disconnected.
	WriteTimeout = 2 * time.Second

	// acceptPause spaces accepted connections, so a process that connects in
	// a loop costs the agent at most a hundred accepts per second.
	acceptPause = 10 * time.Millisecond

	// MaxSocketPathLen is the longest socket path the kernel accepts
	// (sizeof(sockaddr_un.sun_path) minus the terminating NUL).
	MaxSocketPathLen = 107

	// connLogBurst and connLogPeriod bound the log lines about consumers
	// that connect, leave or are rejected. A process that may open the
	// socket can connect in a loop; without the bound it would write up to
	// two hundred lines per second into the agent's log.
	connLogBurst  = 10
	connLogPeriod = 10 * time.Second
)

// logLimit lets connLogBurst events per connLogPeriod through and counts
// the others.
type logLimit struct {
	mu         sync.Mutex
	start      time.Time
	n          int
	suppressed uint64
}

// allow reports whether an event at now may be logged and, when it may, how
// many events were suppressed since the last one that was.
func (l *logLimit) allow(now time.Time) (bool, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= connLogPeriod {
		l.start, l.n = now, 0
	}
	if l.n >= connLogBurst {
		l.suppressed++
		return false, 0
	}
	l.n++
	suppressed := l.suppressed
	l.suppressed = 0
	return true, suppressed
}

// PublisherStats is a snapshot of the publisher's counters.
type PublisherStats struct {
	// Consumers is the number of connected consumers.
	Consumers int
	// Delivered counts advisories written to a consumer, Dropped the ones
	// not queued because a consumer's queue was full (once per consumer),
	// and Unconsumed the ones published while nobody was connected.
	Delivered  uint64
	Dropped    uint64
	Unconsumed uint64
	// Connections counts accepted consumers and Rejected the connections
	// closed at once because MaxConsumers were connected.
	Connections uint64
	Rejected    uint64
}

// Publisher serves the event stream on a Unix stream socket. The stream is
// one-way: the agent writes newline-delimited JSON and reads nothing, and a
// consumer that sends a byte is disconnected.
//
// Publish only places the message on each consumer's bounded queue, so the
// engine goroutine that calls it never waits for a consumer. One goroutine
// per consumer writes with a deadline.
type Publisher struct {
	path   string
	hello  Hello
	ln     net.Listener
	logger zerolog.Logger
	// connLogs limits the lines about connections (see connEvent).
	connLogs logLimit

	mu        sync.Mutex
	consumers map[*consumer]struct{}
	closed    bool
	wg        sync.WaitGroup

	delivered   atomic.Uint64
	dropped     atomic.Uint64
	unconsumed  atomic.Uint64
	connections atomic.Uint64
	rejected    atomic.Uint64
}

type consumer struct {
	conn  net.Conn
	queue chan []byte
	// dropped counts the advisories this consumer missed since its last
	// notice.
	dropped   atomic.Uint64
	done      chan struct{}
	closeOnce sync.Once
}

func (c *consumer) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		c.conn.Close()
	})
}

// send writes one line under the write deadline.
func (c *consumer) send(line []byte) error {
	if err := c.conn.SetWriteDeadline(time.Now().Add(WriteTimeout)); err != nil {
		return err
	}
	_, err := c.conn.Write(line)
	return err
}

// Listen creates the socket at path with the given permission bits and
// starts accepting consumers. hello is sent to every consumer first; its
// envelope and time are filled in per connection.
//
// The socket's directory must exist, belong to the agent's user or root and
// be writable by nobody else: whoever can write it can put a socket of its
// own at path and feed consumers forged advisories. A socket file left by a
// previous run is removed; a path that is in use, or is not a socket, is an
// error.
func Listen(path string, mode os.FileMode, hello Hello) (*Publisher, error) {
	if len(path) > MaxSocketPathLen {
		return nil, fmt.Errorf("socket path is %d bytes, the kernel accepts at most %d", len(path), MaxSocketPathLen)
	}
	ln, err := listenUnix(path, mode)
	if err != nil {
		return nil, err
	}
	p := &Publisher{
		path:      path,
		hello:     hello,
		ln:        ln,
		logger:    log.With().Str("component", "path_healing").Logger(),
		consumers: make(map[*consumer]struct{}),
	}
	p.wg.Add(1)
	go p.accept()
	return p, nil
}

// accept admits consumers until the listener is closed.
func (p *Publisher) accept() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			p.connEvent(zerolog.WarnLevel).Err(err).Msg("Accepting a path healing consumer failed")
			time.Sleep(acceptPause)
			continue
		}
		p.admit(conn)
		time.Sleep(acceptPause)
	}
}

// connEvent starts a log line about a consumer connection, or returns nil
// when such lines were written connLogBurst times within connLogPeriod (a
// nil event ignores what is added to it). The next line that is written
// says how many were left out. The counters of Stats count every
// connection.
func (p *Publisher) connEvent(level zerolog.Level) *zerolog.Event {
	ok, suppressed := p.connLogs.allow(time.Now())
	if !ok {
		return nil
	}
	ev := p.logger.WithLevel(level)
	if suppressed > 0 {
		ev = ev.Uint64("suppressed_lines", suppressed)
	}
	return ev
}

// admit registers conn as a consumer, or closes it when the publisher is
// closing or full.
func (p *Publisher) admit(conn net.Conn) {
	p.mu.Lock()
	if p.closed || len(p.consumers) >= MaxConsumers {
		full := !p.closed
		p.mu.Unlock()
		conn.Close()
		if full {
			p.rejected.Add(1)
			p.connEvent(zerolog.WarnLevel).Int("max_consumers", MaxConsumers).Msg("Path healing consumer rejected: too many connections")
		}
		return
	}
	c := &consumer{conn: conn, queue: make(chan []byte, ConsumerQueueLen), done: make(chan struct{})}
	p.consumers[c] = struct{}{}
	n := len(p.consumers)
	p.wg.Add(2)
	p.mu.Unlock()

	p.connections.Add(1)
	if ev := p.connEvent(zerolog.InfoLevel); ev != nil {
		ev = ev.Int("consumers", n)
		if pid, uid, gid, ok := peerCred(conn); ok {
			ev = ev.Int32("peer_pid", pid).Uint32("peer_uid", uid).Uint32("peer_gid", gid)
		}
		ev.Msg("Path healing consumer connected")
	}

	go p.write(c)
	go p.read(c)
}

// read waits for the consumer to go away. The stream is one-way, so the
// first byte a consumer sends ends the connection as well: the agent never
// parses input from the socket.
func (p *Publisher) read(c *consumer) {
	defer p.wg.Done()
	var buf [1]byte
	_, _ = c.conn.Read(buf[:])
	c.close()
}

// write sends the hello and then the queued messages until the consumer is
// closed or a write fails or exceeds its deadline. A failed write may leave
// a partial line, so the connection is closed after it.
func (p *Publisher) write(c *consumer) {
	defer p.wg.Done()
	defer p.remove(c)

	hello := p.hello
	hello.TimeUnixMs = time.Now().UnixMilli()
	line, err := EncodeHello(hello)
	if err != nil || c.send(line) != nil {
		return
	}
	for {
		select {
		case <-c.done:
			return
		case line := <-c.queue:
			// The notice goes out before the next message. An advisory is
			// dropped for a consumer only while its queue is full, so a
			// message always follows a drop and no notice is left unsent.
			if !p.notifyDropped(c) || c.send(line) != nil {
				return
			}
			p.delivered.Add(1)
		}
	}
}

// notifyDropped tells c how many advisories it missed, if any, and reports
// whether the connection is still usable.
func (p *Publisher) notifyDropped(c *consumer) bool {
	n := c.dropped.Swap(0)
	if n == 0 {
		return true
	}
	line, err := EncodeDropped(Dropped{TimeUnixMs: time.Now().UnixMilli(), Count: n})
	return err == nil && c.send(line) == nil
}

func (p *Publisher) remove(c *consumer) {
	c.close()
	p.mu.Lock()
	delete(p.consumers, c)
	n := len(p.consumers)
	p.mu.Unlock()
	p.connEvent(zerolog.InfoLevel).Int("consumers", n).Msg("Path healing consumer disconnected")
}

// Publish queues one encoded message for every connected consumer. It never
// blocks: a consumer whose queue is full misses the message, which is
// counted, and every other consumer still gets it. The mutex it takes is
// never held across I/O.
func (p *Publisher) Publish(line []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.consumers) == 0 {
		p.unconsumed.Add(1)
		return
	}
	for c := range p.consumers {
		select {
		case c.queue <- line:
		default:
			c.dropped.Add(1)
			p.dropped.Add(1)
		}
	}
}

// Stats returns the publisher's counters.
func (p *Publisher) Stats() PublisherStats {
	p.mu.Lock()
	n := len(p.consumers)
	p.mu.Unlock()
	return PublisherStats{
		Consumers:   n,
		Delivered:   p.delivered.Load(),
		Dropped:     p.dropped.Load(),
		Unconsumed:  p.unconsumed.Load(),
		Connections: p.connections.Load(),
		Rejected:    p.rejected.Load(),
	}
}

// Close stops accepting, disconnects every consumer, waits for the
// publisher's goroutines and removes the socket file. Safe to call more
// than once.
func (p *Publisher) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	consumers := make([]*consumer, 0, len(p.consumers))
	for c := range p.consumers {
		consumers = append(consumers, c)
	}
	p.mu.Unlock()

	p.ln.Close()
	for _, c := range consumers {
		c.close()
	}
	p.wg.Wait()
	if err := os.Remove(p.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		p.logger.Warn().Err(err).Msg("Removing the path healing socket failed")
	}
}
