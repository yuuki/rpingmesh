// Package rnicstat reads the hardware congestion counters of an RNIC and
// turns them into increments per aggregation window, for the controller's
// congestion analyzer.
//
// The analyzer works with five logical counters (Counter). Where each is
// read from depends on the driver, so every logical counter has a list of
// sources (Source): files of the RDMA device's hw_counters directory in
// sysfs, and ethtool statistics of the RNIC's netdev. DefaultSources holds
// the names of the mlx5 driver.
//
// Two rules run through the package:
//
//   - A counter that could not be read is unknown, never zero. Read reports
//     why (Reason), and the Sampler passes it on.
//   - An increment is reported only between two readings of the same
//     sources, taken one window apart, in which no source went backwards.
//     It is then a lower bound of the events in the window, so a reset, a
//     wrap or a restart can hide events but cannot invent them.
//
// The package is pure Go and needs no RNIC: the sysfs root and the ethtool
// reader are parameters.
package rnicstat

import (
	"fmt"
	"sort"
	"strings"
)

// Counter is one of the logical counters the congestion analyzer uses.
type Counter uint8

const (
	// TxPause counts the pause frames (PFC or global) the RNIC sent. An RNIC
	// sends them when its receive buffer fills.
	TxPause Counter = iota
	// RxPause counts the pause frames the RNIC received from its switch.
	RxPause
	// NpCnpSent counts the congestion notification packets the RNIC sent as
	// the receiver of ECN-marked packets (notification point).
	NpCnpSent
	// RpCnpHandled counts the congestion notification packets the RNIC
	// handled as a sender (reaction point).
	RpCnpHandled
	// OutOfBuffer counts the packets dropped because a queue pair had no
	// receive buffer posted.
	OutOfBuffer

	// NumCounters is the number of logical counters.
	NumCounters
)

// counterNames are the configuration keys of the logical counters.
var counterNames = [NumCounters]string{
	TxPause:      "tx_pause",
	RxPause:      "rx_pause",
	NpCnpSent:    "np_cnp_sent",
	RpCnpHandled: "rp_cnp_handled",
	OutOfBuffer:  "out_of_buffer",
}

// String returns the counter's configuration key.
func (c Counter) String() string {
	if c < NumCounters {
		return counterNames[c]
	}
	return fmt.Sprintf("counter(%d)", uint8(c))
}

// ParseCounter returns the logical counter with the configuration key name.
func ParseCounter(name string) (Counter, bool) {
	for c, n := range counterNames {
		if n == name {
			return Counter(c), true
		}
	}
	return 0, false
}

// CounterNames returns the configuration keys of all logical counters.
func CounterNames() []string {
	return append([]string(nil), counterNames[:]...)
}

// SourceKind says where a source is read from.
type SourceKind uint8

const (
	// SourceHW is a file under
	// /sys/class/infiniband/<device>/ports/<port>/hw_counters/.
	SourceHW SourceKind = iota + 1
	// SourceEthtool is an ethtool statistic of the RNIC's netdev (what
	// `ethtool -S <netdev>` prints).
	SourceEthtool
)

// Prefixes of a source in the configuration.
const (
	prefixHW      = "hw:"
	prefixEthtool = "ethtool:"
)

// Bounds of a source name and of the sources of one counter.
const (
	// maxEthtoolNameLen is the longest ethtool statistic name: the kernel
	// stores names in ETH_GSTRING_LEN (32) bytes with a terminating NUL.
	maxEthtoolNameLen = 31
	// maxHWNameLen is the longest file name accepted for a hw_counters
	// file.
	maxHWNameLen = 64
	// MaxSourcesPerCounter bounds the sources of one logical counter.
	MaxSourcesPerCounter = 32
)

// Source names one place a logical counter is read from.
type Source struct {
	Kind SourceKind
	Name string
}

// String returns the source as it is written in the configuration.
func (s Source) String() string {
	switch s.Kind {
	case SourceHW:
		return prefixHW + s.Name
	case SourceEthtool:
		return prefixEthtool + s.Name
	default:
		return "invalid:" + s.Name
	}
}

// ParseSource parses "hw:<file>" or "ethtool:<statistic>". The name is used
// as a file name or compared with the names a driver reports, so it must be
// printable ASCII without a slash.
func ParseSource(spec string) (Source, error) {
	var src Source
	var limit int
	switch {
	case strings.HasPrefix(spec, prefixHW):
		src = Source{Kind: SourceHW, Name: spec[len(prefixHW):]}
		limit = maxHWNameLen
	case strings.HasPrefix(spec, prefixEthtool):
		src = Source{Kind: SourceEthtool, Name: spec[len(prefixEthtool):]}
		limit = maxEthtoolNameLen
	default:
		return Source{}, fmt.Errorf("source %q must start with %q or %q", spec, prefixHW, prefixEthtool)
	}
	if err := checkName(src.Name, limit); err != nil {
		return Source{}, fmt.Errorf("source %q: %w", spec, err)
	}
	return src, nil
}

// checkName checks a counter file name or statistic name.
func checkName(name string, limit int) error {
	switch {
	case name == "":
		return fmt.Errorf("the name is empty")
	case len(name) > limit:
		return fmt.Errorf("the name is longer than %d bytes", limit)
	case name == "." || name == "..":
		return fmt.Errorf("the name is not a counter name")
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c <= ' ' || c > '~' || c == '/' {
			return fmt.Errorf("the name must be printable ASCII without spaces or slashes")
		}
	}
	return nil
}

// Sources lists, per logical counter, where it is read from. The value of a
// logical counter is the sum of its sources that exist on the RNIC; it is
// unknown when none exists or when one that exists cannot be read. A counter
// without sources is never read.
type Sources [NumCounters][]Source

// DefaultSources returns the sources of the mlx5 driver.
//
// The pause counters are the ethtool statistics tx_prio<p>_pause and
// rx_prio<p>_pause of every priority, and tx_global_pause and
// rx_global_pause. mlx5 exposes a priority's statistics only while PFC is
// enabled for it, and the global ones only while global pause is enabled, so
// the sum of those that exist is the number of pause frames whatever the
// lossless priority is. The three RoCE counters are files of the RDMA
// device's hw_counters directory.
func DefaultSources() Sources {
	var s Sources
	for prio := 0; prio < 8; prio++ {
		s[TxPause] = append(s[TxPause], Source{SourceEthtool, fmt.Sprintf("tx_prio%d_pause", prio)})
		s[RxPause] = append(s[RxPause], Source{SourceEthtool, fmt.Sprintf("rx_prio%d_pause", prio)})
	}
	s[TxPause] = append(s[TxPause], Source{SourceEthtool, "tx_global_pause"})
	s[RxPause] = append(s[RxPause], Source{SourceEthtool, "rx_global_pause"})
	s[NpCnpSent] = []Source{{SourceHW, "np_cnp_sent"}}
	s[RpCnpHandled] = []Source{{SourceHW, "rp_cnp_handled"}}
	s[OutOfBuffer] = []Source{{SourceHW, "out_of_buffer"}}
	return s
}

// ParseSources builds the sources from the configuration: a map from the key
// of a logical counter to its sources. A counter that the map does not name
// keeps its default; a counter with an empty list is never read.
func ParseSources(cfg map[string][]string) (Sources, error) {
	out := DefaultSources()
	keys := make([]string, 0, len(cfg))
	for key := range cfg {
		keys = append(keys, key)
	}
	sort.Strings(keys) // so that the first error does not depend on map order
	for _, key := range keys {
		counter, ok := ParseCounter(strings.ToLower(strings.TrimSpace(key)))
		if !ok {
			return Sources{}, fmt.Errorf("unknown counter %q (the counters are %s)", key, strings.Join(counterNames[:], ", "))
		}
		specs := cfg[key]
		if len(specs) > MaxSourcesPerCounter {
			return Sources{}, fmt.Errorf("%s has %d sources, at most %d are allowed", counter, len(specs), MaxSourcesPerCounter)
		}
		sources := make([]Source, 0, len(specs))
		seen := make(map[Source]struct{}, len(specs))
		for _, spec := range specs {
			src, err := ParseSource(strings.TrimSpace(spec))
			if err != nil {
				return Sources{}, fmt.Errorf("%s: %w", counter, err)
			}
			if _, dup := seen[src]; dup {
				// Counting a source twice would double the counter.
				return Sources{}, fmt.Errorf("%s lists %s twice", counter, src)
			}
			seen[src] = struct{}{}
			sources = append(sources, src)
		}
		out[counter] = sources
	}
	return out, nil
}

// Config returns the sources in the form of the configuration.
func (s Sources) Config() map[string][]string {
	out := make(map[string][]string, NumCounters)
	for c := Counter(0); c < NumCounters; c++ {
		specs := make([]string, 0, len(s[c]))
		for _, src := range s[c] {
			specs = append(specs, src.String())
		}
		out[c.String()] = specs
	}
	return out
}

// ethtoolNames returns the distinct ethtool statistic names of all counters.
func (s Sources) ethtoolNames() []string {
	seen := make(map[string]struct{})
	var names []string
	for c := range s {
		for _, src := range s[c] {
			if src.Kind != SourceEthtool {
				continue
			}
			if _, ok := seen[src.Name]; !ok {
				seen[src.Name] = struct{}{}
				names = append(names, src.Name)
			}
		}
	}
	return names
}
