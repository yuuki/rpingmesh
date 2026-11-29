package rnicstat

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultSysfsRoot is where the RDMA devices are found in sysfs.
const DefaultSysfsRoot = "/sys"

// Reason says why a counter is unknown. The empty Reason means that it is
// known.
type Reason string

const (
	// ReasonNone: the counter is known.
	ReasonNone Reason = ""
	// ReasonDisabled: the counter has no sources configured.
	ReasonDisabled Reason = "disabled"
	// ReasonNoSource: none of the counter's sources exists on this RNIC (a
	// driver without that counter, soft-RoCE, PFC not enabled).
	ReasonNoSource Reason = "no_source"
	// ReasonNoNetdev: the counter has ethtool sources and the RNIC's netdev
	// is not known (a bonded RNIC, a virtual device).
	ReasonNoNetdev Reason = "no_netdev"
	// ReasonUnsupported: the netdev has no ethtool statistics, or this
	// platform cannot read them.
	ReasonUnsupported Reason = "unsupported"
	// ReasonPermission: the kernel refused the read.
	ReasonPermission Reason = "permission"
	// ReasonReadError: a source exists and could not be read or parsed.
	ReasonReadError Reason = "read_error"
	// ReasonAmbiguous: the driver reports a statistic name more than once,
	// so the name does not say which value is meant.
	ReasonAmbiguous Reason = "ambiguous"

	// The reasons below are set by the Sampler.

	// ReasonNoBaseline: there is no reading from the start of the window:
	// the first window after the agent started, or after a reading that was
	// missed or late.
	ReasonNoBaseline Reason = "no_baseline"
	// ReasonReset: a source went backwards (the counter was reset or
	// wrapped).
	ReasonReset Reason = "reset"
	// ReasonSourceChanged: the set of sources that exist, or the netdev
	// they are read from, is not that of the previous reading.
	ReasonSourceChanged Reason = "source_changed"
)

// Device identifies the RNIC whose counters are read.
type Device struct {
	// RDMADevice is the RDMA device name, e.g. "mlx5_0".
	RDMADevice string
	// Port is the RDMA port the agent probes on.
	Port uint8
	// Netdev is the netdev behind the port, "" when it is not known.
	Netdev string
}

// Value is one logical counter of a Reading.
type Value struct {
	// Why is ReasonNone when the counter is known.
	Why Reason
	// parts holds the raw value of each source that exists, in the order of
	// the configured sources, and origin says which sources those are and
	// where they were read. Two readings can be subtracted only when their
	// origins are equal.
	parts  []uint64
	origin string
}

// Known reports whether the counter could be read.
func (v Value) Known() bool { return v.Why == ReasonNone }

// Raw returns the sum of the counter's sources, saturating, and whether the
// counter is known. It is the running total since the driver started
// counting, not an increment.
func (v Value) Raw() (uint64, bool) {
	if !v.Known() {
		return 0, false
	}
	var sum uint64
	for _, p := range v.parts {
		sum = saturatingAdd(sum, p)
	}
	return sum, true
}

// Reading holds the logical counters of one RNIC at one moment.
type Reading [NumCounters]Value

// EthtoolStats is what an EthtoolReader returns for one netdev.
type EthtoolStats struct {
	// Ifindex is the interface index of the netdev. It changes when the
	// netdev is registered again under the same name.
	Ifindex int
	// Values holds the wanted statistics that the driver reports exactly
	// once.
	Values map[string]uint64
	// Ambiguous holds the wanted names that the driver reports more than
	// once.
	Ambiguous map[string]struct{}
}

// EthtoolReader reads ethtool statistics (what `ethtool -S` prints).
type EthtoolReader interface {
	// Stats returns, of the statistics named in want, those the netdev has.
	// A name the driver does not report is in neither map of the result.
	Stats(netdev string, want []string) (EthtoolStats, error)
}

// ErrEthtoolUnsupported is returned by an EthtoolReader when the netdev has
// no ethtool statistics or the platform cannot read them.
var ErrEthtoolUnsupported = errors.New("ethtool statistics are not supported")

// Reader reads the logical counters of RNICs.
type Reader struct {
	// SysfsRoot is the root of sysfs (DefaultSysfsRoot when empty).
	SysfsRoot string
	// Ethtool reads the ethtool sources. With nil they are unknown
	// (ReasonUnsupported).
	Ethtool EthtoolReader
	// Sources says where each logical counter is read from.
	Sources Sources
}

// NewReader returns a Reader for the given sources that reads the real
// sysfs and, where the platform allows, the real ethtool statistics.
func NewReader(sources Sources) *Reader {
	return &Reader{SysfsRoot: DefaultSysfsRoot, Ethtool: NewEthtoolReader(), Sources: sources}
}

// Read reads the logical counters of dev. It never fails as a whole: a
// counter that could not be read is unknown and says why.
func (r *Reader) Read(dev Device) Reading {
	var out Reading

	// One ethtool query serves every counter.
	var stats EthtoolStats
	ethtoolWhy := ReasonUnsupported
	if names := r.Sources.ethtoolNames(); len(names) > 0 {
		switch {
		case dev.Netdev == "":
			ethtoolWhy = ReasonNoNetdev
		case r.Ethtool == nil:
		default:
			got, err := r.Ethtool.Stats(dev.Netdev, names)
			switch {
			case err == nil:
				stats, ethtoolWhy = got, ReasonNone
			case errors.Is(err, ErrEthtoolUnsupported):
			case errors.Is(err, fs.ErrPermission):
				ethtoolWhy = ReasonPermission
			default:
				ethtoolWhy = ReasonReadError
			}
		}
	}

	for c := Counter(0); c < NumCounters; c++ {
		out[c] = r.readCounter(dev, r.Sources[c], stats, ethtoolWhy)
	}
	return out
}

// readCounter reads one logical counter: the sum of its sources that exist.
func (r *Reader) readCounter(dev Device, sources []Source, stats EthtoolStats, ethtoolWhy Reason) Value {
	if len(sources) == 0 {
		return Value{Why: ReasonDisabled}
	}
	var parts []uint64
	var origin strings.Builder
	usesEthtool := false
	for _, src := range sources {
		var value uint64
		var found bool
		switch src.Kind {
		case SourceHW:
			v, err := readHWCounter(r.SysfsRoot, dev, src.Name)
			switch {
			case err == nil:
				value, found = v, true
			case errors.Is(err, fs.ErrNotExist):
			case errors.Is(err, fs.ErrPermission):
				return Value{Why: ReasonPermission}
			default:
				return Value{Why: ReasonReadError}
			}
		case SourceEthtool:
			if ethtoolWhy != ReasonNone {
				// The netdev's statistics could not be read at all, so it is
				// not known whether this source exists.
				return Value{Why: ethtoolWhy}
			}
			if _, dup := stats.Ambiguous[src.Name]; dup {
				return Value{Why: ReasonAmbiguous}
			}
			value, found = stats.Values[src.Name]
			usesEthtool = usesEthtool || found
		default:
			return Value{Why: ReasonReadError}
		}
		if found {
			parts = append(parts, value)
			origin.WriteString(src.String())
			origin.WriteByte(' ')
		}
	}
	if len(parts) == 0 {
		return Value{Why: ReasonNoSource}
	}
	if usesEthtool {
		// A netdev that was registered again counts from zero under the
		// same name: its values must not be subtracted from the old ones.
		fmt.Fprintf(&origin, "ifindex=%d", stats.Ifindex)
	}
	return Value{parts: parts, origin: origin.String()}
}

// maxCounterFileLen bounds what is read of a counter file. A counter is at
// most 20 digits and a newline.
const maxCounterFileLen = 64

// readHWCounter reads one file of the port's hw_counters directory.
func readHWCounter(sysfsRoot string, dev Device, name string) (uint64, error) {
	if sysfsRoot == "" {
		sysfsRoot = DefaultSysfsRoot
	}
	// The device name comes from the kernel and the counter name from the
	// configuration; neither may leave the directory.
	if err := checkName(dev.RDMADevice, maxHWNameLen); err != nil {
		return 0, fmt.Errorf("RDMA device %q: %w", dev.RDMADevice, err)
	}
	if err := checkName(name, maxHWNameLen); err != nil {
		return 0, fmt.Errorf("counter %q: %w", name, err)
	}
	path := filepath.Join(sysfsRoot, "class", "infiniband", dev.RDMADevice,
		"ports", strconv.Itoa(int(dev.Port)), "hw_counters", name)
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, maxCounterFileLen+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return 0, err
	}
	if n > maxCounterFileLen {
		return 0, fmt.Errorf("%s: longer than a counter", path)
	}
	v, err := ParseCounterValue(buf[:n])
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// ParseCounterValue parses the content of a sysfs counter file: an unsigned
// decimal number, optionally followed by a newline. Anything else is an
// error, so that a file that holds no number ("N/A", an empty file, a
// negative or hexadecimal value) is never read as a counter.
func ParseCounterValue(content []byte) (uint64, error) {
	s := strings.TrimRight(string(content), "\n")
	if s == "" {
		return 0, errors.New("the counter file is empty")
	}
	// At most 20 digits (the length of math.MaxUint64), and nothing else:
	// strconv would also accept a sign and underscores with base 0.
	if len(s) > 20 {
		return 0, errors.New("the counter is longer than 20 digits")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("the counter is not an unsigned decimal number")
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, errors.New("the counter does not fit in 64 bits")
	}
	return v, nil
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}
