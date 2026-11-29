package rnicstat

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSysfs is a sysfs tree in a temporary directory. No test of this
// package reads the real /sys.
type fakeSysfs struct {
	t    *testing.T
	root string
}

func newFakeSysfs(t *testing.T) *fakeSysfs {
	t.Helper()
	return &fakeSysfs{t: t, root: t.TempDir()}
}

func (f *fakeSysfs) hwDir(device string, port int) string {
	return filepath.Join(f.root, "class", "infiniband", device, "ports", fmt.Sprint(port), "hw_counters")
}

// setHW writes one hw_counters file with the given content.
func (f *fakeSysfs) setHW(device string, port int, name, content string) {
	f.t.Helper()
	dir := f.hwDir(device, port)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// fakeEthtool is an EthtoolReader over a table of netdevs.
type fakeEthtool struct {
	// stats holds the statistics of each netdev, with repeats.
	stats map[string][]fakeStat
	// ifindex of each netdev.
	ifindex map[string]int
	// err, when set, is returned for every netdev.
	err error
	// calls counts Stats calls, and want records the names last asked for.
	calls int
	want  []string
}

type fakeStat struct {
	name  string
	value uint64
}

func (f *fakeEthtool) Stats(netdev string, want []string) (EthtoolStats, error) {
	f.calls++
	f.want = append([]string(nil), want...)
	if f.err != nil {
		return EthtoolStats{}, f.err
	}
	list, ok := f.stats[netdev]
	if !ok {
		return EthtoolStats{}, fmt.Errorf("%s: no such device", netdev)
	}
	out := EthtoolStats{Ifindex: f.ifindex[netdev], Values: map[string]uint64{}, Ambiguous: map[string]struct{}{}}
	wanted := map[string]bool{}
	for _, name := range want {
		wanted[name] = true
	}
	for _, s := range list {
		if !wanted[s.name] {
			continue
		}
		if _, dup := out.Values[s.name]; dup {
			delete(out.Values, s.name)
			out.Ambiguous[s.name] = struct{}{}
			continue
		}
		if _, dup := out.Ambiguous[s.name]; !dup {
			out.Values[s.name] = s.value
		}
	}
	return out, nil
}

var testDevice = Device{RDMADevice: "mlx5_0", Port: 1, Netdev: "ens1f0np0"}

// mlx5Like returns a fake RNIC with PFC on priority 3 and the three RoCE
// counters.
func mlx5Like(t *testing.T) (*Reader, *fakeSysfs, *fakeEthtool) {
	t.Helper()
	sysfs := newFakeSysfs(t)
	sysfs.setHW("mlx5_0", 1, "np_cnp_sent", "11\n")
	sysfs.setHW("mlx5_0", 1, "rp_cnp_handled", "22\n")
	sysfs.setHW("mlx5_0", 1, "out_of_buffer", "33\n")
	sysfs.setHW("mlx5_0", 1, "lifespan", "10\n")
	eth := &fakeEthtool{
		stats: map[string][]fakeStat{"ens1f0np0": {
			{"rx_packets", 1000},
			{"rx_prio3_pause", 44},
			{"rx_prio3_pause_duration", 9999},
			{"tx_prio3_pause", 55},
			{"tx_prio3_pause_duration", 8888},
			{"tx_pause_ctrl_phy", 55},
		}},
		ifindex: map[string]int{"ens1f0np0": 7},
	}
	return &Reader{SysfsRoot: sysfs.root, Ethtool: eth, Sources: DefaultSources()}, sysfs, eth
}

func wantRaw(t *testing.T, r Reading, c Counter, want uint64) {
	t.Helper()
	got, ok := r[c].Raw()
	if !ok || got != want {
		t.Errorf("%s = %d (known %v, why %q), want %d", c, got, ok, r[c].Why, want)
	}
}

func wantUnknown(t *testing.T, r Reading, c Counter, why Reason) {
	t.Helper()
	if v, ok := r[c].Raw(); ok || r[c].Why != why {
		t.Errorf("%s = %d (known %v, why %q), want unknown because %q", c, v, ok, r[c].Why, why)
	}
}

func TestReader_ReadsEveryCounterOfAnMlx5LikeRNIC(t *testing.T) {
	reader, _, eth := mlx5Like(t)
	got := reader.Read(testDevice)
	wantRaw(t, got, TxPause, 55)
	wantRaw(t, got, RxPause, 44)
	wantRaw(t, got, NpCnpSent, 11)
	wantRaw(t, got, RpCnpHandled, 22)
	wantRaw(t, got, OutOfBuffer, 33)
	if eth.calls != 1 {
		t.Errorf("the ethtool statistics were read %d times for one reading, want once", eth.calls)
	}
	if len(eth.want) != 18 {
		t.Errorf("asked for %d statistic names, want the 18 of the defaults", len(eth.want))
	}
}

func TestReader_SumsTheSourcesThatExist(t *testing.T) {
	reader, _, eth := mlx5Like(t)
	// PFC on priorities 3 and 4.
	eth.stats["ens1f0np0"] = append(eth.stats["ens1f0np0"], fakeStat{"tx_prio4_pause", 100}, fakeStat{"rx_prio4_pause", 1})
	got := reader.Read(testDevice)
	wantRaw(t, got, TxPause, 155)
	wantRaw(t, got, RxPause, 45)
}

// TestReader_UnknownIsNeverZero covers every way a counter can fail to be
// read. In none of them does it read as a value.
func TestReader_UnknownIsNeverZero(t *testing.T) {
	t.Run("no hw_counters directory, as on a driver without it", func(t *testing.T) {
		reader, sysfs, _ := mlx5Like(t)
		if err := os.RemoveAll(sysfs.hwDir("mlx5_0", 1)); err != nil {
			t.Fatal(err)
		}
		got := reader.Read(testDevice)
		wantUnknown(t, got, NpCnpSent, ReasonNoSource)
		wantUnknown(t, got, RpCnpHandled, ReasonNoSource)
		wantUnknown(t, got, OutOfBuffer, ReasonNoSource)
		wantRaw(t, got, TxPause, 55) // the netdev's statistics are still there
	})
	t.Run("soft-RoCE: other hw_counters, a netdev without pause statistics", func(t *testing.T) {
		sysfs := newFakeSysfs(t)
		for _, name := range []string{"sent_pkts", "rcvd_pkts", "duplicate_request", "out_of_seq_request", "rcvd_rnr_err"} {
			sysfs.setHW("rxe0", 1, name, "5\n")
		}
		eth := &fakeEthtool{
			stats:   map[string][]fakeStat{"veth0": {{"peer_ifindex", 12}, {"rx_queue_0_xdp_packets", 0}}},
			ifindex: map[string]int{"veth0": 3},
		}
		reader := &Reader{SysfsRoot: sysfs.root, Ethtool: eth, Sources: DefaultSources()}
		got := reader.Read(Device{RDMADevice: "rxe0", Port: 1, Netdev: "veth0"})
		for c := Counter(0); c < NumCounters; c++ {
			wantUnknown(t, got, c, ReasonNoSource)
		}
	})
	t.Run("a file that holds no number", func(t *testing.T) {
		reader, sysfs, _ := mlx5Like(t)
		sysfs.setHW("mlx5_0", 1, "out_of_buffer", "N/A\n")
		sysfs.setHW("mlx5_0", 1, "np_cnp_sent", "")
		sysfs.setHW("mlx5_0", 1, "rp_cnp_handled", "-1\n")
		got := reader.Read(testDevice)
		wantUnknown(t, got, OutOfBuffer, ReasonReadError)
		wantUnknown(t, got, NpCnpSent, ReasonReadError)
		wantUnknown(t, got, RpCnpHandled, ReasonReadError)
	})
	t.Run("a directory in place of the file", func(t *testing.T) {
		reader, sysfs, _ := mlx5Like(t)
		path := filepath.Join(sysfs.hwDir("mlx5_0", 1), "out_of_buffer")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		wantUnknown(t, reader.Read(testDevice), OutOfBuffer, ReasonReadError)
	})
	t.Run("a file longer than a counter", func(t *testing.T) {
		reader, sysfs, _ := mlx5Like(t)
		sysfs.setHW("mlx5_0", 1, "out_of_buffer", strings.Repeat("1", 4096))
		wantUnknown(t, reader.Read(testDevice), OutOfBuffer, ReasonReadError)
	})
	t.Run("a file that may not be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a file whatever its mode")
		}
		reader, sysfs, _ := mlx5Like(t)
		if err := os.Chmod(filepath.Join(sysfs.hwDir("mlx5_0", 1), "out_of_buffer"), 0); err != nil {
			t.Fatal(err)
		}
		wantUnknown(t, reader.Read(testDevice), OutOfBuffer, ReasonPermission)
	})
	t.Run("no netdev, as on a bonded RNIC", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		got := reader.Read(Device{RDMADevice: "mlx5_0", Port: 1})
		wantUnknown(t, got, TxPause, ReasonNoNetdev)
		wantUnknown(t, got, RxPause, ReasonNoNetdev)
		wantRaw(t, got, OutOfBuffer, 33)
		if eth.calls != 0 {
			t.Error("the ethtool statistics were read without a netdev")
		}
	})
	t.Run("no ethtool reader", func(t *testing.T) {
		reader, _, _ := mlx5Like(t)
		reader.Ethtool = nil
		got := reader.Read(testDevice)
		wantUnknown(t, got, TxPause, ReasonUnsupported)
		wantUnknown(t, got, RxPause, ReasonUnsupported)
	})
	t.Run("a netdev without ethtool statistics", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		eth.err = fmt.Errorf("ens1f0np0: %w", ErrEthtoolUnsupported)
		got := reader.Read(testDevice)
		wantUnknown(t, got, TxPause, ReasonUnsupported)
		wantUnknown(t, got, RxPause, ReasonUnsupported)
	})
	t.Run("the kernel refuses the ethtool read", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		eth.err = fmt.Errorf("ens1f0np0: %w", fs.ErrPermission)
		wantUnknown(t, reader.Read(testDevice), TxPause, ReasonPermission)
	})
	t.Run("the netdev is gone", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		eth.err = errors.New("no such device")
		got := reader.Read(testDevice)
		wantUnknown(t, got, TxPause, ReasonReadError)
		wantUnknown(t, got, RxPause, ReasonReadError)
		wantRaw(t, got, NpCnpSent, 11)
	})
	t.Run("PFC is not enabled: the pause statistics do not exist", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		eth.stats["ens1f0np0"] = []fakeStat{{"rx_packets", 1000}, {"tx_pause_ctrl_phy", 0}}
		got := reader.Read(testDevice)
		wantUnknown(t, got, TxPause, ReasonNoSource)
		wantUnknown(t, got, RxPause, ReasonNoSource)
	})
	t.Run("a statistic name the driver reports twice", func(t *testing.T) {
		reader, _, eth := mlx5Like(t)
		eth.stats["ens1f0np0"] = append(eth.stats["ens1f0np0"], fakeStat{"tx_prio3_pause", 1})
		got := reader.Read(testDevice)
		wantUnknown(t, got, TxPause, ReasonAmbiguous)
		wantRaw(t, got, RxPause, 44)
	})
	t.Run("a counter without sources", func(t *testing.T) {
		reader, _, _ := mlx5Like(t)
		reader.Sources[OutOfBuffer] = nil
		got := reader.Read(testDevice)
		wantUnknown(t, got, OutOfBuffer, ReasonDisabled)
		wantRaw(t, got, NpCnpSent, 11)
	})
	t.Run("one source of several cannot be read", func(t *testing.T) {
		reader, sysfs, _ := mlx5Like(t)
		reader.Sources[OutOfBuffer] = []Source{{SourceHW, "out_of_buffer"}, {SourceHW, "resp_cqe_error"}}
		sysfs.setHW("mlx5_0", 1, "resp_cqe_error", "garbage")
		// The sum of what could be read would understate the counter.
		wantUnknown(t, reader.Read(testDevice), OutOfBuffer, ReasonReadError)
	})
	t.Run("another port", func(t *testing.T) {
		reader, _, _ := mlx5Like(t)
		got := reader.Read(Device{RDMADevice: "mlx5_0", Port: 2, Netdev: "ens1f0np0"})
		wantUnknown(t, got, OutOfBuffer, ReasonNoSource)
	})
}

// TestReader_NamesCannotLeaveTheCountersDirectory: neither a device name nor
// a counter name reaches a file outside the port's hw_counters directory.
func TestReader_NamesCannotLeaveTheCountersDirectory(t *testing.T) {
	sysfs := newFakeSysfs(t)
	sysfs.setHW("mlx5_0", 1, "out_of_buffer", "33\n")
	// A file that a traversal would reach.
	if err := os.WriteFile(filepath.Join(sysfs.root, "secret"), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reader := &Reader{SysfsRoot: sysfs.root}
	reader.Sources[OutOfBuffer] = []Source{{SourceHW, "../../../../../../secret"}}
	if v, ok := reader.Read(Device{RDMADevice: "mlx5_0", Port: 1})[OutOfBuffer].Raw(); ok {
		t.Errorf("a counter name with a path read %d", v)
	}
	reader.Sources[OutOfBuffer] = []Source{{SourceHW, "out_of_buffer"}}
	for _, device := range []string{"../infiniband/mlx5_0", "..", ".", "", "mlx5_0/../mlx5_0", "mlx5 0"} {
		if v, ok := reader.Read(Device{RDMADevice: device, Port: 1})[OutOfBuffer].Raw(); ok {
			t.Errorf("device name %q read %d", device, v)
		}
	}
	wantRaw(t, reader.Read(Device{RDMADevice: "mlx5_0", Port: 1}), OutOfBuffer, 33)
}

func TestReader_DefaultSysfsRootIsUsedWhenEmpty(t *testing.T) {
	// A device that does not exist under the real /sys: every hw source is
	// absent, nothing is read as a value, and nothing panics.
	reader := &Reader{Sources: DefaultSources()}
	got := reader.Read(Device{RDMADevice: "no-such-rdma-device", Port: 1})
	wantUnknown(t, got, OutOfBuffer, ReasonNoSource)
	wantUnknown(t, got, TxPause, ReasonNoNetdev)
}

func TestParseCounterValue(t *testing.T) {
	for content, want := range map[string]uint64{
		"0\n":                    0,
		"0":                      0,
		"42\n":                   42,
		"007\n":                  7,
		"18446744073709551615\n": 18446744073709551615,
		"12\n\n":                 12,
	} {
		got, err := ParseCounterValue([]byte(content))
		if err != nil || got != want {
			t.Errorf("ParseCounterValue(%q) = %d, %v; want %d", content, got, err, want)
		}
	}
	for _, content := range []string{
		"", "\n", " 1\n", "1 \n", "+1\n", "-1\n", "0x10\n", "1_000\n", "1e3\n", "1.0\n", "N/A\n",
		"18446744073709551616\n",  // 2^64
		"118446744073709551615\n", // 21 digits
		"12\r\n", "12\x00", "１２\n",
	} {
		if got, err := ParseCounterValue([]byte(content)); err == nil {
			t.Errorf("ParseCounterValue(%q) = %d, want an error", content, got)
		}
	}
}

func TestValue_RawSaturates(t *testing.T) {
	v := Value{parts: []uint64{1 << 63, 1 << 63, 5}}
	if got, ok := v.Raw(); !ok || got != ^uint64(0) {
		t.Errorf("Raw() = %d, %v; want the maximum", got, ok)
	}
	if _, ok := (Value{Why: ReasonNoSource}).Raw(); ok {
		t.Error("an unknown value has a raw value")
	}
}
