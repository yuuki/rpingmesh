package rnicstat

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// TestIoctlEthtool_ReadsARealNetdev runs the real ioctl against the netdevs
// of the machine the test runs on. It needs no RNIC and no privilege: any
// netdev with ethtool statistics will do (a veth or virtio interface has
// some). Where no netdev has any, the test is skipped.
func TestIoctlEthtool_ReadsARealNetdev(t *testing.T) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		t.Skipf("cannot list the netdevs: %v", err)
	}
	reader := NewEthtoolReader().(*ioctlEthtool)
	read := 0
	for _, entry := range entries {
		netdev := entry.Name()
		stats, err := reader.Stats(netdev, nil)
		if err != nil {
			t.Logf("%s: %v", netdev, err)
			continue
		}
		if stats.Ifindex <= 0 {
			t.Errorf("%s: interface index %d", netdev, stats.Ifindex)
		}
		// Ask again for the first names the driver reported, and for one it
		// cannot have.
		var want []string
		for i := 0; i < len(reader.before)/ethGStringLen && len(want) < 4; i++ {
			if name := string(statName(reader.before, i)); name != "" {
				want = append(want, name)
			}
		}
		if len(want) == 0 {
			t.Logf("%s: no ethtool statistics", netdev)
			continue
		}
		want = append(want, "no_such_statistic_of_any_driver")
		got, err := reader.Stats(netdev, want)
		if err != nil {
			t.Errorf("%s: second read: %v", netdev, err)
			continue
		}
		read++
		if _, ok := got.Values["no_such_statistic_of_any_driver"]; ok {
			t.Errorf("%s: a statistic that does not exist has a value", netdev)
		}
		if len(got.Values)+len(got.Ambiguous) < 1 {
			t.Errorf("%s: none of %v was returned", netdev, want[:len(want)-1])
		}
		if got.Ifindex != stats.Ifindex {
			t.Errorf("%s: interface index changed from %d to %d", netdev, stats.Ifindex, got.Ifindex)
		}
		t.Logf("%s (ifindex %d): %d statistics, read %v", netdev, got.Ifindex, len(reader.before)/ethGStringLen, got.Values)
	}
	if read == 0 {
		t.Skip("no netdev of this machine has ethtool statistics")
	}
}

func TestIoctlEthtool_RefusesWhatIsNoNetdev(t *testing.T) {
	reader := NewEthtoolReader()
	for _, netdev := range []string{"", strings.Repeat("x", 16), "no-such-dev0"} {
		if got, err := reader.Stats(netdev, []string{"tx_prio3_pause"}); err == nil {
			t.Errorf("Stats(%q) = %v, want an error", netdev, got)
		}
	}
}

// TestIoctlEthtool_NetdevWithoutStatisticsIsUnsupportedOrEmpty: the
// loopback device has no ethtool statistics. That must read as "none of the
// names exists" or as "unsupported", never as values.
func TestIoctlEthtool_NetdevWithoutStatisticsIsUnsupportedOrEmpty(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no loopback device")
	}
	got, err := NewEthtoolReader().Stats("lo", []string{"tx_prio3_pause", "rx_prio3_pause"})
	if err != nil {
		if !errors.Is(err, ErrEthtoolUnsupported) {
			t.Logf("lo: %v", err)
		}
		return
	}
	if len(got.Values) != 0 || len(got.Ambiguous) != 0 {
		t.Errorf("lo has pause statistics: %v", got)
	}
}
