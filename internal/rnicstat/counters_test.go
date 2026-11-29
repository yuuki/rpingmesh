package rnicstat

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCounterNamesRoundTrip(t *testing.T) {
	want := []string{"tx_pause", "rx_pause", "np_cnp_sent", "rp_cnp_handled", "out_of_buffer"}
	if got := CounterNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("CounterNames() = %v, want %v", got, want)
	}
	for i, name := range want {
		c, ok := ParseCounter(name)
		if !ok || int(c) != i || c.String() != name {
			t.Errorf("ParseCounter(%q) = %v, %v", name, c, ok)
		}
	}
	if _, ok := ParseCounter("tx_pause_frames"); ok {
		t.Error("ParseCounter accepted a name that is no counter")
	}
	if got := Counter(200).String(); got != "counter(200)" {
		t.Errorf("String of an invalid counter = %q", got)
	}
}

// TestDefaultSourcesAreTheMlx5Names pins the default names. They were
// checked against the mlx5 driver of Linux 6.12: the ethtool statistics
// rx_%s_pause and tx_%s_pause with "prio%d" and "global"
// (drivers/net/ethernet/mellanox/mlx5/core/en_stats.c), and the hw_counters
// np_cnp_sent, rp_cnp_handled and out_of_buffer
// (drivers/infiniband/hw/mlx5/counters.c).
func TestDefaultSourcesAreTheMlx5Names(t *testing.T) {
	want := map[string][]string{
		"tx_pause": {
			"ethtool:tx_prio0_pause", "ethtool:tx_prio1_pause", "ethtool:tx_prio2_pause", "ethtool:tx_prio3_pause",
			"ethtool:tx_prio4_pause", "ethtool:tx_prio5_pause", "ethtool:tx_prio6_pause", "ethtool:tx_prio7_pause",
			"ethtool:tx_global_pause",
		},
		"rx_pause": {
			"ethtool:rx_prio0_pause", "ethtool:rx_prio1_pause", "ethtool:rx_prio2_pause", "ethtool:rx_prio3_pause",
			"ethtool:rx_prio4_pause", "ethtool:rx_prio5_pause", "ethtool:rx_prio6_pause", "ethtool:rx_prio7_pause",
			"ethtool:rx_global_pause",
		},
		"np_cnp_sent":    {"hw:np_cnp_sent"},
		"rp_cnp_handled": {"hw:rp_cnp_handled"},
		"out_of_buffer":  {"hw:out_of_buffer"},
	}
	if got := DefaultSources().Config(); !reflect.DeepEqual(got, want) {
		t.Errorf("DefaultSources() = %v\nwant %v", got, want)
	}
	// The defaults pass their own parser.
	got, err := ParseSources(DefaultSources().Config())
	if err != nil {
		t.Fatalf("the defaults do not parse: %v", err)
	}
	if !reflect.DeepEqual(got, DefaultSources()) {
		t.Error("the defaults change when parsed")
	}
}

func TestParseSource(t *testing.T) {
	valid := map[string]Source{
		"hw:np_cnp_sent":                     {SourceHW, "np_cnp_sent"},
		"ethtool:tx_prio3_pause":             {SourceEthtool, "tx_prio3_pause"},
		"ethtool:port.tx_priority_3_xoff":    {SourceEthtool, "port.tx_priority_3_xoff"},
		"ethtool:[0]:rx-pause":               {SourceEthtool, "[0]:rx-pause"},
		"hw:" + strings.Repeat("a", 64):      {SourceHW, strings.Repeat("a", 64)},
		"ethtool:" + strings.Repeat("a", 31): {SourceEthtool, strings.Repeat("a", 31)},
	}
	for spec, want := range valid {
		got, err := ParseSource(spec)
		if err != nil || got != want {
			t.Errorf("ParseSource(%q) = %v, %v; want %v", spec, got, err, want)
		}
		if got.String() != spec {
			t.Errorf("ParseSource(%q).String() = %q", spec, got.String())
		}
	}
	for _, spec := range []string{
		"",
		"np_cnp_sent",                        // no kind
		"sysfs:np_cnp_sent",                  // unknown kind
		"hw:",                                // no name
		"ethtool:",                           //
		"hw:..",                              // would leave the directory
		"hw:.",                               //
		"hw:../../../etc/passwd",             //
		"hw:a/b",                             //
		"hw:np cnp",                          // a space
		"hw:np_cnp_sent\n",                   // a control character
		"hw:np\x00cnp",                       //
		"ethtool:caf\xc3\xa9",                // not ASCII
		"hw:" + strings.Repeat("a", 65),      // too long for a file name
		"ethtool:" + strings.Repeat("a", 32), // longer than ETH_GSTRING_LEN - 1
		"HW:np_cnp_sent",                     // the kind is lower case
	} {
		if got, err := ParseSource(spec); err == nil {
			t.Errorf("ParseSource(%q) = %v, want an error", spec, got)
		}
	}
}

func TestParseSources(t *testing.T) {
	t.Run("a counter that is not named keeps its default", func(t *testing.T) {
		got, err := ParseSources(map[string][]string{
			"tx_pause": {"ethtool:tx_prio3_pause", " ethtool:tx_prio4_pause "},
		})
		if err != nil {
			t.Fatal(err)
		}
		want := DefaultSources()
		want[TxPause] = []Source{{SourceEthtool, "tx_prio3_pause"}, {SourceEthtool, "tx_prio4_pause"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v\nwant %v", got.Config(), want.Config())
		}
	})
	t.Run("an empty list turns a counter off", func(t *testing.T) {
		got, err := ParseSources(map[string][]string{"out_of_buffer": {}})
		if err != nil {
			t.Fatal(err)
		}
		if len(got[OutOfBuffer]) != 0 {
			t.Errorf("out_of_buffer = %v, want no sources", got[OutOfBuffer])
		}
		if len(got[TxPause]) == 0 {
			t.Error("tx_pause lost its default")
		}
	})
	t.Run("nil gives the defaults", func(t *testing.T) {
		got, err := ParseSources(nil)
		if err != nil || !reflect.DeepEqual(got, DefaultSources()) {
			t.Errorf("ParseSources(nil) = %v, %v", got.Config(), err)
		}
	})
	t.Run("keys are trimmed and lower-cased", func(t *testing.T) {
		got, err := ParseSources(map[string][]string{" TX_Pause ": {"ethtool:a"}})
		if err != nil || len(got[TxPause]) != 1 || got[TxPause][0].Name != "a" {
			t.Errorf("got %v, %v", got[TxPause], err)
		}
	})
	for name, cfg := range map[string]map[string][]string{
		"an unknown counter":    {"tx_pauses": {"ethtool:a"}},
		"an invalid source":     {"tx_pause": {"ethtool:a", "tx_prio3_pause"}},
		"a source listed twice": {"tx_pause": {"ethtool:a", "ethtool:a"}},
		"too many sources":      {"tx_pause": manySources(MaxSourcesPerCounter + 1)},
		"a name with a slash":   {"np_cnp_sent": {"hw:../np_cnp_sent"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseSources(cfg); err == nil {
				t.Errorf("ParseSources(%v) = %v, want an error", cfg, got.Config())
			}
		})
	}
	t.Run("the most sources allowed", func(t *testing.T) {
		if _, err := ParseSources(map[string][]string{"tx_pause": manySources(MaxSourcesPerCounter)}); err != nil {
			t.Errorf("%d sources were refused: %v", MaxSourcesPerCounter, err)
		}
	})
}

func manySources(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("ethtool:stat%d", i)
	}
	return out
}

func TestEthtoolNamesAreDistinct(t *testing.T) {
	var s Sources
	s[TxPause] = []Source{{SourceEthtool, "a"}, {SourceEthtool, "b"}, {SourceHW, "c"}}
	s[RxPause] = []Source{{SourceEthtool, "b"}, {SourceEthtool, "d"}}
	if got, want := s.ethtoolNames(), []string{"a", "b", "d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ethtoolNames() = %v, want %v", got, want)
	}
}
