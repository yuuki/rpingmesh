package rnicstat

import (
	"encoding/binary"
	"reflect"
	"testing"
)

// statTable builds the string table and the values of an ethtool reply.
func statTable(stats ...fakeStat) (table, values []byte) {
	for _, s := range stats {
		name := make([]byte, ethGStringLen)
		copy(name, s.name)
		table = append(table, name...)
		values = binary.NativeEndian.AppendUint64(values, s.value)
	}
	return table, values
}

func TestDecodeEthtoolStats(t *testing.T) {
	table, values := statTable(
		fakeStat{"rx_packets", 1000},
		fakeStat{"tx_prio3_pause", 55},
		fakeStat{"rx_prio3_pause", 44},
		fakeStat{"dup", 1},
		fakeStat{"dup", 2},
		fakeStat{"dup", 3},
		fakeStat{"a name of exactly 31 characters", 31},
	)
	got, err := DecodeEthtoolStats(table, values,
		[]string{"tx_prio3_pause", "rx_prio3_pause", "tx_prio4_pause", "dup", "a name of exactly 31 characters"})
	if err != nil {
		t.Fatal(err)
	}
	wantValues := map[string]uint64{"tx_prio3_pause": 55, "rx_prio3_pause": 44, "a name of exactly 31 characters": 31}
	if !reflect.DeepEqual(got.Values, wantValues) {
		t.Errorf("Values = %v, want %v", got.Values, wantValues)
	}
	if _, ok := got.Ambiguous["dup"]; !ok || len(got.Ambiguous) != 1 {
		t.Errorf("Ambiguous = %v, want only dup", got.Ambiguous)
	}

	t.Run("nothing wanted", func(t *testing.T) {
		got, err := DecodeEthtoolStats(table, values, nil)
		if err != nil || len(got.Values) != 0 || len(got.Ambiguous) != 0 {
			t.Errorf("got %v, %v", got, err)
		}
	})
	t.Run("no statistics", func(t *testing.T) {
		got, err := DecodeEthtoolStats(nil, nil, []string{"tx_prio3_pause"})
		if err != nil || len(got.Values) != 0 {
			t.Errorf("got %v, %v", got, err)
		}
	})
	t.Run("a name that fills all 32 bytes", func(t *testing.T) {
		full := make([]byte, ethGStringLen)
		for i := range full {
			full[i] = 'x'
		}
		got, err := DecodeEthtoolStats(full, make([]byte, 8), []string{string(full)})
		if err != nil || len(got.Values) != 1 {
			t.Errorf("got %v, %v", got, err)
		}
	})
	for name, in := range map[string][2][]byte{
		"a table that is no multiple of a name":    {table[:len(table)-1], values},
		"values that are no multiple of 64 bits":   {table, values[:len(values)-1]},
		"more names than values":                   {table, values[:len(values)-8]},
		"more values than names":                   {table[:len(table)-ethGStringLen], values},
		"more statistics than the reader supports": {make([]byte, (maxEthtoolStats+1)*ethGStringLen), make([]byte, (maxEthtoolStats+1)*8)},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := DecodeEthtoolStats(in[0], in[1], []string{"tx_prio3_pause"}); err == nil {
				t.Errorf("got %v, want an error", got)
			}
		})
	}
}

func TestSameWantedNames(t *testing.T) {
	before, _ := statTable(fakeStat{"rx_packets", 0}, fakeStat{"tx_prio3_pause", 0}, fakeStat{"rx_prio3_pause", 0})
	want := []string{"tx_prio3_pause", "rx_prio3_pause", "tx_prio4_pause"}

	same, _ := statTable(fakeStat{"rx_packets", 0}, fakeStat{"tx_prio3_pause", 0}, fakeStat{"rx_prio3_pause", 0})
	if !sameWantedNames(before, same, want) {
		t.Error("the same table differs from itself")
	}
	// A statistic that is not wanted may change its name.
	other, _ := statTable(fakeStat{"rx_bytes", 0}, fakeStat{"tx_prio3_pause", 0}, fakeStat{"rx_prio3_pause", 0})
	if !sameWantedNames(before, other, want) {
		t.Error("a change of an unwanted name counts as a change")
	}
	// PFC moved from priority 3 to 4 between the two readings: the value at
	// index 1 belongs to another statistic.
	moved, _ := statTable(fakeStat{"rx_packets", 0}, fakeStat{"tx_prio4_pause", 0}, fakeStat{"rx_prio3_pause", 0})
	if sameWantedNames(before, moved, want) {
		t.Error("a wanted name that changed in place was not seen")
	}
	// A wanted name that appeared where an unwanted one was.
	appeared, _ := statTable(fakeStat{"tx_prio4_pause", 0}, fakeStat{"tx_prio3_pause", 0}, fakeStat{"rx_prio3_pause", 0})
	if sameWantedNames(before, appeared, want) {
		t.Error("a wanted name that appeared was not seen")
	}
	longer, _ := statTable(fakeStat{"rx_packets", 0}, fakeStat{"tx_prio3_pause", 0}, fakeStat{"rx_prio3_pause", 0}, fakeStat{"x", 0})
	if sameWantedNames(before, longer, want) {
		t.Error("tables of different lengths count as the same")
	}
	if sameWantedNames(before[:len(before)-1], before[:len(before)-1], want) {
		t.Error("a table that is no multiple of a name counts as valid")
	}
}
