package rnicstat

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Layout of the ethtool ioctl replies (include/uapi/linux/ethtool.h). The
// decoding is kept apart from the ioctl so that it can be tested and fuzzed
// without a netdev.
const (
	// ethGStringLen is ETH_GSTRING_LEN: every statistic name occupies this
	// many bytes of the string table, NUL-padded.
	ethGStringLen = 32
	// maxEthtoolStats bounds the statistics of one netdev. The buffers of
	// the ioctl reader hold this many, because the kernel sizes its reply by
	// the driver's count at the time of the call, not by what the caller
	// expects. mlx5 with 128 channels reports a few thousand.
	maxEthtoolStats = 32768
)

// DecodeEthtoolStats builds the statistics named in want from the string
// table of an ETHTOOL_GSTRINGS reply and the values of an ETHTOOL_GSTATS
// reply (64-bit, in the byte order of the machine). The two must describe
// the same statistics: a table of n names and n values.
//
// A name that occurs once is returned in Values. A name that occurs more
// than once is returned in Ambiguous: some drivers repeat a name, and then
// the name does not say which value is meant.
func DecodeEthtoolStats(table, values []byte, want []string) (EthtoolStats, error) {
	if len(table)%ethGStringLen != 0 {
		return EthtoolStats{}, fmt.Errorf("the string table has %d bytes, not a multiple of %d", len(table), ethGStringLen)
	}
	if len(values)%8 != 0 {
		return EthtoolStats{}, fmt.Errorf("the values have %d bytes, not a multiple of 8", len(values))
	}
	n := len(table) / ethGStringLen
	if n != len(values)/8 {
		return EthtoolStats{}, fmt.Errorf("%d names for %d values", n, len(values)/8)
	}
	if n > maxEthtoolStats {
		return EthtoolStats{}, fmt.Errorf("%d statistics, more than the %d supported", n, maxEthtoolStats)
	}
	out := EthtoolStats{Values: make(map[string]uint64, len(want))}
	if len(want) == 0 {
		return out, nil
	}
	wanted := make(map[string]struct{}, len(want))
	for _, name := range want {
		wanted[name] = struct{}{}
	}
	for i := 0; i < n; i++ {
		name := statName(table, i)
		if _, ok := wanted[string(name)]; !ok {
			continue
		}
		key := string(name)
		if _, dup := out.Ambiguous[key]; dup {
			continue
		}
		if _, dup := out.Values[key]; dup {
			delete(out.Values, key)
			if out.Ambiguous == nil {
				out.Ambiguous = make(map[string]struct{})
			}
			out.Ambiguous[key] = struct{}{}
			continue
		}
		out.Values[key] = binary.NativeEndian.Uint64(values[i*8:])
	}
	return out, nil
}

// statName returns the i-th name of a string table, without its padding.
func statName(table []byte, i int) []byte {
	name := table[i*ethGStringLen : (i+1)*ethGStringLen]
	if end := bytes.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	return name
}

// sameWantedNames reports whether two string tables hold the names in want
// at the same positions. The reader takes the table before and after the
// values: if the driver's set of statistics changed in between (PFC enabled
// on another priority, the number of channels changed), a value could
// otherwise be read under the name of another statistic.
func sameWantedNames(before, after []byte, want []string) bool {
	if len(before) != len(after) || len(before)%ethGStringLen != 0 {
		return false
	}
	wanted := make(map[string]struct{}, len(want))
	for _, name := range want {
		wanted[name] = struct{}{}
	}
	for i := 0; i < len(before)/ethGStringLen; i++ {
		a, b := statName(before, i), statName(after, i)
		_, wantA := wanted[string(a)]
		_, wantB := wanted[string(b)]
		if (wantA || wantB) && !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}
