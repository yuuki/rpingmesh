package rnicstat

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
	"time"
)

// FuzzParseCounterValue: whatever a counter file holds, it is read as a
// number only when it is one, and then as that number.
func FuzzParseCounterValue(f *testing.F) {
	for _, seed := range []string{"0\n", "42\n", "18446744073709551615\n", "", "N/A\n", "-1\n", "0x10\n", " 7\n", "7\n\n", "18446744073709551616"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		got, err := ParseCounterValue(content)
		digits := strings.TrimRight(string(content), "\n")
		isNumber := digits != "" && strings.Trim(digits, "0123456789") == ""
		if err != nil {
			if isNumber && len(digits) <= 19 {
				t.Fatalf("%q is a number and was refused: %v", content, err)
			}
			return
		}
		if !isNumber {
			t.Fatalf("%q was read as %d", content, got)
		}
		if want, perr := strconv.ParseUint(digits, 10, 64); perr != nil || want != got {
			t.Fatalf("%q was read as %d, want %d (%v)", content, got, want, perr)
		}
	})
}

// FuzzParseSource: a source that is accepted has a name that can neither
// leave the counters directory nor fail to fit an ethtool name, and is
// written back as it was read.
func FuzzParseSource(f *testing.F) {
	for _, seed := range []string{"hw:np_cnp_sent", "ethtool:tx_prio3_pause", "hw:../x", "ethtool:", "x", "hw:a b", "ethtool:" + strings.Repeat("a", 32)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		src, err := ParseSource(spec)
		if err != nil {
			return
		}
		if src.String() != spec {
			t.Fatalf("%q was read as %q", spec, src.String())
		}
		if src.Name == "" || src.Name == "." || src.Name == ".." || strings.ContainsAny(src.Name, "/\x00 \n") {
			t.Fatalf("%q was accepted with the name %q", spec, src.Name)
		}
		for i := 0; i < len(src.Name); i++ {
			if src.Name[i] <= ' ' || src.Name[i] > '~' {
				t.Fatalf("%q was accepted with the byte %#x", spec, src.Name[i])
			}
		}
		switch src.Kind {
		case SourceHW:
			if len(src.Name) > maxHWNameLen {
				t.Fatalf("%q: a file name of %d bytes", spec, len(src.Name))
			}
		case SourceEthtool:
			if len(src.Name) > maxEthtoolNameLen {
				t.Fatalf("%q: a statistic name of %d bytes", spec, len(src.Name))
			}
		default:
			t.Fatalf("%q: kind %d", spec, src.Kind)
		}
	})
}

// FuzzDecodeEthtoolStats: an arbitrary string table and arbitrary values
// never panic, and a statistic is returned only under a name that was asked
// for, with the value at the position of that name, and never both as a
// value and as ambiguous.
func FuzzDecodeEthtoolStats(f *testing.F) {
	table, values := statTable(fakeStat{"rx_packets", 1}, fakeStat{"tx_prio3_pause", 55}, fakeStat{"tx_prio3_pause", 56})
	f.Add(table, values, "tx_prio3_pause", "rx_packets")
	f.Add(table[:len(table)-1], values, "tx_prio3_pause", "")
	f.Add([]byte{}, []byte{}, "a", "b")
	f.Add(bytes.Repeat([]byte{'x'}, 64), make([]byte, 16), strings.Repeat("x", 32), "x")
	f.Fuzz(func(t *testing.T, table, values []byte, want1, want2 string) {
		want := []string{want1, want2}
		got, err := DecodeEthtoolStats(table, values, want)
		if err != nil {
			return
		}
		if len(table)%ethGStringLen != 0 || len(values) != len(table)/ethGStringLen*8 {
			t.Fatalf("a table of %d bytes with %d bytes of values was accepted", len(table), len(values))
		}
		for name, value := range got.Values {
			if name != want1 && name != want2 {
				t.Fatalf("%q was returned and not asked for", name)
			}
			if _, both := got.Ambiguous[name]; both {
				t.Fatalf("%q is a value and ambiguous", name)
			}
			// The name occurs exactly once, and the value is the one there.
			count := 0
			for i := 0; i < len(table)/ethGStringLen; i++ {
				if string(statName(table, i)) == name {
					count++
					if at := binary.NativeEndian.Uint64(values[i*8:]); at != value {
						t.Fatalf("%q = %d, the table says %d", name, value, at)
					}
				}
			}
			if count != 1 {
				t.Fatalf("%q occurs %d times and was returned as a value", name, count)
			}
		}
		for name := range got.Ambiguous {
			if name != want1 && name != want2 {
				t.Fatalf("%q was returned as ambiguous and not asked for", name)
			}
		}
		// sameWantedNames must not panic on the same input either.
		sameWantedNames(table, table, want)
	})
}

// FuzzSampler feeds a Sampler arbitrary readings at arbitrary times. An
// increment is reported only for the window that ends at the boundary of
// the reading, only when the reading before it was one window earlier, and
// it never exceeds the difference of the two raw values.
func FuzzSampler(f *testing.F) {
	f.Add([]byte{0, 0, 0, 10, 1, 30, 0, 50, 2, 30, 0, 20, 3, 30, 5, 90})
	f.Add([]byte{0, 0, 0, 255, 0, 30, 0, 0})
	f.Fuzz(func(t *testing.T, script []byte) {
		s := NewSampler(testWindow)
		wall := boundary(0)
		var mono time.Duration
		var havePrev bool
		var prevRaw uint64
		var prevIndex int64
		var prevMono time.Duration
		var prevOrigin string
		for len(script) >= 4 {
			kind, step, jitter, raw := script[0]%4, script[1], script[2], uint64(script[3])
			script = script[4:]
			// Advance both clocks; kind 3 steps the wall clock alone.
			advance := time.Duration(step) * time.Second
			wall = wall.Add(advance)
			if kind != 3 {
				mono += advance
			}
			at := wall.Add(time.Duration(jitter) * 20 * time.Millisecond)
			r := reading(raw, 0)
			if kind == 1 {
				r[TxPause].origin = "other"
			}
			if kind == 2 {
				r[TxPause] = Value{Why: ReasonReadError}
			}
			d, ok := s.Observe("mlx5_0", at, mono, r)

			w := testWindow.Nanoseconds()
			index := floorDiv(at.UnixNano()+s.Tolerance().Nanoseconds(), w)
			onBoundary := time.Duration(at.UnixNano()-index*w) <= s.Tolerance()
			if ok {
				if !onBoundary || !havePrev || prevIndex != index-1 {
					t.Fatalf("a window closed without two readings one window apart")
				}
				if e := mono - prevMono; e < testWindow-2*s.Tolerance() || e > testWindow+2*s.Tolerance() {
					t.Fatalf("a window closed after %v on the monotonic clock", e)
				}
				if got := d.Counter[TxPause]; got.Known() {
					if !r[TxPause].Known() || prevOrigin != r[TxPause].origin || raw < prevRaw || got.Value != raw-prevRaw {
						t.Fatalf("increment %d from %d (%q) to %d (%q)", got.Value, prevRaw, prevOrigin, raw, r[TxPause].origin)
					}
				}
			}
			if onBoundary {
				havePrev, prevIndex, prevMono = true, index, mono
				prevRaw, prevOrigin = raw, r[TxPause].origin
				if !r[TxPause].Known() {
					prevOrigin = "\x00unknown"
				}
			} else {
				havePrev = false
			}
		}
	})
}
