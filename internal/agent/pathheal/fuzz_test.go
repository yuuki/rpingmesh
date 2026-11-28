package pathheal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

// FuzzDecode feeds arbitrary lines to the decoder a consumer uses. It must
// never panic, and whatever it accepts as an advisory must satisfy the
// invariants a consumer acts on and survive a re-encode unchanged.
func FuzzDecode(f *testing.F) {
	for _, name := range []string{"advisory_steer.json", "advisory_none.json", "hello.json", "dropped.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"schema":"rpingmesh.path_healing","version":1,"type":"advisory"}`))
	f.Add([]byte(`{"schema":"rpingmesh.path_healing","version":2,"type":"hello"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte("\xff\xfe"))

	f.Fuzz(func(t *testing.T, line []byte) {
		msg, err := Decode(line)
		if err != nil {
			return
		}
		switch msg.Type {
		case TypeAdvisory:
			a := msg.Advisory
			if a == nil || msg.Hello != nil || msg.Dropped != nil {
				t.Fatalf("advisory message with pointers %+v", msg)
			}
			if a.Advice != AdviceSteer && a.Advice != AdviceNone {
				t.Fatalf("accepted advice %q", a.Advice)
			}
			if a.Flow.FlowLabel == 0 || a.Flow.FlowLabel > flowLabelMask || a.Flow.UDPSport != UDPSourcePort(a.Flow.FlowLabel) {
				t.Fatalf("accepted flow %+v", a.Flow)
			}
			if (a.Advice == AdviceSteer) != (len(a.Alternates) > 0) || len(a.Alternates) > MaxAlternates {
				t.Fatalf("accepted %q with %d alternates", a.Advice, len(a.Alternates))
			}
			for _, alt := range a.Alternates {
				if alt.FlowLabel == 0 || alt.FlowLabel > flowLabelMask || alt.UDPSport != UDPSourcePort(alt.FlowLabel) || alt.UDPSport == a.Flow.UDPSport {
					t.Fatalf("accepted alternate %+v of flow %+v", alt, a.Flow)
				}
			}
			// Re-encoding bounds the strings; the result must decode again
			// and then be a fixed point.
			enc, err := EncodeAdvisory(*a)
			if err != nil {
				t.Fatalf("a decoded advisory does not encode: %v", err)
			}
			checkLine(t, enc)
			again, err := Decode(enc)
			if err != nil {
				t.Fatalf("a re-encoded advisory does not decode: %v\n%s", err, enc)
			}
			enc2, err := EncodeAdvisory(*again.Advisory)
			if err != nil || !bytes.Equal(enc, enc2) {
				t.Fatalf("re-encoding is not a fixed point (%v):\n%s\n%s", err, enc, enc2)
			}
		case TypeHello:
			if msg.Hello == nil || msg.Hello.WindowMs <= 0 || msg.Hello.DegradedWindows <= 0 {
				t.Fatalf("accepted hello %+v", msg.Hello)
			}
		case TypeDropped:
			if msg.Dropped == nil || msg.Dropped.Count == 0 {
				t.Fatalf("accepted dropped %+v", msg.Dropped)
			}
		default:
			t.Fatalf("accepted type %q", msg.Type)
		}
	})
}

// FuzzEncodeAdvisory builds advisories from arbitrary names and numbers.
// Whatever the engine is handed (names come from the kernel and the
// controller), an encoded advisory is one bounded line of valid UTF-8 that
// the decoder accepts.
func FuzzEncodeAdvisory(f *testing.F) {
	f.Add("mlx5_0", "node-b001", "tor-b", "training", uint32(0x12345), uint32(0x2a001), uint32(30), uint32(3), true)
	f.Add("a\nb", "\xff\xfe", "  ", "\"\\", uint32(1), uint32(2), uint32(0), uint32(0), false)
	f.Add("", "", "", "", uint32(0), uint32(0), uint32(0), uint32(0), true)

	f.Fuzz(func(t *testing.T, device, host, tor, service string, label, altLabel, probes, lost uint32, steer bool) {
		a := Advisory{
			Seq: 1, TimeUnixNs: 1, Advice: AdviceNone, Reason: host,
			Source:      Source{RdmaDevice: device, GID: host, Tor: tor},
			Destination: Destination{GID: device, IP: tor, Hostname: host, Tor: tor},
			Flow: Flow{
				FlowLabel: label, UDPSport: UDPSourcePort(label), Cause: service,
				Services: []string{service, host, device}, Probes: probes, Lost: lost,
			},
			Evidence: Evidence{WindowMs: 10000, Windows: 3, MeasuredLabels: 1, HealthyLabels: 1},
		}
		if steer {
			a.Advice = AdviceSteer
			a.Alternates = []Alternate{{FlowLabel: altLabel, UDPSport: UDPSourcePort(altLabel), Origin: tor}}
		}
		valid := label != 0 && label <= flowLabelMask && lost <= probes &&
			(!steer || (altLabel != 0 && altLabel <= flowLabelMask && UDPSourcePort(altLabel) != UDPSourcePort(label)))

		line, err := EncodeAdvisory(a)
		if (err == nil) != valid {
			t.Fatalf("EncodeAdvisory error = %v, want valid=%v for %+v", err, valid, a)
		}
		if err != nil {
			return
		}
		checkLine(t, line)
		if _, err := Decode(line); err != nil {
			t.Fatalf("an encoded advisory does not decode: %v\n%s", err, line)
		}
	})
}

// checkLine verifies the framing of one encoded message.
func checkLine(t *testing.T, line []byte) {
	t.Helper()
	if len(line) == 0 || len(line) > MaxLineBytes {
		t.Fatalf("line of %d bytes is outside 1..%d", len(line), MaxLineBytes)
	}
	if bytes.Count(line, []byte("\n")) != 1 || line[len(line)-1] != '\n' {
		t.Fatalf("message is not exactly one line: %q", line)
	}
	if !utf8.Valid(line) {
		t.Fatalf("message is not valid UTF-8: %q", line)
	}
}
