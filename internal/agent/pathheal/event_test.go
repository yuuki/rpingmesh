package pathheal

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/yuuki/rpingmesh/internal/agent/servicetrace"
)

var update = flag.Bool("update", false, "rewrite the golden files of the event format")

// Golden messages. Every identifier is synthetic.
func goldenSteer() Advisory {
	return Advisory{
		Seq: 7, TimeUnixMs: 1764324045000,
		Advice: AdviceSteer, Reason: ReasonHealthyAlternates,
		Source: Source{RdmaDevice: "mlx5_0", GID: "fe80:0000:0000:0000:0000:0000:0000:0a01", Tor: "tor-a"},
		Destination: Destination{
			GID: "fe80:0000:0000:0000:0000:0000:0000:0b01", IP: "192.0.2.10", Hostname: "node-b001", Tor: "tor-b",
		},
		Flow: Flow{
			FlowLabel: 0x12345, UDPSport: UDPSourcePort(0x12345), Services: []string{"training"},
			Cause: CauseLoss, Probes: 30, Lost: 30,
		},
		Alternates: []Alternate{
			{FlowLabel: 0x2a001, UDPSport: UDPSourcePort(0x2a001), Origin: OriginCandidate, Probes: 30, RTTMeanNs: 7800, RTTMaxNs: 12100},
			{FlowLabel: 0x0beef, UDPSport: UDPSourcePort(0x0beef), Origin: OriginServiceFlow, Probes: 41, RTTMeanNs: 8100, RTTMaxNs: 15000},
		},
		Evidence: Evidence{
			WindowMs: 10000, Windows: 3, UntilUnixMs: 1764324000000,
			MeasuredLabels: 5, HealthyLabels: 3, DegradedLabels: 2, MixedLabels: 0,
		},
	}
}

func goldenNone() Advisory {
	a := goldenSteer()
	a.Seq, a.Advice, a.Reason, a.Alternates = 8, AdviceNone, ReasonNoHealthyAlternate, nil
	a.Flow.Services = nil
	a.Flow.Cause, a.Flow.Lost, a.Flow.RTTMeanNs, a.Flow.RTTMaxNs = CauseLossAndRTT, 12, 640000, 910000
	a.Evidence.MeasuredLabels, a.Evidence.HealthyLabels, a.Evidence.DegradedLabels = 4, 0, 4
	return a
}

func goldenHello() Hello {
	return Hello{TimeUnixMs: 1764324000000, AgentID: "node-a001", WindowMs: 10000, DegradedWindows: 3, CooldownMs: 300000}
}

func goldenDropped() Dropped {
	return Dropped{TimeUnixMs: 1764324046000, Count: 3}
}

// TestGoldenBytes pins the bytes of every message type. A diff here is a
// change of the compatibility contract: review it against
// docs/path-healing.md, then regenerate with `go test -update`.
func TestGoldenBytes(t *testing.T) {
	tests := []struct {
		file   string
		encode func() ([]byte, error)
	}{
		{"advisory_steer.json", func() ([]byte, error) { return EncodeAdvisory(goldenSteer()) }},
		{"advisory_none.json", func() ([]byte, error) { return EncodeAdvisory(goldenNone()) }},
		{"hello.json", func() ([]byte, error) { return EncodeHello(goldenHello()) }},
		{"dropped.json", func() ([]byte, error) { return EncodeDropped(goldenDropped()) }},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			got, err := tc.encode()
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			path := filepath.Join("testdata", tc.file)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden file (run `go test -update` to create it): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("encoded bytes differ from %s\n got: %s\nwant: %s", path, got, want)
			}
			if n := bytes.Count(got, []byte("\n")); n != 1 || got[len(got)-1] != '\n' {
				t.Errorf("message is not exactly one line: %q", got)
			}
		})
	}
}

// TestGoldenDecode checks that the golden bytes decode to the values they
// were made from, so the decoder and the encoder agree on the contract.
func TestGoldenDecode(t *testing.T) {
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	envelope := func(typ string) (string, int, string) { return Schema, Version, typ }

	msg, err := Decode(read("advisory_steer.json"))
	if err != nil {
		t.Fatalf("steer: %v", err)
	}
	want := goldenSteer()
	want.Schema, want.Version, want.Type = envelope(TypeAdvisory)
	if msg.Type != TypeAdvisory || !reflect.DeepEqual(*msg.Advisory, want) {
		t.Errorf("steer decoded to %+v, want %+v", msg.Advisory, want)
	}

	msg, err = Decode(read("advisory_none.json"))
	if err != nil {
		t.Fatalf("none: %v", err)
	}
	want = goldenNone()
	want.Schema, want.Version, want.Type = envelope(TypeAdvisory)
	want.Alternates, want.Flow.Services = []Alternate{}, []string{} // lists are never null on the wire
	if !reflect.DeepEqual(*msg.Advisory, want) {
		t.Errorf("none decoded to %+v, want %+v", msg.Advisory, want)
	}

	msg, err = Decode(read("hello.json"))
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	h := goldenHello()
	h.Schema, h.Version, h.Type = envelope(TypeHello)
	if msg.Type != TypeHello || *msg.Hello != h {
		t.Errorf("hello decoded to %+v, want %+v", msg.Hello, h)
	}

	msg, err = Decode(read("dropped.json"))
	if err != nil {
		t.Fatalf("dropped: %v", err)
	}
	d := goldenDropped()
	d.Schema, d.Version, d.Type = envelope(TypeDropped)
	if msg.Type != TypeDropped || *msg.Dropped != d {
		t.Errorf("dropped decoded to %+v, want %+v", msg.Dropped, d)
	}
}

// TestFieldNames pins the JSON keys of an advisory independently of the
// golden bytes, so that a renamed field fails with a readable message.
func TestFieldNames(t *testing.T) {
	line, err := EncodeAdvisory(goldenSteer())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatal(err)
	}
	keys := func(v any) []string {
		var out []string
		for k := range v.(map[string]any) {
			out = append(out, k)
		}
		return sortedStrings(out)
	}
	for _, tc := range []struct {
		name string
		got  []string
		want string
	}{
		{"advisory", keys(m), "advice alternates destination evidence flow reason schema seq source time_unix_ms truncated type version"},
		{"source", keys(m["source"]), "gid rdma_device tor"},
		{"destination", keys(m["destination"]), "gid hostname ip tor"},
		{"flow", keys(m["flow"]), "cause flow_label lost probes rtt_max_ns rtt_mean_ns services udp_sport"},
		{"alternate", keys(m["alternates"].([]any)[0]), "flow_label origin probes rtt_max_ns rtt_mean_ns udp_sport"},
		{"evidence", keys(m["evidence"]), "degraded_labels healthy_labels measured_labels mixed_labels until_unix_ms window_ms windows"},
	} {
		if got := strings.Join(tc.got, " "); got != tc.want {
			t.Errorf("%s keys = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestNumbersAreExactInDoubles: every number of a message is an integer
// below 2^53, so a consumer whose JSON parser reads numbers as doubles gets
// them exactly.
func TestNumbersAreExactInDoubles(t *testing.T) {
	a := goldenSteer()
	a.Flow.RTTMeanNs, a.Flow.RTTMaxNs = 10_000_000_000, 10_000_000_000 // the largest valid RTT
	a.Flow.Probes, a.Flow.Lost = 1<<32-1, 1<<32-1
	a.TimeUnixMs = 253402300799999 // the last millisecond of the year 9999
	steer, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatal(err)
	}
	hello, _ := EncodeHello(goldenHello())
	dropped, _ := EncodeDropped(goldenDropped())
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				walk(path+"."+k, e)
			}
		case []any:
			for _, e := range x {
				walk(path+"[]", e)
			}
		case float64:
			if x != float64(int64(x)) || x < 0 || x >= 1<<53 {
				t.Errorf("%s = %v is not an integer below 2^53", path, x)
			}
		}
	}
	for _, line := range [][]byte{steer, hello, dropped} {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		walk("", m)
	}
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// The UDP source port must be the kernel's rdma_flow_label_to_udp_sport,
// which the service tracer also implements.
func TestUDPSourcePort(t *testing.T) {
	for _, tc := range []struct {
		label uint32
		want  uint16
	}{
		{0x00001, 0xC001},
		{0x03FFF, 0xFFFF},
		{0x04000, 0xC001},
		{0xFFFFF, 0xFFC0},
		{0x12345, 0xE341},
	} {
		if got := UDPSourcePort(tc.label); got != tc.want {
			t.Errorf("UDPSourcePort(%#x) = %#x, want %#x", tc.label, got, tc.want)
		}
	}
	for label := uint32(0); label <= flowLabelMask; label += 257 {
		if got, want := UDPSourcePort(label), servicetrace.UDPSourcePort(label); got != want {
			t.Fatalf("UDPSourcePort(%#x) = %d, the service tracer computes %d", label, got, want)
		}
	}
}

// A message never exceeds MaxLineBytes, whatever the names it carries.
func TestEncodeBounds(t *testing.T) {
	long := strings.Repeat(`"\`, 400) // every byte doubles when escaped
	a := goldenSteer()
	a.Reason, a.Flow.Cause = long, long
	a.Source = Source{RdmaDevice: long, GID: long, Tor: long}
	a.Destination = Destination{GID: long, IP: long, Hostname: long, Tor: long}
	a.Flow.Services = nil
	for i := 0; i < 20; i++ {
		a.Flow.Services = append(a.Flow.Services, long)
	}
	a.Alternates = nil
	for i := uint32(1); i <= 9; i++ {
		a.Alternates = append(a.Alternates, Alternate{FlowLabel: i, UDPSport: UDPSourcePort(i), Origin: long, Probes: 1 << 31, RTTMeanNs: 1 << 62, RTTMaxNs: 1 << 62})
	}
	a.Seq, a.TimeUnixMs = 1<<53, 1<<53
	a.Flow.Probes, a.Flow.Lost, a.Flow.RTTMeanNs, a.Flow.RTTMaxNs = 1<<32-1, 1<<32-1, 1<<63, 1<<63
	before := len(a.Alternates)

	line, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatalf("EncodeAdvisory: %v", err)
	}
	if len(line) > MaxLineBytes {
		t.Fatalf("line is %d bytes, bound is %d", len(line), MaxLineBytes)
	}
	t.Logf("worst-case advisory: %d bytes", len(line))
	if len(a.Alternates) != before {
		t.Error("EncodeAdvisory modified the caller's alternates")
	}
	msg, err := Decode(line)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if n := len(msg.Advisory.Alternates); n != MaxAlternates {
		t.Errorf("%d alternates, want %d", n, MaxAlternates)
	}
	if n := len(msg.Advisory.Flow.Services); n != MaxServices {
		t.Errorf("%d services, want %d", n, MaxServices)
	}
	if !msg.Advisory.Truncated {
		t.Error("an advisory with cut strings and a cut service list does not say so")
	}
}

// The limits of a message are part of the documented format
// (docs/path-healing.md, "Limits"): a consumer sizes its buffers by them.
func TestDocumentedLimits(t *testing.T) {
	if MaxLineBytes != 8192 || MaxAlternates != 4 || MaxStringBytes != 128 || MaxServices != 8 {
		t.Fatalf("limits are %d bytes per line, %d alternates, %d bytes per string, %d services; the documented ones are 8192, 4, 128, 8",
			MaxLineBytes, MaxAlternates, MaxStringBytes, MaxServices)
	}
	// Five alternates are cut to four on the way out and refused on the way in.
	a := goldenSteer()
	a.Alternates = nil
	for label := uint32(1); label <= 5; label++ {
		a.Alternates = append(a.Alternates, Alternate{FlowLabel: label, UDPSport: UDPSourcePort(label), Origin: OriginCandidate})
	}
	line, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Decode(line)
	if err != nil || len(msg.Advisory.Alternates) != 4 {
		t.Fatalf("five alternates were encoded as %d (err %v), want 4", len(msg.Advisory.Alternates), err)
	}
	five := bytes.Replace(line, []byte(`"alternates":[`), []byte(`"alternates":[{"flow_label":5,"udp_sport":49157,"origin":"candidate","probes":0,"rtt_mean_ns":0,"rtt_max_ns":0},`), 1)
	if _, err := Decode(five); err == nil || !strings.Contains(err.Error(), "alternates exceed") {
		t.Errorf("Decode accepted five alternates (err %v)", err)
	}
	// A line of exactly the bound is read, one byte more is refused.
	pad := func(n int) []byte {
		hello, _ := EncodeHello(goldenHello())
		hello = bytes.TrimSuffix(hello, []byte("}\n"))
		filler := n - len(hello) - len(`,"x":""}`) - 1
		return append(hello, []byte(`,"x":"`+strings.Repeat("y", filler)+`"}`+"\n")...)
	}
	if line := pad(8192); len(line) != 8192 {
		t.Fatalf("test line is %d bytes", len(line))
	} else if _, err := Decode(line); err != nil {
		t.Errorf("Decode refused a line of 8192 bytes: %v", err)
	}
	if _, err := Decode(pad(8193)); err == nil {
		t.Error("Decode accepted a line of 8193 bytes")
	}
}

// Every free-form string of an advisory is cleaned and bounded, whichever
// field it is in: one field that is passed through would let a name from
// the kernel or the controller break the framing or a consumer's terminal.
func TestEncodeAdvisoryCleansEveryString(t *testing.T) {
	fields := map[string]func(a *Advisory) *string{
		"source.rdma_device":   func(a *Advisory) *string { return &a.Source.RdmaDevice },
		"source.gid":           func(a *Advisory) *string { return &a.Source.GID },
		"source.tor":           func(a *Advisory) *string { return &a.Source.Tor },
		"destination.gid":      func(a *Advisory) *string { return &a.Destination.GID },
		"destination.ip":       func(a *Advisory) *string { return &a.Destination.IP },
		"destination.hostname": func(a *Advisory) *string { return &a.Destination.Hostname },
		"destination.tor":      func(a *Advisory) *string { return &a.Destination.Tor },
		"reason":               func(a *Advisory) *string { return &a.Reason },
		"flow.cause":           func(a *Advisory) *string { return &a.Flow.Cause },
		"flow.services[0]":     func(a *Advisory) *string { return &a.Flow.Services[0] },
		"flow.services[1]":     func(a *Advisory) *string { return &a.Flow.Services[1] },
		"alternates[0].origin": func(a *Advisory) *string { return &a.Alternates[0].Origin },
		"alternates[1].origin": func(a *Advisory) *string { return &a.Alternates[1].Origin },
	}
	fresh := func() Advisory {
		a := goldenSteer()
		a.Flow.Services = []string{"training", "storage"}
		a.Alternates = append([]Alternate(nil), a.Alternates...)
		return a
	}
	for name, field := range fields {
		// A control character is replaced.
		a := fresh()
		*field(&a) = "a\x1b[31mb\nc"
		line, err := EncodeAdvisory(a)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		msg, err := Decode(line)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := *field(msg.Advisory); got != "a\ufffd[31mb\ufffdc" || msg.Advisory.Truncated {
			t.Errorf("%s: %q (truncated %v), want the control characters replaced and no truncation", name, got, msg.Advisory.Truncated)
		}
		if bytes.ContainsAny(bytes.TrimSuffix(line, []byte("\n")), "\x1b\n") {
			t.Errorf("%s: the line carries a raw control character: %q", name, line)
		}
		// A long string is cut, and the message says so.
		a = fresh()
		*field(&a) = strings.Repeat("n", MaxStringBytes+1)
		line, err = EncodeAdvisory(a)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if msg, err = Decode(line); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := *field(msg.Advisory); len(got) != MaxStringBytes || !msg.Advisory.Truncated {
			t.Errorf("%s: %d bytes (truncated %v), want %d bytes and the truncation marked", name, len(got), msg.Advisory.Truncated, MaxStringBytes)
		}
	}
}

// The "truncated" field is set exactly when something was cut.
func TestTruncatedMark(t *testing.T) {
	services := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("service-%d", i)
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		mutate func(a *Advisory)
		want   bool
	}{
		{"nothing cut", func(a *Advisory) {}, false},
		{"a host name of exactly the bound", func(a *Advisory) { a.Destination.Hostname = strings.Repeat("h", MaxStringBytes) }, false},
		{"a host name one byte over the bound", func(a *Advisory) { a.Destination.Hostname = strings.Repeat("h", MaxStringBytes+1) }, true},
		{"a two-byte character across the bound", func(a *Advisory) { a.Destination.Hostname = strings.Repeat("h", MaxStringBytes-1) + "é" }, true},
		{"replaced characters only", func(a *Advisory) { a.Destination.Hostname = "node\u202eb001" }, false},
		{"as many services as the bound", func(a *Advisory) { a.Flow.Services = services(MaxServices) }, false},
		{"one service more than the bound", func(a *Advisory) { a.Flow.Services = services(MaxServices + 1) }, true},
	} {
		a := goldenSteer()
		tc.mutate(&a)
		line, err := EncodeAdvisory(a)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		msg, err := Decode(line)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if msg.Advisory.Truncated != tc.want {
			t.Errorf("%s: truncated = %v, want %v", tc.name, msg.Advisory.Truncated, tc.want)
		}
		if n := len(msg.Advisory.Flow.Services); n > MaxServices {
			t.Errorf("%s: %d services", tc.name, n)
		}
	}
	for _, tc := range []struct {
		id   string
		want bool
	}{{"node-a001", false}, {strings.Repeat("a", MaxStringBytes), false}, {strings.Repeat("a", MaxStringBytes+1), true}} {
		h := goldenHello()
		h.AgentID = tc.id
		line, err := EncodeHello(h)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := Decode(line)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Hello.Truncated != tc.want || len(msg.Hello.AgentID) > MaxStringBytes {
			t.Errorf("hello with an agent ID of %d bytes: truncated = %v, %d bytes; want %v", len(tc.id), msg.Hello.Truncated, len(msg.Hello.AgentID), tc.want)
		}
	}
}

func TestCleanString(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		cut      bool
	}{
		{"node-a001", "node-a001", false},
		{"", "", false},
		{"a\nb\x00c\x7f", "a\ufffdb\ufffdc\ufffd", false},
		{"bad\xff\xfeutf8", "bad\ufffd\ufffdutf8", false},
		// C1 controls: U+0085 is a line break, U+009B starts a terminal
		// escape sequence like ESC [.
		{"a\u0085b\u009b31mc", "a\ufffdb\ufffd31mc", false},
		// Format characters: right-to-left override, byte order mark,
		// zero-width space, soft hyphen.
		{"evil\u202etxt.exe", "evil\ufffdtxt.exe", false},
		{"\ufeffnode", "\ufffdnode", false},
		{"no\u200bde\u00ad", "no\ufffdde\ufffd", false},
		// Line and paragraph separators.
		{"a\u2028b\u2029c", "a\ufffdb\ufffdc", false},
		// Letters outside ASCII are kept.
		{"nœud-é01", "nœud-é01", false},
		{"ノード01", "ノード01", false},
		{strings.Repeat("x", MaxStringBytes), strings.Repeat("x", MaxStringBytes), false},
		{strings.Repeat("x", 200), strings.Repeat("x", MaxStringBytes), true},
		{strings.Repeat("é", 100), strings.Repeat("é", MaxStringBytes/2), true},
		{strings.Repeat("é", MaxStringBytes/2), strings.Repeat("é", MaxStringBytes/2), false},
	} {
		got, cut := cleanString(tc.in)
		if got != tc.want || cut != tc.cut {
			t.Errorf("cleanString(%q) = %q, cut %v; want %q, cut %v", tc.in, got, cut, tc.want, tc.cut)
		}
		if !utf8.ValidString(got) || len(got) > MaxStringBytes {
			t.Errorf("cleanString(%q) is invalid or too long: %q", tc.in, got)
		}
	}
	// Whatever the input, no unsafe character is left: one that a terminal
	// or a log viewer would act on must not reach a consumer.
	for r := rune(0); r <= 0x2100; r++ {
		got, _ := cleanString("a" + string(r) + "b")
		for _, c := range got {
			if c != utf8.RuneError && unsafeRune(c) {
				t.Fatalf("cleanString left U+%04X in %q", c, got)
			}
		}
		if unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x2028 || r == 0x2029 {
			if got != "a\ufffdb" {
				t.Fatalf("cleanString kept U+%04X: %q", r, got)
			}
		}
	}
	// A newline in a name must never split a message into two lines, and no
	// raw control or format character goes out in a line.
	a := goldenSteer()
	a.Destination.Hostname = "node\nb\u0085\u009b\u202e\ufeff\u2028001"
	line, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(line, []byte("\n")) != 1 {
		t.Errorf("a newline in a name broke the framing: %q", line)
	}
	for _, r := range string(bytes.TrimSuffix(line, []byte("\n"))) {
		if r != utf8.RuneError && unsafeRune(r) {
			t.Errorf("the line carries U+%04X: %q", r, line)
		}
	}
}

func TestEncodeRejectsInvalidAdvisories(t *testing.T) {
	for name, mutate := range map[string]func(*Advisory){
		"zero flow label": func(a *Advisory) { a.Flow.FlowLabel, a.Flow.UDPSport = 0, UDPSourcePort(0) },
		"flow label above 20 bits": func(a *Advisory) {
			a.Flow.FlowLabel, a.Flow.UDPSport = 1<<20|0x12345, UDPSourcePort(1<<20|0x12345)
		},
		"alternate label above 20 bits": func(a *Advisory) {
			a.Alternates[0].FlowLabel, a.Alternates[0].UDPSport = 1<<20|0x777, UDPSourcePort(1<<20|0x777)
		},
		"port not derived":        func(a *Advisory) { a.Flow.UDPSport++ },
		"lost above probes":       func(a *Advisory) { a.Flow.Lost = a.Flow.Probes + 1 },
		"steer without alternate": func(a *Advisory) { a.Alternates = nil },
		"none with alternate":     func(a *Advisory) { a.Advice = AdviceNone },
		"unknown advice":          func(a *Advisory) { a.Advice = "reroute" },
		"alternate on flow's port": func(a *Advisory) {
			a.Alternates[0].FlowLabel, a.Alternates[0].UDPSport = a.Flow.FlowLabel, a.Flow.UDPSport
		},
		"alternates share a port": func(a *Advisory) { a.Alternates[1] = a.Alternates[0] },
		"zero alternate label":    func(a *Advisory) { a.Alternates[0].FlowLabel, a.Alternates[0].UDPSport = 0, UDPSourcePort(0) },
		"zero windows":            func(a *Advisory) { a.Evidence.Windows = 0 },
		"labels do not add up":    func(a *Advisory) { a.Evidence.HealthyLabels++ },
	} {
		a := goldenSteer()
		a.Alternates = append([]Alternate(nil), a.Alternates...)
		mutate(&a)
		if _, err := EncodeAdvisory(a); err == nil {
			t.Errorf("%s: EncodeAdvisory accepted an invalid advisory", name)
		}
	}
}

func TestDecode(t *testing.T) {
	steer, _ := EncodeAdvisory(goldenSteer())
	edit := func(old, new string) []byte {
		if !bytes.Contains(steer, []byte(old)) {
			t.Fatalf("golden advisory does not contain %q", old)
		}
		return bytes.Replace(steer, []byte(old), []byte(new), 1)
	}
	tests := []struct {
		name    string
		line    []byte
		wantErr error  // errors.Is target, or nil
		wantMsg string // substring of the error; "" for success
	}{
		{"steer", steer, nil, ""},
		{"without trailing newline", bytes.TrimSuffix(steer, []byte("\n")), nil, ""},
		{"unknown fields are ignored", edit(`"seq":7`, `"seq":7,"future_field":{"x":[1,2]}`), nil, ""},
		{"unknown reason passes", edit(ReasonHealthyAlternates, "a_reason_of_a_later_revision"), nil, ""},
		{"unknown origin passes", edit(OriginCandidate, "a_later_origin"), nil, ""},
		{"unknown type", edit(`"type":"advisory"`, `"type":"heartbeat"`), ErrUnknownType, "heartbeat"},
		{"other major version", edit(`"version":1`, `"version":2`), ErrVersion, "2"},
		{"other schema", edit(Schema, "something.else"), nil, "schema"},
		{"unknown advice", edit(`"advice":"steer"`, `"advice":"reroute"`), nil, "unknown advice"},
		{"zero flow label", edit(`"flow_label":74565`, `"flow_label":0`), nil, "flow label"},
		{"port not derived from the label", edit(`"udp_sport":58177`, `"udp_sport":58178`), nil, "does not match"},
		{"not JSON", []byte("advice: steer\n"), nil, "not a JSON object"},
		{"JSON array", []byte("[1,2]\n"), nil, "not a JSON object"},
		{"empty", nil, nil, "not a JSON object"},
		{"too long", append(bytes.Repeat([]byte(" "), MaxLineBytes), steer...), nil, "exceeds"},
		{"negative probes", edit(`"probes":30,"lost":30`, `"probes":-1,"lost":0`), nil, "advisory"},
		{"dropped with count 0", []byte(`{"schema":"rpingmesh.path_healing","version":1,"type":"dropped","count":0}`), nil, "count"},
		{"hello without window", []byte(`{"schema":"rpingmesh.path_healing","version":1,"type":"hello","agent_id":"node-a001"}`), nil, "window_ms"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := Decode(tc.line)
			switch {
			case tc.wantErr == nil && tc.wantMsg == "":
				if err != nil {
					t.Fatalf("Decode: %v", err)
				}
				if msg.Advisory == nil {
					t.Fatal("no advisory decoded")
				}
			case err == nil:
				t.Fatalf("Decode accepted %q", tc.line)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("error %v is not %v", err, tc.wantErr)
			case !strings.Contains(err.Error(), tc.wantMsg):
				t.Fatalf("error %q does not contain %q", err, tc.wantMsg)
			}
		})
	}
	if got := UDPSourcePort(74565); got != 58177 {
		t.Fatalf("the test's port literal is stale: UDPSourcePort(74565) = %d", got)
	}
}

// The "truncated" field was added after the first release of version 1. A
// message without it, as an older agent sends it, decodes as not truncated:
// within a version fields are only added, and a missing one has its zero
// value.
func TestDecodeWithoutTheTruncatedField(t *testing.T) {
	for _, file := range []string{"advisory_steer.json", "advisory_none.json", "hello.json"} {
		line, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		const field = `,"truncated":false`
		if bytes.Count(line, []byte(field)) != 1 {
			t.Fatalf("%s: the golden line does not carry %s once", file, field)
		}
		want, err := Decode(line)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(bytes.Replace(line, []byte(field), nil, 1))
		if err != nil {
			t.Fatalf("%s without the field: %v", file, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s without the field decodes to %+v, want %+v", file, got, want)
		}
	}
}

// The examples of docs/path-healing.md are the golden bytes, and the limits
// it states are the ones of this package: a document that drifts from the
// format misleads the people who write consumers.
func TestDocumentMatchesTheFormat(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "path-healing.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"hello.json", "advisory_steer.json", "dropped.json"} {
		line, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(doc, bytes.TrimSuffix(line, []byte("\n"))) {
			t.Errorf("docs/path-healing.md does not carry the bytes of testdata/%s as its example", file)
		}
	}
	for _, statement := range []string{
		fmt.Sprintf("A line has at most %d bytes", MaxLineBytes),
		fmt.Sprintf("A string has at most %d bytes", MaxStringBytes),
		fmt.Sprintf("`flow.services` has at most %d names", MaxServices),
		fmt.Sprintf("`alternates` has at most %d entries", MaxAlternates),
	} {
		if !bytes.Contains(doc, []byte(statement)) {
			t.Errorf("docs/path-healing.md does not state: %s", statement)
		}
	}
}

// The characters that an HTML-aware encoder would escape go out as they
// are: an escape makes a string six times as long, and the bound of a line
// is computed with at most twice.
func TestEncodeKeepsHTMLCharacters(t *testing.T) {
	a := goldenSteer()
	a.Destination.Hostname = "a<b>&c"
	line, err := EncodeAdvisory(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(line, []byte(`"hostname":"a<b>&c"`)) {
		t.Errorf("the host name was escaped: %s", line)
	}
}

// encode refuses a message above the bound of a line. The bounds of the
// strings and lists make that unreachable for the messages of this
// package; the check is what keeps the promise if one of them is missed.
func TestEncodeRefusesAnOverlongLine(t *testing.T) {
	type big struct {
		X string `json:"x"`
	}
	fits := MaxLineBytes - len(`{"x":""}`) - 1 // the newline
	if line, err := encode(big{strings.Repeat("y", fits)}); err != nil || len(line) != MaxLineBytes {
		t.Errorf("a message of exactly the bound: %d bytes, err %v", len(line), err)
	}
	if _, err := encode(big{strings.Repeat("y", fits+1)}); err == nil {
		t.Error("encode accepted a message one byte above the bound")
	}
}
