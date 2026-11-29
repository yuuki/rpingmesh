package pathheal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The event stream is a compatibility contract (AGENTS.md, "Compatibility
// contracts"): other software parses it. Within one Version, fields are only
// added and enumerations only gain values; see docs/path-healing.md.
//
// Every number in a message is an integer below 2^53, so a parser that
// reads JSON numbers as doubles (JavaScript, jq) reads it exactly. That is
// why the timestamps are in milliseconds and not in nanoseconds.
const (
	// Schema names the stream; every message carries it.
	Schema = "rpingmesh.path_healing"
	// Version is the major version of the stream. A change that removes,
	// renames or retypes a field, or changes the meaning of one, increments
	// it.
	Version = 1

	// MaxLineBytes bounds one message, its trailing newline included, so a
	// consumer can read with a fixed buffer.
	MaxLineBytes = 8192
	// MaxAlternates bounds the alternates of one advisory.
	MaxAlternates = 4
	// MaxStringBytes bounds every free-form string (names, addresses) and
	// MaxServices the service list, which together keep a message below
	// MaxLineBytes. A message in which a string or the service list was cut
	// says so in its "truncated" field.
	MaxStringBytes = 128
	MaxServices    = 8
)

// Message types.
const (
	TypeHello    = "hello"
	TypeAdvisory = "advisory"
	TypeDropped  = "dropped"
)

// Advice values of an advisory.
const (
	// AdviceSteer: the flow's path is degraded and Alternates lists flow
	// labels to the same destination that were healthy over the same windows.
	AdviceSteer = "steer"
	// AdviceNone: the flow's path is degraded but moving it is not advised;
	// Reason says why.
	AdviceNone = "none"
)

// Reason values of an advisory.
const (
	// ReasonHealthyAlternates accompanies AdviceSteer.
	ReasonHealthyAlternates = "healthy_alternates"
	// ReasonNoAlternateEvidence: no other flow label to the destination has
	// enough probes in the evaluated windows.
	ReasonNoAlternateEvidence = "no_alternate_evidence"
	// ReasonPathTableFull: the labels that were measured do not justify a
	// steer, and the agent could probe no candidate labels toward the
	// destination because its path table had no room for them:
	// path_healing_max_paths was reached, or the bound of labels per
	// destination. The evidence counts say what was measured; they are no
	// diagnosis of the fault.
	ReasonPathTableFull = "path_table_full"
	// ReasonNoHealthyAlternate: other flow labels were measured and none is
	// healthy. The fault is then not one ECMP member: it is at the
	// destination, at the source, or on a link both ends share.
	ReasonNoHealthyAlternate = "no_healthy_alternate"
	// ReasonTooFewHealthyAlternates: fewer healthy labels than the
	// configured minimum, or the healthy ones were degraded too recently.
	ReasonTooFewHealthyAlternates = "too_few_healthy_alternates"
	// ReasonNotPathSpecific: loss or delay is scattered over the measured
	// labels instead of confined to some of them, so it does not follow the
	// ECMP hash.
	ReasonNotPathSpecific = "not_path_specific"
)

// Cause values of the degraded flow.
const (
	CauseLoss       = "loss"
	CauseRTT        = "rtt"
	CauseLossAndRTT = "loss_and_rtt"
)

// Origin values of an alternate: what the agent probed the label for.
const (
	// OriginServiceFlow: another traced service flow uses the label.
	OriginServiceFlow = "service_flow"
	// OriginCandidate: the agent probed the label to find an alternate.
	OriginCandidate = "candidate"
	// OriginPinglist: a cluster-monitoring probe used the label.
	OriginPinglist = "pinglist"
)

// Hello is the first message on every connection.
type Hello struct {
	Schema  string `json:"schema"`
	Version int    `json:"version"`
	Type    string `json:"type"`
	// TimeUnixMs is the wall-clock time in milliseconds since the Unix
	// epoch, here and in the other messages.
	TimeUnixMs int64  `json:"time_unix_ms"`
	AgentID    string `json:"agent_id"`
	// WindowMs, DegradedWindows and CooldownMs are the engine's settings: an
	// advisory rests on DegradedWindows consecutive windows of WindowMs, and
	// after an advisory to steer the flow gets no further one for
	// CooldownMs.
	WindowMs        int64 `json:"window_ms"`
	DegradedWindows int   `json:"degraded_windows"`
	CooldownMs      int64 `json:"cooldown_ms"`
	// Truncated is true when AgentID was cut to MaxStringBytes.
	Truncated bool `json:"truncated"`
}

// Dropped tells a consumer that Count advisories were not delivered to it
// because its queue was full. It precedes the next delivered message.
type Dropped struct {
	Schema     string `json:"schema"`
	Version    int    `json:"version"`
	Type       string `json:"type"`
	TimeUnixMs int64  `json:"time_unix_ms"`
	Count      uint64 `json:"count"`
}

// Advisory reports one traced service flow whose path is degraded.
type Advisory struct {
	Schema  string `json:"schema"`
	Version int    `json:"version"`
	Type    string `json:"type"`
	// Seq increases by one per advisory of an agent process, whoever is
	// connected.
	Seq        uint64 `json:"seq"`
	TimeUnixMs int64  `json:"time_unix_ms"`
	Advice     string `json:"advice"`
	Reason     string `json:"reason"`

	Source      Source      `json:"source"`
	Destination Destination `json:"destination"`
	Flow        Flow        `json:"flow"`
	// Alternates is empty unless Advice is AdviceSteer. Every one of them is
	// healthy; their order differs from flow to flow (see offer).
	Alternates []Alternate `json:"alternates"`
	Evidence   Evidence    `json:"evidence"`
	// Truncated is true when a string of the message was cut to
	// MaxStringBytes or the service list to MaxServices names.
	Truncated bool `json:"truncated"`
}

// Source is the local RNIC the flow leaves from.
type Source struct {
	RdmaDevice string `json:"rdma_device"`
	GID        string `json:"gid"`
	Tor        string `json:"tor"`
}

// Destination is the remote RNIC of the flow.
type Destination struct {
	GID      string `json:"gid"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	Tor      string `json:"tor"`
}

// Flow is the degraded flow and what was measured on its path over the
// evaluated windows.
type Flow struct {
	// FlowLabel is the 20-bit effective flow label of the flow and UDPSport
	// the RoCEv2 UDP source port the kernel derives from it.
	FlowLabel uint32 `json:"flow_label"`
	UDPSport  uint16 `json:"udp_sport"`
	// Services are the configured service names of the flow's queue pairs
	// (service_tracing_service_labels); empty without that configuration.
	Services  []string `json:"services"`
	Cause     string   `json:"cause"`
	Probes    uint32   `json:"probes"`
	Lost      uint32   `json:"lost"`
	RTTMeanNs uint64   `json:"rtt_mean_ns"`
	RTTMaxNs  uint64   `json:"rtt_max_ns"`
}

// Alternate is a flow label to the same destination, from the same local
// RNIC, that had no loss and no slow probe in every evaluated window.
type Alternate struct {
	FlowLabel uint32 `json:"flow_label"`
	UDPSport  uint16 `json:"udp_sport"`
	Origin    string `json:"origin"`
	Probes    uint32 `json:"probes"`
	RTTMeanNs uint64 `json:"rtt_mean_ns"`
	RTTMaxNs  uint64 `json:"rtt_max_ns"`
}

// Evidence summarizes what the verdict rests on.
type Evidence struct {
	WindowMs int64 `json:"window_ms"`
	Windows  int   `json:"windows"`
	// UntilUnixMs is the end of the newest evaluated window. It is earlier
	// than TimeUnixMs by the time a lost probe takes to be reported.
	UntilUnixMs int64 `json:"until_unix_ms"`
	// MeasuredLabels counts the other flow labels to the destination with
	// enough probes in every evaluated window; Healthy, Degraded and Mixed
	// partition them. A mixed label had loss or slow probes without being
	// degraded in every window.
	MeasuredLabels int `json:"measured_labels"`
	HealthyLabels  int `json:"healthy_labels"`
	DegradedLabels int `json:"degraded_labels"`
	MixedLabels    int `json:"mixed_labels"`
}

// UDPSourcePort is the kernel's rdma_flow_label_to_udp_sport(): the RoCEv2
// UDP source port derived from a 20-bit flow label. Two labels with the same
// port are the same path on a fabric that hashes the UDP 5-tuple.
func UDPSourcePort(flowLabel uint32) uint16 {
	low := flowLabel & 0x03FFF
	high := flowLabel & 0xFC000
	low ^= high >> 14
	return uint16(low | 0xC000)
}

// flowLabelMask is the width of the flow label.
const flowLabelMask = 0xFFFFF

// unsafeRune reports whether r must not reach a consumer, its log or its
// operator's terminal as it is:
//   - a byte sequence that is not valid UTF-8;
//   - a control character (category Cc): the C0 controls, DEL and the C1
//     controls, among them the line breaks LF and U+0085 and the terminal
//     escape introducers ESC and U+009B;
//   - a format character (Cf): the bidirectional controls such as U+202E,
//     which change the order in which a reader sees the text, the byte
//     order mark, the zero-width characters;
//   - a line or paragraph separator (Zl, Zp).
func unsafeRune(r rune) bool {
	return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// cleanString makes s safe and bounded for a message: every unsafe rune (see
// unsafeRune) becomes U+FFFD, and the result is cut to MaxStringBytes on a
// rune boundary. It reports whether it cut s. Names reach the agent from the
// kernel and the controller, which accept arbitrary bytes.
func cleanString(s string) (string, bool) {
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c >= utf8.RuneSelf {
			clean = false
			break
		}
	}
	if clean && len(s) <= MaxStringBytes {
		return s, false
	}
	var b strings.Builder
	for _, r := range s {
		if unsafeRune(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > MaxStringBytes {
			return b.String(), true
		}
		b.WriteRune(r)
	}
	return b.String(), false
}

// cleaner cleans the strings of one message and remembers whether it cut
// any of them.
type cleaner struct {
	truncated bool
}

func (c *cleaner) str(s string) string {
	out, cut := cleanString(s)
	c.truncated = c.truncated || cut
	return out
}

// list cleans the first MaxServices strings of in and drops the others.
func (c *cleaner) list(in []string) []string {
	if len(in) > MaxServices {
		in = in[:MaxServices]
		c.truncated = true
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, c.str(s))
	}
	return out
}

// encode renders v as one line of JSON ending in a newline. HTML escaping is
// off so that a string grows at most twofold, which keeps the bound.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if buf.Len() > MaxLineBytes {
		return nil, fmt.Errorf("message of %d bytes exceeds the %d byte bound", buf.Len(), MaxLineBytes)
	}
	return buf.Bytes(), nil
}

// EncodeHello renders a hello message as one line.
func EncodeHello(h Hello) ([]byte, error) {
	h.Schema, h.Version, h.Type = Schema, Version, TypeHello
	var c cleaner
	h.AgentID = c.str(h.AgentID)
	h.Truncated = c.truncated
	return encode(h)
}

// EncodeDropped renders a dropped notice as one line.
func EncodeDropped(d Dropped) ([]byte, error) {
	d.Schema, d.Version, d.Type = Schema, Version, TypeDropped
	return encode(d)
}

// EncodeAdvisory renders an advisory as one line. It fills the envelope,
// bounds every string and list, and never emits a null list.
func EncodeAdvisory(a Advisory) ([]byte, error) {
	a.Schema, a.Version, a.Type = Schema, Version, TypeAdvisory
	var c cleaner
	a.Source.RdmaDevice = c.str(a.Source.RdmaDevice)
	a.Source.GID = c.str(a.Source.GID)
	a.Source.Tor = c.str(a.Source.Tor)
	a.Destination.GID = c.str(a.Destination.GID)
	a.Destination.IP = c.str(a.Destination.IP)
	a.Destination.Hostname = c.str(a.Destination.Hostname)
	a.Destination.Tor = c.str(a.Destination.Tor)
	a.Reason = c.str(a.Reason)
	a.Flow.Cause = c.str(a.Flow.Cause)
	a.Flow.Services = c.list(a.Flow.Services)
	if len(a.Alternates) > MaxAlternates {
		a.Alternates = a.Alternates[:MaxAlternates]
	}
	// A copy, so the caller's slice is never modified, and never null.
	a.Alternates = append([]Alternate{}, a.Alternates...)
	for i := range a.Alternates {
		a.Alternates[i].Origin = c.str(a.Alternates[i].Origin)
	}
	a.Truncated = c.truncated
	if err := a.validate(); err != nil {
		return nil, err
	}
	return encode(a)
}

// Message is one decoded line: exactly one of the pointers is set, the one
// Type names.
type Message struct {
	Type     string
	Hello    *Hello
	Advisory *Advisory
	Dropped  *Dropped
}

// ErrUnknownType is returned by Decode for a well-formed message of a type
// this version does not know. A consumer skips such a line: a later minor
// revision may add message types.
var ErrUnknownType = errors.New("unknown message type")

// ErrVersion is returned by Decode for a message of another major version.
var ErrVersion = errors.New("unsupported schema version")

// Decode parses and validates one line of the stream (with or without its
// trailing newline). It ignores fields it does not know, as every consumer
// must, and rejects a message whose known fields are out of range, so a
// consumer built on it never acts on a malformed advisory.
func Decode(line []byte) (Message, error) {
	if len(line) > MaxLineBytes {
		return Message{}, fmt.Errorf("line of %d bytes exceeds the %d byte bound", len(line), MaxLineBytes)
	}
	var env struct {
		Schema  string `json:"schema"`
		Version int    `json:"version"`
		Type    string `json:"type"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		return Message{}, fmt.Errorf("not a JSON object: %w", err)
	}
	if env.Schema != Schema {
		return Message{}, fmt.Errorf("schema %q is not %q", env.Schema, Schema)
	}
	if env.Version != Version {
		return Message{}, fmt.Errorf("%w: %d (this decoder reads %d)", ErrVersion, env.Version, Version)
	}
	msg := Message{Type: env.Type}
	switch env.Type {
	case TypeHello:
		msg.Hello = new(Hello)
		if err := json.Unmarshal(line, msg.Hello); err != nil {
			return Message{}, fmt.Errorf("hello: %w", err)
		}
		if msg.Hello.WindowMs <= 0 || msg.Hello.DegradedWindows <= 0 || msg.Hello.CooldownMs < 0 {
			return Message{}, errors.New("hello: window_ms and degraded_windows must be positive and cooldown_ms non-negative")
		}
	case TypeDropped:
		msg.Dropped = new(Dropped)
		if err := json.Unmarshal(line, msg.Dropped); err != nil {
			return Message{}, fmt.Errorf("dropped: %w", err)
		}
		if msg.Dropped.Count == 0 {
			return Message{}, errors.New("dropped: count must be positive")
		}
	case TypeAdvisory:
		msg.Advisory = new(Advisory)
		if err := json.Unmarshal(line, msg.Advisory); err != nil {
			return Message{}, fmt.Errorf("advisory: %w", err)
		}
		if err := msg.Advisory.validate(); err != nil {
			return Message{}, fmt.Errorf("advisory: %w", err)
		}
	default:
		return Message{}, fmt.Errorf("%w: %q", ErrUnknownType, env.Type)
	}
	return msg, nil
}

// validate checks the invariants of an advisory that a consumer relies on.
// Unknown Reason, Cause and Origin values pass: those enumerations may grow
// within a version. An unknown Advice does not: a consumer must never steer
// on a value it does not understand.
func (a *Advisory) validate() error {
	if err := validLabel("flow", a.Flow.FlowLabel, a.Flow.UDPSport); err != nil {
		return err
	}
	if a.Flow.Lost > a.Flow.Probes {
		return fmt.Errorf("flow: lost %d exceeds probes %d", a.Flow.Lost, a.Flow.Probes)
	}
	if len(a.Alternates) > MaxAlternates {
		return fmt.Errorf("%d alternates exceed the bound of %d", len(a.Alternates), MaxAlternates)
	}
	switch a.Advice {
	case AdviceSteer:
		if len(a.Alternates) == 0 {
			return errors.New("advice steer without an alternate")
		}
	case AdviceNone:
		if len(a.Alternates) != 0 {
			return errors.New("advice none with alternates")
		}
	default:
		return fmt.Errorf("unknown advice %q", a.Advice)
	}
	seen := map[uint16]bool{a.Flow.UDPSport: true}
	for i, alt := range a.Alternates {
		if err := validLabel(fmt.Sprintf("alternate %d", i), alt.FlowLabel, alt.UDPSport); err != nil {
			return err
		}
		if seen[alt.UDPSport] {
			return fmt.Errorf("alternate %d repeats UDP source port %d", i, alt.UDPSport)
		}
		seen[alt.UDPSport] = true
	}
	if a.Evidence.WindowMs <= 0 || a.Evidence.Windows <= 0 {
		return errors.New("evidence: window_ms and windows must be positive")
	}
	e := a.Evidence
	if e.MeasuredLabels < 0 || e.HealthyLabels < 0 || e.DegradedLabels < 0 || e.MixedLabels < 0 ||
		e.HealthyLabels+e.DegradedLabels+e.MixedLabels != e.MeasuredLabels {
		return errors.New("evidence: healthy, degraded and mixed labels must partition the measured labels")
	}
	return nil
}

// validLabel checks a flow label and the UDP source port published with it.
// A zero label is rejected: a queue pair with flow label zero gets a port
// derived from its queue pair numbers, so zero names no path.
func validLabel(what string, label uint32, sport uint16) error {
	if label == 0 || label > flowLabelMask {
		return fmt.Errorf("%s: flow label %d is outside 1..%d", what, label, flowLabelMask)
	}
	if want := UDPSourcePort(label); sport != want {
		return fmt.Errorf("%s: UDP source port %d does not match flow label %d (want %d)", what, sport, label, want)
	}
	return nil
}
