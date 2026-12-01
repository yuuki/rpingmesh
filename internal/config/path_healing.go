package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/spf13/viper"
	"github.com/yuuki/rpingmesh/internal/probe"
)

// Defaults for ECMP path healing (docs/design/ecmp-path-healing.md). The
// feature is opt-in and builds on service tracing: the agent watches the
// probes it sends along traced service flows and, when a flow's path stays
// degraded while other flow labels to the same remote RNIC stay healthy,
// publishes an advisory on a local Unix socket for the owner of the queue
// pair to act on. The agent never changes a queue pair itself.
const (
	DefaultPathHealingEnabled    = false
	DefaultPathHealingSocketPath = "/run/rpingmesh/path-healing.sock"
	DefaultPathHealingSocketMode = "0660"
	// A verdict needs DegradedWindows consecutive windows of WindowSec, each
	// with MinProbesPerWindow probes on the path.
	DefaultPathHealingWindowSec          = 10
	DefaultPathHealingDegradedWindows    = 3
	DefaultPathHealingMinProbesPerWindow = 5
	// A window is degraded from this share of lost probes (and at least two
	// lost), or when at least half of its probes reach DegradedRTTNs. A
	// healthy window has no lost probe and none above HealthyRTTNs; the gap
	// between the two RTT thresholds keeps a path near one of them from
	// flapping.
	DefaultPathHealingLossRatioThreshold = 0.1
	DefaultPathHealingDegradedRTTNs      = 500_000
	DefaultPathHealingHealthyRTTNs       = 250_000
	// An advisory to steer names at least this many healthy alternates.
	DefaultPathHealingMinHealthyAlternates = 2
	// After an advisory to steer, the flow and the labels it was offered
	// get no further advisory for this time; a flow label that was degraded
	// is not offered as an alternate for as long.
	DefaultPathHealingCooldownSec = 300
	// Extra flow labels probed toward the remote RNIC of a degraded flow,
	// and the aggregate rate per local RNIC of those probes.
	DefaultPathHealingCandidateLabels             = 4
	DefaultPathHealingCandidateProbeRatePerSecond = 100
	// Bound on the (local RNIC, remote RNIC, flow label) paths tracked.
	DefaultPathHealingMaxPaths = 4096
)

// Ranges of the path healing keys (see validatePathHealing).
const (
	MinPathHealingWindowSec = 5
	MaxPathHealingWindowSec = 300
	// One degraded window is not a pattern, and the engine keeps a ring of
	// windows per path whose length grows with this value.
	MinPathHealingDegradedWindows = 2
	MaxPathHealingDegradedWindows = 10
	MinPathHealingMinProbes       = 3
	MaxPathHealingMinProbes       = 1000
	// An advisory lists at most four alternates (pathheal.MaxAlternates).
	MaxPathHealingMinHealthyAlternates = 4
	// The cool-down is the protection against advice that sends a consumer
	// back and forth, so it has a floor.
	MinPathHealingCooldownSec     = 60
	MaxPathHealingCooldownSec     = 86400
	MaxPathHealingCandidateLabels = 16
	MaxPathHealingCandidateRate   = 10000
	MinPathHealingMaxPaths        = 16
	// The engine's memory and the work of one window grow with the tracked
	// paths. At this bound they were measured at 98 MiB and under half a
	// second (see docs/design/ecmp-path-healing.md, "Bounds").
	MaxPathHealingMaxPaths = 65536
	// MaxPathHealingSocketPathLen is the longest Unix socket path the kernel
	// accepts (pathheal.MaxSocketPathLen; a test pins the two together).
	MaxPathHealingSocketPathLen = 107
)

// socketModePattern accepts three octal digits with an optional leading
// zero: "660" and "0660".
var socketModePattern = regexp.MustCompile(`^0?[0-7]{3}$`)

// pathHealingSocketMode reads path_healing_socket_mode as a string. A YAML
// file that writes the mode without quotes yields a number, and which
// number depends on the YAML dialect (0660 is 432 in YAML 1.1 and 660 in
// YAML 1.2), so a number is rejected instead of guessed at: a wrong guess
// would silently change who may read the events.
func pathHealingSocketMode(v *viper.Viper) (string, error) {
	const key = "path_healing_socket_mode"
	raw := v.Get(key)
	mode, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a quoted octal string such as \"0660\", got the number %v", key, raw)
	}
	return mode, nil
}

// validatePathHealing checks the path healing keys. Nothing is checked while
// the feature is disabled, so a disabled feature never blocks startup over a
// knob it does not use.
func (c *AgentConfig) validatePathHealing() error {
	if !c.PathHealingEnabled {
		return nil
	}
	// The engine judges the probes sent along traced service flows; without
	// service tracing there are none.
	if !c.ServiceTracingEnabled {
		return fmt.Errorf("path_healing_enabled requires service_tracing_enabled")
	}
	if err := c.validatePathHealingSocket(); err != nil {
		return err
	}
	for _, r := range []struct {
		key      string
		val      int64
		min, max int64
	}{
		{"path_healing_window_sec", int64(c.PathHealingWindowSec), MinPathHealingWindowSec, MaxPathHealingWindowSec},
		{"path_healing_degraded_windows", int64(c.PathHealingDegradedWindows), MinPathHealingDegradedWindows, MaxPathHealingDegradedWindows},
		{"path_healing_min_probes_per_window", int64(c.PathHealingMinProbesPerWindow), MinPathHealingMinProbes, MaxPathHealingMinProbes},
		{"path_healing_min_healthy_alternates", int64(c.PathHealingMinHealthyAlternates), 1, MaxPathHealingMinHealthyAlternates},
		{"path_healing_cooldown_sec", int64(c.PathHealingCooldownSec), MinPathHealingCooldownSec, MaxPathHealingCooldownSec},
		{"path_healing_candidate_labels", int64(c.PathHealingCandidateLabels), 0, MaxPathHealingCandidateLabels},
		{"path_healing_max_paths", int64(c.PathHealingMaxPaths), MinPathHealingMaxPaths, MaxPathHealingMaxPaths},
	} {
		if r.val < r.min || r.val > r.max {
			return fmt.Errorf("%s must be between %d and %d when path_healing_enabled, got: %d", r.key, r.min, r.max, r.val)
		}
	}
	if c.PathHealingLossRatioThreshold <= 0 || c.PathHealingLossRatioThreshold > 1 {
		return fmt.Errorf("path_healing_loss_ratio_threshold must be in (0, 1] when path_healing_enabled, got: %g", c.PathHealingLossRatioThreshold)
	}
	return c.validatePathHealingRTTAndCandidates()
}

// validatePathHealingSocket checks the socket path and mode.
func (c *AgentConfig) validatePathHealingSocket() error {
	path := c.PathHealingSocketPath
	switch {
	case !filepath.IsAbs(path) || filepath.Clean(path) != path:
		return fmt.Errorf("path_healing_socket_path must be a clean absolute path, got: %q", path)
	case len(path) > MaxPathHealingSocketPathLen:
		return fmt.Errorf("path_healing_socket_path is %d bytes, a Unix socket path holds at most %d", len(path), MaxPathHealingSocketPathLen)
	}
	if !socketModePattern.MatchString(c.PathHealingSocketMode) {
		return fmt.Errorf("path_healing_socket_mode must be three octal digits such as \"0660\", got: %q", c.PathHealingSocketMode)
	}
	return nil
}

// validatePathHealingRTTAndCandidates checks the RTT thresholds and the
// candidate probing keys, which depend on each other.
func (c *AgentConfig) validatePathHealingRTTAndCandidates() error {
	// 0 disables the RTT criterion (and the healthy threshold with it).
	if c.PathHealingDegradedRTTNs > uint64(probe.MaxSaneRTT) {
		return fmt.Errorf("path_healing_degraded_rtt_ns must be at most %d (a larger RTT is rejected as invalid), got: %d",
			probe.MaxSaneRTT, c.PathHealingDegradedRTTNs)
	}
	if c.PathHealingDegradedRTTNs > 0 &&
		(c.PathHealingHealthyRTTNs == 0 || c.PathHealingHealthyRTTNs > c.PathHealingDegradedRTTNs) {
		return fmt.Errorf("path_healing_healthy_rtt_ns must be between 1 and path_healing_degraded_rtt_ns (%d), got: %d",
			c.PathHealingDegradedRTTNs, c.PathHealingHealthyRTTNs)
	}
	if c.PathHealingCandidateLabels == 0 {
		return nil
	}
	// Fewer candidates than required alternates could never justify advice
	// on their own.
	if c.PathHealingCandidateLabels < c.PathHealingMinHealthyAlternates {
		return fmt.Errorf("path_healing_candidate_labels must be 0 or at least path_healing_min_healthy_alternates (%d), got: %d",
			c.PathHealingMinHealthyAlternates, c.PathHealingCandidateLabels)
	}
	if c.PathHealingCandidateProbeRatePerSecond < 1 || c.PathHealingCandidateProbeRatePerSecond > MaxPathHealingCandidateRate {
		return fmt.Errorf("path_healing_candidate_probe_rate_per_second must be between 1 and %d when path_healing_candidate_labels > 0, got: %d",
			MaxPathHealingCandidateRate, c.PathHealingCandidateProbeRatePerSecond)
	}
	// The rate must pay for the candidate labels of at least one remote
	// RNIC; otherwise no candidate would ever reach the probes it needs.
	if got := c.PathHealingMaxCandidatePaths(); got < c.PathHealingCandidateLabels {
		return fmt.Errorf("path_healing_candidate_probe_rate_per_second (%d) pays for %d candidate labels per window "+
			"(rate x path_healing_window_sec / (2 x path_healing_min_probes_per_window)), fewer than path_healing_candidate_labels (%d)",
			c.PathHealingCandidateProbeRatePerSecond, got, c.PathHealingCandidateLabels)
	}
	return nil
}

// PathHealingSocketFileMode returns path_healing_socket_mode as permission
// bits. The mode is assumed valid (see Validate); an invalid one yields 0600.
func (c *AgentConfig) PathHealingSocketFileMode() os.FileMode {
	mode, err := strconv.ParseUint(c.PathHealingSocketMode, 8, 32)
	if err != nil || mode > 0o777 {
		return 0o600
	}
	return os.FileMode(mode)
}

// PathHealingCandidateInterval is the spacing between two passes over the
// candidate labels of an RNIC: every candidate gets twice
// path_healing_min_probes_per_window per window when the rate cap does not
// bind, a margin that keeps one late probe from costing a window.
func (c *AgentConfig) PathHealingCandidateInterval() time.Duration {
	if c.PathHealingMinProbesPerWindow <= 0 {
		return 0
	}
	return time.Duration(c.PathHealingWindowSec) * time.Second / time.Duration(2*c.PathHealingMinProbesPerWindow)
}

// PathHealingMaxCandidatePaths is the number of candidate labels one RNIC
// probes at once: as many as path_healing_candidate_probe_rate_per_second
// supplies with the probes of PathHealingCandidateInterval. Destinations
// beyond it wait for their turn.
func (c *AgentConfig) PathHealingMaxCandidatePaths() int {
	if c.PathHealingMinProbesPerWindow <= 0 {
		return 0
	}
	return c.PathHealingCandidateProbeRatePerSecond * int(c.PathHealingWindowSec) / (2 * c.PathHealingMinProbesPerWindow)
}
