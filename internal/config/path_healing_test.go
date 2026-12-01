package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/yuuki/rpingmesh/internal/agent/pathheal"
)

// TestPathHealing_OffByDefault pins the default: the feature is disabled,
// and the other keys hold their documented defaults.
func TestPathHealing_OffByDefault(t *testing.T) {
	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("LoadAgentConfig: %v", err)
	}
	if cfg.PathHealingEnabled || DefaultPathHealingEnabled {
		t.Fatal("path_healing_enabled must default to false")
	}
	for _, d := range []struct {
		key       string
		got, want any
	}{
		{"path_healing_socket_path", cfg.PathHealingSocketPath, "/run/rpingmesh/path-healing.sock"},
		{"path_healing_socket_mode", cfg.PathHealingSocketMode, "0660"},
		{"path_healing_window_sec", cfg.PathHealingWindowSec, uint32(10)},
		{"path_healing_degraded_windows", cfg.PathHealingDegradedWindows, 3},
		{"path_healing_min_probes_per_window", cfg.PathHealingMinProbesPerWindow, 5},
		{"path_healing_loss_ratio_threshold", cfg.PathHealingLossRatioThreshold, 0.1},
		{"path_healing_degraded_rtt_ns", cfg.PathHealingDegradedRTTNs, uint64(500_000)},
		{"path_healing_healthy_rtt_ns", cfg.PathHealingHealthyRTTNs, uint64(250_000)},
		{"path_healing_min_healthy_alternates", cfg.PathHealingMinHealthyAlternates, 2},
		{"path_healing_cooldown_sec", cfg.PathHealingCooldownSec, uint32(300)},
		{"path_healing_candidate_labels", cfg.PathHealingCandidateLabels, 4},
		{"path_healing_candidate_probe_rate_per_second", cfg.PathHealingCandidateProbeRatePerSecond, 100},
		{"path_healing_max_paths", cfg.PathHealingMaxPaths, 4096},
	} {
		if d.got != d.want {
			t.Errorf("default of %s = %v, want %v", d.key, d.got, d.want)
		}
	}

	// The defaults are a valid configuration once the feature is enabled.
	cfg.PathHealingEnabled, cfg.ServiceTracingEnabled = true, true
	if err := cfg.Validate(); err != nil {
		t.Errorf("the defaults do not validate when enabled: %v", err)
	}
	if got := cfg.PathHealingCandidateInterval(); got != time.Second {
		t.Errorf("candidate interval = %v, want 1s (10 s window, twice 5 probes)", got)
	}
	if got := cfg.PathHealingMaxCandidatePaths(); got != 100 {
		t.Errorf("max candidate paths = %d, want 100", got)
	}
	if got := cfg.PathHealingSocketFileMode(); got != 0o660 {
		t.Errorf("socket mode = %04o, want 0660", got)
	}
}

// TestPathHealing_ShippedExampleKeepsItOff reads configs/agent.yaml: the
// example lists the keys and leaves the feature disabled.
func TestPathHealing_ShippedExampleKeepsItOff(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "agent.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(string(raw), "\npath_healing_enabled: false") {
		t.Errorf("%s does not set path_healing_enabled: false", path)
	}
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("LoadAgentConfig(%s): %v", path, err)
	}
	if cfg.PathHealingEnabled {
		t.Errorf("%s enables path healing", path)
	}
}

// enabledPathHealing is a configuration with path healing on and every key
// at its default; Validate tables mutate one key of it.
func enabledPathHealing(t *testing.T) *AgentConfig {
	t.Helper()
	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("LoadAgentConfig: %v", err)
	}
	cfg.PathHealingEnabled, cfg.ServiceTracingEnabled = true, true
	return cfg
}

func TestPathHealing_Validate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(c *AgentConfig)
		wantErr string
	}{
		{"defaults", func(*AgentConfig) {}, ""},
		{"needs service tracing", func(c *AgentConfig) { c.ServiceTracingEnabled = false }, "requires service_tracing_enabled"},
		{"relative socket path", func(c *AgentConfig) { c.PathHealingSocketPath = "run/x.sock" }, "path_healing_socket_path"},
		{"socket path with dot-dot", func(c *AgentConfig) { c.PathHealingSocketPath = "/run/rpingmesh/../x.sock" }, "clean absolute path"},
		{"socket path too long", func(c *AgentConfig) { c.PathHealingSocketPath = "/run/" + strings.Repeat("x", 110) }, "at most 107"},
		{"socket path at the limit", func(c *AgentConfig) { c.PathHealingSocketPath = "/" + strings.Repeat("x", 106) }, ""},
		{"mode without leading zero", func(c *AgentConfig) { c.PathHealingSocketMode = "600" }, ""},
		{"mode world-accessible", func(c *AgentConfig) { c.PathHealingSocketMode = "0666" }, ""},
		{"mode with a digit 8", func(c *AgentConfig) { c.PathHealingSocketMode = "0680" }, "path_healing_socket_mode"},
		{"mode symbolic", func(c *AgentConfig) { c.PathHealingSocketMode = "rw-rw----" }, "path_healing_socket_mode"},
		{"mode with special bits", func(c *AgentConfig) { c.PathHealingSocketMode = "2660" }, "path_healing_socket_mode"},
		{"mode empty", func(c *AgentConfig) { c.PathHealingSocketMode = "" }, "path_healing_socket_mode"},
		{"window too short", func(c *AgentConfig) { c.PathHealingWindowSec = 4 }, "path_healing_window_sec"},
		{"window too long", func(c *AgentConfig) { c.PathHealingWindowSec = 301 }, "path_healing_window_sec"},
		{"one degraded window", func(c *AgentConfig) { c.PathHealingDegradedWindows = 1 }, "path_healing_degraded_windows"},
		{"eleven degraded windows", func(c *AgentConfig) { c.PathHealingDegradedWindows = 11 }, "path_healing_degraded_windows"},
		{"two probes per window", func(c *AgentConfig) { c.PathHealingMinProbesPerWindow = 2 }, "path_healing_min_probes_per_window"},
		{"loss ratio zero", func(c *AgentConfig) { c.PathHealingLossRatioThreshold = 0 }, "path_healing_loss_ratio_threshold"},
		{"loss ratio above one", func(c *AgentConfig) { c.PathHealingLossRatioThreshold = 1.01 }, "path_healing_loss_ratio_threshold"},
		{"loss ratio one", func(c *AgentConfig) { c.PathHealingLossRatioThreshold = 1 }, ""},
		{"RTT criterion off", func(c *AgentConfig) { c.PathHealingDegradedRTTNs, c.PathHealingHealthyRTTNs = 0, 0 }, ""},
		{"healthy RTT above degraded RTT", func(c *AgentConfig) { c.PathHealingHealthyRTTNs = c.PathHealingDegradedRTTNs + 1 }, "path_healing_healthy_rtt_ns"},
		{"healthy RTT zero with RTT criterion on", func(c *AgentConfig) { c.PathHealingHealthyRTTNs = 0 }, "path_healing_healthy_rtt_ns"},
		{"degraded RTT above the sane bound", func(c *AgentConfig) { c.PathHealingDegradedRTTNs = 11_000_000_000 }, "path_healing_degraded_rtt_ns"},
		{"no healthy alternate required", func(c *AgentConfig) { c.PathHealingMinHealthyAlternates = 0 }, "path_healing_min_healthy_alternates"},
		{"five healthy alternates required", func(c *AgentConfig) { c.PathHealingMinHealthyAlternates = 5 }, "path_healing_min_healthy_alternates"},
		{"cool-down below the floor", func(c *AgentConfig) { c.PathHealingCooldownSec = 59 }, "path_healing_cooldown_sec"},
		{"candidate probing off", func(c *AgentConfig) { c.PathHealingCandidateLabels, c.PathHealingCandidateProbeRatePerSecond = 0, 0 }, ""},
		{"negative candidates", func(c *AgentConfig) { c.PathHealingCandidateLabels = -1 }, "path_healing_candidate_labels"},
		{"too many candidates", func(c *AgentConfig) { c.PathHealingCandidateLabels = 17 }, "path_healing_candidate_labels"},
		{"fewer candidates than required alternates", func(c *AgentConfig) {
			c.PathHealingCandidateLabels, c.PathHealingMinHealthyAlternates = 2, 3
		}, "at least path_healing_min_healthy_alternates"},
		{"candidates without a rate", func(c *AgentConfig) { c.PathHealingCandidateProbeRatePerSecond = 0 }, "path_healing_candidate_probe_rate_per_second"},
		{"rate that cannot pay for one destination", func(c *AgentConfig) { c.PathHealingCandidateProbeRatePerSecond = 3 }, "fewer than path_healing_candidate_labels"},
		{"max paths too small", func(c *AgentConfig) { c.PathHealingMaxPaths = 15 }, "path_healing_max_paths"},
		{"smallest max paths", func(c *AgentConfig) { c.PathHealingMaxPaths = 16 }, ""},
		{"largest max paths", func(c *AgentConfig) { c.PathHealingMaxPaths = 65536 }, ""},
		{"max paths above the measured bound", func(c *AgentConfig) { c.PathHealingMaxPaths = 65537 }, "path_healing_max_paths"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enabledPathHealing(t)
			tc.mutate(cfg)
			checkErr(t, cfg.Validate(), tc.wantErr)

			// A valid configuration is also one the engine accepts.
			if tc.wantErr == "" {
				engineCfg := pathheal.Config{
					Window:               time.Duration(cfg.PathHealingWindowSec) * time.Second,
					Settle:               45 * time.Second,
					DegradedWindows:      cfg.PathHealingDegradedWindows,
					MinProbes:            cfg.PathHealingMinProbesPerWindow,
					LossRatio:            cfg.PathHealingLossRatioThreshold,
					DegradedRTT:          time.Duration(cfg.PathHealingDegradedRTTNs),
					HealthyRTT:           time.Duration(cfg.PathHealingHealthyRTTNs),
					MinHealthyAlternates: cfg.PathHealingMinHealthyAlternates,
					Cooldown:             time.Duration(cfg.PathHealingCooldownSec) * time.Second,
					CandidateLabels:      cfg.PathHealingCandidateLabels,
					MaxCandidatePaths:    cfg.PathHealingMaxCandidatePaths(),
					MaxPaths:             cfg.PathHealingMaxPaths,
				}
				if cfg.PathHealingDegradedRTTNs == 0 {
					engineCfg.HealthyRTT = 0
				}
				if cfg.PathHealingCandidateLabels == 0 {
					engineCfg.MaxCandidatePaths = 0
				}
				if err := engineCfg.Validate(); err != nil {
					t.Errorf("the engine rejects a configuration Validate accepts: %v", err)
				}
			}

			// Disabled, the same values never block startup.
			cfg.PathHealingEnabled = false
			if err := cfg.Validate(); err != nil {
				t.Errorf("a disabled feature rejected its keys: %v", err)
			}
		})
	}
}

// TestPathHealing_SocketModeMustBeQuoted: an unquoted YAML mode is a number
// whose value depends on the YAML dialect, so it is rejected, enabled or
// not; a quoted one, an environment variable and a flag are strings.
func TestPathHealing_SocketModeMustBeQuoted(t *testing.T) {
	for _, yaml := range []string{"path_healing_socket_mode: 0660\n", "path_healing_socket_mode: 660\n"} {
		_, err := LoadAgentConfig(writeYAML(t, "agent.yaml", yaml), nil)
		checkErr(t, err, "must be a quoted octal string")
	}

	cfg, err := LoadAgentConfig(writeYAML(t, "agent.yaml", "path_healing_socket_mode: \"0640\"\n"), nil)
	if err != nil || cfg.PathHealingSocketFileMode() != 0o640 {
		t.Errorf("quoted mode: cfg mode %v, err %v", cfg.PathHealingSocketFileMode(), err)
	}

	t.Setenv("RPINGMESH_PATH_HEALING_SOCKET_MODE", "0600")
	cfg, err = LoadAgentConfig("", nil)
	if err != nil || cfg.PathHealingSocketFileMode() != 0o600 {
		t.Errorf("environment mode: cfg mode %v, err %v", cfg.PathHealingSocketFileMode(), err)
	}

	flags := pflag.NewFlagSet("agent", pflag.ContinueOnError)
	BindAgentFlags(flags)
	if err := flags.Parse([]string{"--path-healing-socket-mode", "0666", "--path-healing-enabled", "--service-tracing-enabled"}); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadAgentConfig("", flags)
	if err != nil || cfg.PathHealingSocketFileMode() != 0o666 || !cfg.PathHealingEnabled {
		t.Errorf("flag mode: cfg %+v, err %v", cfg.PathHealingSocketFileMode(), err)
	}
}

// TestPathHealing_ConstantsMatchEngine pins the limits duplicated here
// (config does not import the agent packages) to the engine's.
func TestPathHealing_ConstantsMatchEngine(t *testing.T) {
	if MaxPathHealingSocketPathLen != pathheal.MaxSocketPathLen {
		t.Errorf("MaxPathHealingSocketPathLen = %d, pathheal has %d", MaxPathHealingSocketPathLen, pathheal.MaxSocketPathLen)
	}
	if MaxPathHealingMinHealthyAlternates != pathheal.MaxAlternates {
		t.Errorf("MaxPathHealingMinHealthyAlternates = %d, pathheal lists at most %d alternates",
			MaxPathHealingMinHealthyAlternates, pathheal.MaxAlternates)
	}
}

// TestPathHealing_EveryKeyIsLoaded sets every path healing key to a value
// that is not its default, in a file, in the environment and on the command
// line, and checks that each one arrives: a key that is not read back would
// leave the agent on its default without any sign.
func TestPathHealing_EveryKeyIsLoaded(t *testing.T) {
	// Key, value as written, and the field as loaded.
	keys := []struct {
		key, value string
		got        func(*AgentConfig) any
		want       any
	}{
		{"path_healing_enabled", "true", func(c *AgentConfig) any { return c.PathHealingEnabled }, true},
		{"path_healing_socket_path", "/run/rpingmesh-events/advice.sock", func(c *AgentConfig) any { return c.PathHealingSocketPath }, "/run/rpingmesh-events/advice.sock"},
		{"path_healing_socket_mode", "\"0640\"", func(c *AgentConfig) any { return c.PathHealingSocketMode }, "0640"},
		{"path_healing_window_sec", "20", func(c *AgentConfig) any { return c.PathHealingWindowSec }, uint32(20)},
		{"path_healing_degraded_windows", "4", func(c *AgentConfig) any { return c.PathHealingDegradedWindows }, 4},
		{"path_healing_min_probes_per_window", "8", func(c *AgentConfig) any { return c.PathHealingMinProbesPerWindow }, 8},
		{"path_healing_loss_ratio_threshold", "0.25", func(c *AgentConfig) any { return c.PathHealingLossRatioThreshold }, 0.25},
		{"path_healing_degraded_rtt_ns", "900000", func(c *AgentConfig) any { return c.PathHealingDegradedRTTNs }, uint64(900_000)},
		{"path_healing_healthy_rtt_ns", "300000", func(c *AgentConfig) any { return c.PathHealingHealthyRTTNs }, uint64(300_000)},
		{"path_healing_min_healthy_alternates", "3", func(c *AgentConfig) any { return c.PathHealingMinHealthyAlternates }, 3},
		{"path_healing_cooldown_sec", "777", func(c *AgentConfig) any { return c.PathHealingCooldownSec }, uint32(777)},
		{"path_healing_candidate_labels", "6", func(c *AgentConfig) any { return c.PathHealingCandidateLabels }, 6},
		{"path_healing_candidate_probe_rate_per_second", "48", func(c *AgentConfig) any { return c.PathHealingCandidateProbeRatePerSecond }, 48},
		{"path_healing_max_paths", "12345", func(c *AgentConfig) any { return c.PathHealingMaxPaths }, 12345},
	}
	check := func(t *testing.T, cfg *AgentConfig, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("LoadAgentConfig: %v", err)
		}
		for _, k := range keys {
			if got := k.got(cfg); got != k.want {
				t.Errorf("%s = %v, want %v", k.key, got, k.want)
			}
		}
		// What follows from the keys.
		if got := cfg.PathHealingCandidateInterval(); got != 1250*time.Millisecond {
			t.Errorf("candidate interval = %v, want 1.25s (20 s window, twice 8 probes)", got)
		}
		if got := cfg.PathHealingMaxCandidatePaths(); got != 60 {
			t.Errorf("max candidate paths = %d, want 60 (48 probes/s for 1.25 s)", got)
		}
	}

	t.Run("file", func(t *testing.T) {
		yaml := "service_tracing_enabled: true\n"
		for _, k := range keys {
			yaml += k.key + ": " + k.value + "\n"
		}
		cfg, err := LoadAgentConfig(writeYAML(t, "agent.yaml", yaml), nil)
		check(t, cfg, err)
	})
	t.Run("environment", func(t *testing.T) {
		t.Setenv("RPINGMESH_SERVICE_TRACING_ENABLED", "true")
		for _, k := range keys {
			t.Setenv("RPINGMESH_"+strings.ToUpper(k.key), strings.Trim(k.value, "\""))
		}
		cfg, err := LoadAgentConfig("", nil)
		check(t, cfg, err)
	})
	t.Run("flags", func(t *testing.T) {
		flags := pflag.NewFlagSet("agent", pflag.ContinueOnError)
		BindAgentFlags(flags)
		args := []string{"--service-tracing-enabled"}
		for _, k := range keys {
			args = append(args, "--"+strings.ReplaceAll(k.key, "_", "-")+"="+strings.Trim(k.value, "\""))
		}
		if err := flags.Parse(args); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadAgentConfig("", flags)
		check(t, cfg, err)
	})
}

// A socket mode that cannot be read never opens the socket wider: the
// fallback is owner-only. Validate refuses such a mode before the agent
// starts; this is the second line.
func TestPathHealing_SocketFileModeFallback(t *testing.T) {
	for _, mode := range []string{"", "abc", "999", "7777", "-1"} {
		cfg := &AgentConfig{PathHealingSocketMode: mode}
		if got := cfg.PathHealingSocketFileMode(); got != 0o600 {
			t.Errorf("mode %q: file mode %04o, want the fallback 0600", mode, got)
		}
	}
	for mode, want := range map[string]os.FileMode{"0660": 0o660, "640": 0o640, "0600": 0o600, "777": 0o777} {
		cfg := &AgentConfig{PathHealingSocketMode: mode}
		if got := cfg.PathHealingSocketFileMode(); got != want {
			t.Errorf("mode %q: file mode %04o, want %04o", mode, got, want)
		}
	}
}

// The candidate rate has a range of its own, apart from the rule that it
// must pay for the candidates of one remote RNIC.
func TestPathHealing_CandidateRateRange(t *testing.T) {
	for _, tc := range []struct {
		rate    int
		wantErr string
	}{
		{1, "fewer than path_healing_candidate_labels"}, // in range, but pays for one label only
		{4, ""},
		{MaxPathHealingCandidateRate, ""},
		{MaxPathHealingCandidateRate + 1, "must be between 1 and 10000"},
		{0, "must be between 1 and 10000"},
		{-5, "must be between 1 and 10000"},
	} {
		cfg := enabledPathHealing(t)
		cfg.PathHealingCandidateProbeRatePerSecond = tc.rate
		checkErr(t, cfg.Validate(), tc.wantErr)
	}
}
