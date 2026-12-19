package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/yuuki/rpingmesh/internal/logging"
	"github.com/yuuki/rpingmesh/internal/testutil/tlscerts"
)

// writeYAML writes content to a temp file named name inside t.TempDir() and
// returns its path.
func writeYAML(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write temp config file: %v", err)
	}
	return path
}

// validControllerConfig is the smallest ControllerConfig literal that passes
// Validate; Validate tables mutate one field of it per case.
func validControllerConfig() ControllerConfig {
	return ControllerConfig{
		ListenAddr: ":50051", DatabaseURI: "http://localhost:4001", LogLevel: "info",
		ActiveThresholdSec: 300, StaleThresholdSec: 900, InterTorSampleSize: 5,
		EcmpPathsAssumed: 16, EcmpCoverageProbability: 0.9, EcmpMaxFlowLabels: 64,
	}
}

// enableLocalization turns on the analyzer and fault localization in c with
// the default localization settings, so a Validate case can break one of
// them.
func enableLocalization(c *ControllerConfig) {
	c.AnalyzerEnabled = true
	c.AnalyzerSLOLossRatio = 0.02
	c.AnalyzerWindowRetention = 20
	c.AnalyzerLocalizationEnabled = true
	c.AnalyzerLocalizationWindows = DefaultAnalyzerLocalizationWindows
	c.AnalyzerLocalizationBaselineLossRatio = DefaultAnalyzerLocalizationBaselineLossRatio
	c.AnalyzerLocalizationMinConfidence = DefaultAnalyzerLocalizationMinConfidence
	c.AnalyzerLocalizationMaxPathsPerWindow = DefaultAnalyzerLocalizationMaxPathsPerWindow
}

// validAgentConfig is the smallest AgentConfig literal that passes Validate
// (the zero value fails only on the two fields that must be positive).
func validAgentConfig() AgentConfig {
	return AgentConfig{ProbeIntervalMS: 500, FlowLabelRotationPeriodSec: 3600}
}

// checkErr asserts that err is nil when want is empty and otherwise contains
// want, so a table case pins which validation rule fired first.
func checkErr(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("unexpected error: %v", err)
	case want != "" && err == nil:
		t.Errorf("got nil error, want one containing %q", want)
	case want != "" && !strings.Contains(err.Error(), want):
		t.Errorf("error %q does not contain %q", err, want)
	}
}

// --- ControllerConfig ---

func TestLoadControllerConfig_Defaults(t *testing.T) {
	cfg, err := LoadControllerConfig("", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.ListenAddr != ":50051" {
		t.Errorf("ListenAddr = %q, want :50051", cfg.ListenAddr)
	}
	if cfg.DatabaseURI != "http://localhost:4001" {
		t.Errorf("DatabaseURI = %q, want http://localhost:4001", cfg.DatabaseURI)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info", cfg.LogLevel)
	}
	if cfg.LogFormat != logging.FormatConsole {
		t.Errorf("LogFormat = %q, want %q", cfg.LogFormat, logging.FormatConsole)
	}
	if cfg.ActiveThresholdSec != DefaultActiveThresholdSec {
		t.Errorf("ActiveThresholdSec = %d, want %d", cfg.ActiveThresholdSec, DefaultActiveThresholdSec)
	}
	if cfg.StaleThresholdSec != DefaultStaleThresholdSec {
		t.Errorf("StaleThresholdSec = %d, want %d", cfg.StaleThresholdSec, DefaultStaleThresholdSec)
	}
	if cfg.InterTorSampleSize != DefaultInterTorSampleSize {
		t.Errorf("InterTorSampleSize = %d, want %d", cfg.InterTorSampleSize, DefaultInterTorSampleSize)
	}
	if cfg.UnspecifiedMeshMaxTargets != DefaultUnspecifiedMeshMaxTargets {
		t.Errorf("UnspecifiedMeshMaxTargets = %d, want %d", cfg.UnspecifiedMeshMaxTargets, DefaultUnspecifiedMeshMaxTargets)
	}
	if cfg.AnalyzerSLONetworkRTTP99Ns != DefaultAnalyzerSLONetworkRTTP99Ns {
		t.Errorf("AnalyzerSLONetworkRTTP99Ns = %d, want %d", cfg.AnalyzerSLONetworkRTTP99Ns, DefaultAnalyzerSLONetworkRTTP99Ns)
	}
	// The service-network thresholds default to the cluster defaults.
	if cfg.AnalyzerServiceSLOLossRatio != DefaultAnalyzerSLOLossRatio {
		t.Errorf("AnalyzerServiceSLOLossRatio = %v, want %v", cfg.AnalyzerServiceSLOLossRatio, DefaultAnalyzerSLOLossRatio)
	}
	if cfg.AnalyzerServiceSLONetworkRTTP99Ns != DefaultAnalyzerSLONetworkRTTP99Ns {
		t.Errorf("AnalyzerServiceSLONetworkRTTP99Ns = %d, want %d", cfg.AnalyzerServiceSLONetworkRTTP99Ns, DefaultAnalyzerSLONetworkRTTP99Ns)
	}
	if cfg.AnalyzerMetricsCardinalityLimit != DefaultAnalyzerMetricsCardinalityLimit {
		t.Errorf("AnalyzerMetricsCardinalityLimit = %d, want %d", cfg.AnalyzerMetricsCardinalityLimit, DefaultAnalyzerMetricsCardinalityLimit)
	}
	if cfg.TLSMode != TLSModeDisabled {
		t.Errorf("TLSMode = %q, want %q (backward-compatible default)", cfg.TLSMode, TLSModeDisabled)
	}
	// Fault localization is opt-in: an upgraded controller behaves, and
	// exports, as before until the operator turns it on.
	if cfg.AnalyzerLocalizationEnabled {
		t.Error("AnalyzerLocalizationEnabled = true, want false (opt-in)")
	}
	if cfg.AnalyzerLocalizationTopologyFile != "" {
		t.Errorf("AnalyzerLocalizationTopologyFile = %q, want empty", cfg.AnalyzerLocalizationTopologyFile)
	}
	if cfg.AnalyzerLocalizationWindows != DefaultAnalyzerLocalizationWindows {
		t.Errorf("AnalyzerLocalizationWindows = %d, want %d", cfg.AnalyzerLocalizationWindows, DefaultAnalyzerLocalizationWindows)
	}
	if cfg.AnalyzerLocalizationBaselineLossRatio != DefaultAnalyzerLocalizationBaselineLossRatio {
		t.Errorf("AnalyzerLocalizationBaselineLossRatio = %v, want %v", cfg.AnalyzerLocalizationBaselineLossRatio, DefaultAnalyzerLocalizationBaselineLossRatio)
	}
	if cfg.AnalyzerLocalizationMinConfidence != DefaultAnalyzerLocalizationMinConfidence {
		t.Errorf("AnalyzerLocalizationMinConfidence = %v, want %v", cfg.AnalyzerLocalizationMinConfidence, DefaultAnalyzerLocalizationMinConfidence)
	}
	if cfg.AnalyzerLocalizationMaxPathsPerWindow != DefaultAnalyzerLocalizationMaxPathsPerWindow {
		t.Errorf("AnalyzerLocalizationMaxPathsPerWindow = %d, want %d", cfg.AnalyzerLocalizationMaxPathsPerWindow, DefaultAnalyzerLocalizationMaxPathsPerWindow)
	}
}

// TestLoadControllerConfig_Localization verifies that the fault
// localization keys load from the file, the environment and flags, and that
// a missing topology file is rejected at load time.
func TestLoadControllerConfig_Localization(t *testing.T) {
	topology := writeYAML(t, "topology.yaml", "version: 1\ntors: {leaf-1: {rail: rail0}}\n")
	path := writeYAML(t, "controller.yaml", `
analyzer_localization_enabled: true
analyzer_localization_topology_file: "`+topology+`"
analyzer_localization_windows: 8
analyzer_localization_baseline_loss_ratio: 0.0005
analyzer_localization_min_confidence: 0.99
analyzer_localization_max_paths_per_window: 50000
`)
	cfg, err := LoadControllerConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.AnalyzerLocalizationEnabled || cfg.AnalyzerLocalizationTopologyFile != topology ||
		cfg.AnalyzerLocalizationWindows != 8 || cfg.AnalyzerLocalizationBaselineLossRatio != 0.0005 ||
		cfg.AnalyzerLocalizationMinConfidence != 0.99 || cfg.AnalyzerLocalizationMaxPathsPerWindow != 50000 {
		t.Errorf("localization settings from the file = %+v", cfg)
	}

	// The environment overrides the file, a flag the environment.
	t.Setenv("RPINGMESH_ANALYZER_LOCALIZATION_WINDOWS", "6")
	t.Setenv("RPINGMESH_ANALYZER_LOCALIZATION_MIN_CONFIDENCE", "0.9")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindControllerFlags(flags)
	if err := flags.Parse([]string{"--analyzer-localization-min-confidence", "0.97"}); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadControllerConfig(path, flags)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AnalyzerLocalizationWindows != 6 {
		t.Errorf("AnalyzerLocalizationWindows = %d, want 6 (from the environment)", cfg.AnalyzerLocalizationWindows)
	}
	if cfg.AnalyzerLocalizationMinConfidence != 0.97 {
		t.Errorf("AnalyzerLocalizationMinConfidence = %v, want 0.97 (from the flag)", cfg.AnalyzerLocalizationMinConfidence)
	}

	missing := writeYAML(t, "controller.yaml", `
analyzer_localization_enabled: true
analyzer_localization_topology_file: "`+filepath.Join(t.TempDir(), "missing.yaml")+`"
`)
	_, err = LoadControllerConfig(missing, nil)
	checkErr(t, err, "analyzer_localization_topology_file")
}

func TestLoadControllerConfig_FileOverridesDefault(t *testing.T) {
	path := writeYAML(t, "controller.yaml", "listen_addr: \":9000\"\n")

	cfg, err := LoadControllerConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != ":9000" {
		t.Errorf("ListenAddr = %q, want :9000 (from file)", cfg.ListenAddr)
	}
	// Untouched keys still fall back to defaults.
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info (default)", cfg.LogLevel)
	}
}

func TestLoadControllerConfig_ExplicitMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	if _, err := LoadControllerConfig(path, nil); err == nil {
		t.Fatal("expected error for missing explicit --config path")
	}
}

func TestLoadControllerConfig_SearchPathMissingOK(t *testing.T) {
	// Empty path uses the search list; a miss is not an error.
	if _, err := LoadControllerConfig("", nil); err != nil {
		t.Fatalf("search-path miss should be OK: %v", err)
	}
}

func TestLoadControllerConfig_EnvOverridesFile(t *testing.T) {
	path := writeYAML(t, "controller.yaml", "listen_addr: \":9000\"\n")
	t.Setenv("RPINGMESH_LISTEN_ADDR", ":9100")

	cfg, err := LoadControllerConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != ":9100" {
		t.Errorf("ListenAddr = %q, want :9100 (env overrides file)", cfg.ListenAddr)
	}
}

func TestLoadControllerConfig_FlagOverridesEnvAndFile(t *testing.T) {
	path := writeYAML(t, "controller.yaml", "listen_addr: \":9000\"\n")
	t.Setenv("RPINGMESH_LISTEN_ADDR", ":9100")

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindControllerFlags(flags)
	if err := flags.Set("listen-addr", ":9200"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg, err := LoadControllerConfig(path, flags)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != ":9200" {
		t.Errorf("ListenAddr = %q, want :9200 (flag overrides env and file)", cfg.ListenAddr)
	}
}

func TestLoadControllerConfig_UnsetFlagDoesNotOverrideEnv(t *testing.T) {
	t.Setenv("RPINGMESH_LISTEN_ADDR", ":9100")

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindControllerFlags(flags)
	// Do not call flags.Set: the flag keeps its unset default value and
	// must not shadow the environment variable.

	cfg, err := LoadControllerConfig("", flags)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != ":9100" {
		t.Errorf("ListenAddr = %q, want :9100 (unset flag must not override env)", cfg.ListenAddr)
	}
}

// TestLoadControllerConfig_EnvValidation feeds single RPINGMESH_* values
// through the whole load path (env parsing, struct assembly, Validate).
func TestLoadControllerConfig_EnvValidation(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		wantErr    string
	}{
		{"RPINGMESH_OTEL_COLLECTOR_ADDR", "http://collector:4317", "otel_collector_addr"},
		{"RPINGMESH_LOG_LEVEL", "not-a-level", "log_level"},
		{"RPINGMESH_LOG_FORMAT", "logfmt", "log_format"},
		{"RPINGMESH_DATABASE_URI", "not a url", "database_uri"},
		{"RPINGMESH_ECMP_MAX_FLOW_LABELS", "4096", ""},
	} {
		t.Run(tc.env+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.env, tc.value)
			_, err := LoadControllerConfig("", nil)
			checkErr(t, err, tc.wantErr)
		})
	}
}

func TestLoadControllerConfig_EmptyListenAddr(t *testing.T) {
	// Note: an empty *environment variable* is treated by viper as unset
	// (see Viper's getEnv, which only honors env vars with a non-empty
	// value unless AllowEmptyEnv is set), so an explicit empty value must
	// come from the config file to exercise this validation path.
	path := writeYAML(t, "controller.yaml", "listen_addr: \"\"\n")

	_, err := LoadControllerConfig(path, nil)
	checkErr(t, err, "listen_addr must not be empty")
}

func TestControllerConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(c *ControllerConfig)
		wantErr string
	}{
		{"valid", func(c *ControllerConfig) {}, ""},
		{"empty listen addr", func(c *ControllerConfig) { c.ListenAddr = " " }, "listen_addr must not be empty"},
		{"invalid listen addr", func(c *ControllerConfig) { c.ListenAddr = "not-a-valid-addr-no-colon" }, "listen_addr"},
		{"empty database uri", func(c *ControllerConfig) { c.DatabaseURI = "" }, "database_uri must not be empty"},
		{"database uri without scheme", func(c *ControllerConfig) { c.DatabaseURI = "localhost:4001" }, "database_uri"},
		{"rqlite uri without host", func(c *ControllerConfig) { c.DatabaseURI = "http:///db" }, "it has no host"},
		{"https rqlite uri", func(c *ControllerConfig) { c.DatabaseURI = "https://rqlite.example:4001" }, ""},
		{"postgres uri", func(c *ControllerConfig) {
			c.DatabaseURI = "postgres://rpm@db.example:5432/rpingmesh?sslmode=verify-full"
		}, ""},
		{"postgresql uri", func(c *ControllerConfig) { c.DatabaseURI = "postgresql://rpm@db.example/rpingmesh" }, ""},
		{"postgres uri over the default socket", func(c *ControllerConfig) { c.DatabaseURI = "postgres:///rpingmesh" }, ""},
		{"postgres uri with IPv6 hosts", func(c *ControllerConfig) {
			c.DatabaseURI = "postgres://rpm@[2001:db8::1]:5432,[2001:db8::2]:5432/rpingmesh?target_session_attrs=read-write"
		}, ""},
		{"unsupported database scheme", func(c *ControllerConfig) { c.DatabaseURI = "mysql://db.example/rpingmesh" }, "unsupported scheme"},
		{"zero database connect timeout disables retries", func(c *ControllerConfig) { c.DatabaseConnectTimeoutSec = 0 }, ""},
		{"negative database connect timeout", func(c *ControllerConfig) { c.DatabaseConnectTimeoutSec = -1 }, "database_connect_timeout_sec"},
		{"unknown log level", func(c *ControllerConfig) { c.LogLevel = "loud" }, "log_level"},
		{"unknown log format", func(c *ControllerConfig) { c.LogFormat = "logfmt" }, "log_format"},
		{"non-positive active threshold", func(c *ControllerConfig) { c.ActiveThresholdSec = 0 }, "active_threshold_sec"},
		{"non-positive stale threshold", func(c *ControllerConfig) { c.StaleThresholdSec = -1 }, "stale_threshold_sec must be > 0"},
		{"stale threshold below active threshold", func(c *ControllerConfig) { c.StaleThresholdSec = 60 }, "must be >= active_threshold_sec"},
		{"stale threshold equals active threshold", func(c *ControllerConfig) { c.StaleThresholdSec = 300 }, ""},
		{"non-positive inter-tor sample size", func(c *ControllerConfig) { c.InterTorSampleSize = 0 }, "inter_tor_sample_size"},
		{"negative unspecified mesh max", func(c *ControllerConfig) { c.UnspecifiedMeshMaxTargets = -1 }, "unspecified_mesh_max_targets"},
		{"zero unspecified mesh max is unlimited", func(c *ControllerConfig) { c.UnspecifiedMeshMaxTargets = 0 }, ""},
		{"zero ecmp paths assumed", func(c *ControllerConfig) { c.EcmpPathsAssumed = 0 }, "ecmp_paths_assumed"},
		{"coverage probability out of range", func(c *ControllerConfig) { c.EcmpCoverageProbability = 1.0 }, "ecmp_coverage_probability"},
		{"zero ecmp max flow labels", func(c *ControllerConfig) { c.EcmpMaxFlowLabels = 0 }, "ecmp_max_flow_labels must be >= 1"},
		{
			// A cap above the operational ceiling could reach a PingTarget
			// and stall the agent's distinct-label generation.
			"ecmp max flow labels exceeds ceiling",
			func(c *ControllerConfig) { c.EcmpMaxFlowLabels = MaxEcmpFlowLabels + 1 },
			"ecmp_max_flow_labels must be <=",
		},
		{"ecmp max flow labels at ceiling", func(c *ControllerConfig) { c.EcmpMaxFlowLabels = MaxEcmpFlowLabels }, ""},
		{
			"analyzer enabled rejects loss ratio above one",
			func(c *ControllerConfig) {
				c.AnalyzerEnabled = true
				c.AnalyzerSLOLossRatio = 1.5
				c.AnalyzerWindowRetention = 20
			},
			"analyzer_slo_loss_ratio",
		},
		{
			"analyzer enabled rejects service loss ratio above one",
			func(c *ControllerConfig) {
				c.AnalyzerEnabled = true
				c.AnalyzerSLOLossRatio = 0.02
				c.AnalyzerServiceSLOLossRatio = 1.5
				c.AnalyzerWindowRetention = 20
			},
			"analyzer_service_slo_loss_ratio",
		},
		{
			"analyzer enabled rejects cardinality limit below the SDK default",
			func(c *ControllerConfig) {
				c.AnalyzerEnabled = true
				c.AnalyzerSLOLossRatio = 0.02
				c.AnalyzerWindowRetention = 20
				c.AnalyzerMetricsCardinalityLimit = 1999
			},
			"analyzer_metrics_cardinality_limit",
		},
		{
			"analyzer enabled accepts zero cardinality limit (SDK default)",
			func(c *ControllerConfig) {
				c.AnalyzerEnabled = true
				c.AnalyzerSLOLossRatio = 0.02
				c.AnalyzerWindowRetention = 20
				c.AnalyzerMetricsCardinalityLimit = 0
			},
			"",
		},
		{
			"analyzer enabled rejects zero window retention",
			func(c *ControllerConfig) { c.AnalyzerEnabled = true; c.AnalyzerSLOLossRatio = 0.02 },
			"analyzer_window_retention",
		},
		{
			"analyzer disabled ignores its thresholds",
			func(c *ControllerConfig) { c.AnalyzerEnabled = false; c.AnalyzerSLOLossRatio = -1 },
			"",
		},
		{"localization with its defaults", func(c *ControllerConfig) { enableLocalization(c) }, ""},
		{
			"localization rejects a zero evidence span",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationWindows = 0 },
			"analyzer_localization_windows must be in [1, 64]",
		},
		{
			"localization rejects an evidence span above the maximum",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerLocalizationWindows = MaxAnalyzerLocalizationWindows + 1
			},
			"analyzer_localization_windows must be in [1, 64]",
		},
		{
			"localization accepts the longest evidence span",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerLocalizationWindows = MaxAnalyzerLocalizationWindows
			},
			"",
		},
		{
			"localization rejects a zero baseline",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationBaselineLossRatio = 0 },
			"analyzer_localization_baseline_loss_ratio must be in (0, 1)",
		},
		{
			"localization rejects a baseline of one",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationBaselineLossRatio = 1 },
			"analyzer_localization_baseline_loss_ratio must be in (0, 1)",
		},
		{
			"localization rejects a NaN baseline",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationBaselineLossRatio = math.NaN() },
			"analyzer_localization_baseline_loss_ratio must be in (0, 1)",
		},
		{
			"localization rejects a minimum confidence below one half",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationMinConfidence = 0.49 },
			"analyzer_localization_min_confidence must be in [0.5, 1)",
		},
		{
			"localization rejects a minimum confidence of one",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationMinConfidence = 1 },
			"analyzer_localization_min_confidence must be in [0.5, 1)",
		},
		{
			"localization accepts a minimum confidence of one half",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationMinConfidence = 0.5 },
			"",
		},
		{
			"localization rejects a zero path cap",
			func(c *ControllerConfig) { enableLocalization(c); c.AnalyzerLocalizationMaxPathsPerWindow = 0 },
			"analyzer_localization_max_paths_per_window",
		},
		{
			"localization rejects a topology file that does not exist",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerLocalizationTopologyFile = "/nonexistent/topology.yaml"
			},
			"analyzer_localization_topology_file",
		},
		{
			"localization disabled ignores its settings",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerLocalizationEnabled = false
				c.AnalyzerLocalizationWindows = 0
				c.AnalyzerLocalizationTopologyFile = "/nonexistent/topology.yaml"
			},
			"",
		},
		{
			"localization without the analyzer is rejected",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerEnabled = false
			},
			"analyzer_localization_enabled requires analyzer_enabled",
		},
		{
			"localization without the analyzer: its settings are still checked",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerEnabled = false
				c.AnalyzerLocalizationWindows = 0
			},
			"analyzer_localization_windows",
		},
		{
			"localization without the analyzer: a missing topology file is still reported",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerEnabled = false
				c.AnalyzerLocalizationTopologyFile = "/nonexistent/topology.yaml"
			},
			"analyzer_localization_topology_file",
		},
		{
			"both off: the localization settings are not checked",
			func(c *ControllerConfig) {
				enableLocalization(c)
				c.AnalyzerEnabled = false
				c.AnalyzerLocalizationEnabled = false
				c.AnalyzerLocalizationWindows = 0
			},
			"",
		},
		{"otel collector addr with scheme", func(c *ControllerConfig) { c.OtelCollectorAddr = "grpc://collector:4317" }, "otel_collector_addr"},
		{"tls_mode disabled requires no certificate files", func(c *ControllerConfig) { c.TLSMode = TLSModeDisabled }, ""},
		{"unknown tls_mode is rejected", func(c *ControllerConfig) { c.TLSMode = "bogus" }, "tls_mode must be one of"},
		{"tls_mode=tls without server cert/key is rejected", func(c *ControllerConfig) { c.TLSMode = TLSModeTLS }, "tls_cert_file is required"},
		{"tls_mode=mtls without ca/cert/key is rejected", func(c *ControllerConfig) { c.TLSMode = TLSModeMTLS }, "tls_ca_file is required"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validControllerConfig()
			tc.mutate(&cfg)
			checkErr(t, cfg.Validate(), tc.wantErr)
		})
	}
}

// --- AgentConfig ---

func TestLoadAgentConfig_Defaults(t *testing.T) {
	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.ControllerAddr != "localhost:50051" {
		t.Errorf("ControllerAddr = %q, want localhost:50051", cfg.ControllerAddr)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info", cfg.LogLevel)
	}
	if cfg.LogFormat != logging.FormatConsole {
		t.Errorf("LogFormat = %q, want %q", cfg.LogFormat, logging.FormatConsole)
	}
	if cfg.ProbeIntervalMS != 500 {
		t.Errorf("ProbeIntervalMS = %d, want 500", cfg.ProbeIntervalMS)
	}
	if !cfg.MetricsEnabled {
		t.Error("MetricsEnabled = false, want true")
	}
	// The default must be a bare host:port: the OTLP gRPC exporter's
	// WithEndpoint cannot dial a "grpc://" URL.
	if cfg.OtelCollectorAddr != "localhost:4317" {
		t.Errorf("OtelCollectorAddr = %q, want localhost:4317", cfg.OtelCollectorAddr)
	}
	if cfg.TargetProbeRatePerSecond != DefaultTargetProbeRatePerSecond {
		t.Errorf("TargetProbeRatePerSecond = %d, want %d", cfg.TargetProbeRatePerSecond, DefaultTargetProbeRatePerSecond)
	}
	// AgentID and HostName fall back to the OS hostname when unset.
	if cfg.AgentID == "" {
		t.Error("AgentID should fall back to hostname, got empty string")
	}
	if cfg.HostName == "" {
		t.Error("HostName should be auto-detected, got empty string")
	}
	if cfg.TLSMode != TLSModeDisabled {
		t.Errorf("TLSMode = %q, want %q (backward-compatible default)", cfg.TLSMode, TLSModeDisabled)
	}
	if cfg.ServiceLevel != 0 || cfg.TrafficClass != 0 || cfg.GIDIndex != 0 {
		t.Errorf("ServiceLevel/TrafficClass/GIDIndex = %d/%d/%d, want 0/0/0", cfg.ServiceLevel, cfg.TrafficClass, cfg.GIDIndex)
	}
	if cfg.CQPollMode != CQPollModeAuto {
		t.Errorf("CQPollMode = %q, want %q", cfg.CQPollMode, CQPollModeAuto)
	}
	if cfg.EventRingCapacity != DefaultEventRingCapacity {
		t.Errorf("EventRingCapacity = %d, want %d", cfg.EventRingCapacity, DefaultEventRingCapacity)
	}

	// Metrics labels default to the ToR-level-only shape (see CLAUDE.md on
	// attribute cardinality).
	if cfg.MetricsTargetRnicLabels != MetricsTargetRnicLabelsOff {
		t.Errorf("MetricsTargetRnicLabels = %q, want %q", cfg.MetricsTargetRnicLabels, MetricsTargetRnicLabelsOff)
	}
	if cfg.MetricsTargetRnicLabelsScope != MetricsTargetRnicLabelsScopeStable {
		t.Errorf("MetricsTargetRnicLabelsScope = %q, want %q",
			cfg.MetricsTargetRnicLabelsScope, MetricsTargetRnicLabelsScopeStable)
	}
	if cfg.MetricsCardinalityLimit != 0 {
		t.Errorf("MetricsCardinalityLimit = %d, want 0", cfg.MetricsCardinalityLimit)
	}
	if cfg.MetricsProberDelayTargetTor {
		t.Error("MetricsProberDelayTargetTor = true, want false")
	}
	if !cfg.MetricsResponderDelayTargetTor {
		t.Error("MetricsResponderDelayTargetTor = false, want true")
	}

	// Device selection and topology default to "every device, untagged".
	if len(cfg.DeviceTorIDs) != 0 || len(cfg.DevicePlaneIDs) != 0 || len(cfg.ExcludedDeviceNames) != 0 {
		t.Errorf("DeviceTorIDs=%v DevicePlaneIDs=%v ExcludedDeviceNames=%v, want all empty",
			cfg.DeviceTorIDs, cfg.DevicePlaneIDs, cfg.ExcludedDeviceNames)
	}
	if got := cfg.TorIDForDevice("mlx5_0"); got != "" {
		t.Errorf("TorIDForDevice = %q, want empty (untagged)", got)
	}
	if cfg.PlaneID != "" || cfg.PlaneIDForDevice("mlx5_0") != "" {
		t.Errorf("PlaneID = %q, PlaneIDForDevice = %q; want empty (no plane restriction)", cfg.PlaneID, cfg.PlaneIDForDevice("mlx5_0"))
	}
	if cfg.IsDeviceExcluded("mlx5_0") {
		t.Error("IsDeviceExcluded should be false with no exclusions")
	}
	if cfg.MappedDevicesOnly {
		t.Error("MappedDevicesOnly should default to false")
	}
	if cfg.LLDPTorDiscovery {
		t.Error("LLDPTorDiscovery should default to false")
	}
	if cfg.LLDPTorIDField != "system_name" || cfg.LLDPCLIPath != "lldpcli" ||
		cfg.LLDPDiscoveryTimeoutSec != DefaultLLDPDiscoveryTimeoutSec {
		t.Errorf("unexpected LLDP defaults: field=%q path=%q timeout=%d",
			cfg.LLDPTorIDField, cfg.LLDPCLIPath, cfg.LLDPDiscoveryTimeoutSec)
	}

	// Self-protection is opt-in: disabled by default, with sane threshold
	// defaults so that merely enabling it needs no other settings.
	if cfg.SelfProtectionEnabled != DefaultSelfProtectionEnabled {
		t.Errorf("SelfProtectionEnabled = %v, want %v", cfg.SelfProtectionEnabled, DefaultSelfProtectionEnabled)
	}
	if cfg.WatchdogIntervalSec != DefaultWatchdogIntervalSec {
		t.Errorf("WatchdogIntervalSec = %d, want %d", cfg.WatchdogIntervalSec, DefaultWatchdogIntervalSec)
	}
	if cfg.MaxMemoryMB != 0 {
		t.Errorf("MaxMemoryMB = %d, want 0 (disabled)", cfg.MaxMemoryMB)
	}
	if cfg.MaxProcs != 0 {
		t.Errorf("MaxProcs = %d, want 0 (Go default)", cfg.MaxProcs)
	}
	if cfg.ThrottleMemoryRatio != DefaultThrottleMemoryRatio {
		t.Errorf("ThrottleMemoryRatio = %g, want %g", cfg.ThrottleMemoryRatio, DefaultThrottleMemoryRatio)
	}
	if cfg.ThrottleCPUPercent != DefaultThrottleCPUPercent {
		t.Errorf("ThrottleCPUPercent = %g, want %g", cfg.ThrottleCPUPercent, float64(DefaultThrottleCPUPercent))
	}
}

func TestLoadAgentConfig_ExplicitMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	if _, err := LoadAgentConfig(path, nil); err == nil {
		t.Fatal("expected error for missing explicit --config path")
	}
}

func TestLoadAgentConfig_FlagOverridesEnvAndFile(t *testing.T) {
	path := writeYAML(t, "agent.yaml", "controller_addr: \"file-addr:1\"\n")
	t.Setenv("RPINGMESH_CONTROLLER_ADDR", "env-addr:2")

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindAgentFlags(flags)
	if err := flags.Set("controller-addr", "flag-addr:3"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg, err := LoadAgentConfig(path, flags)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ControllerAddr != "flag-addr:3" {
		t.Errorf("ControllerAddr = %q, want flag-addr:3 (flag overrides env and file)", cfg.ControllerAddr)
	}
}

func TestLoadAgentConfig_EnvOverridesFile(t *testing.T) {
	path := writeYAML(t, "agent.yaml", "controller_addr: \"file-addr:1\"\n")
	t.Setenv("RPINGMESH_CONTROLLER_ADDR", "env-addr:2")

	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ControllerAddr != "env-addr:2" {
		t.Errorf("ControllerAddr = %q, want env-addr:2 (env overrides file)", cfg.ControllerAddr)
	}
}

// TestLoadAgentConfig_EnvValidation feeds single RPINGMESH_* values through
// the whole load path (env parsing, struct assembly, Validate). Boundary
// values that must be accepted sit next to the values just past them.
func TestLoadAgentConfig_EnvValidation(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		wantErr    string
	}{
		{"RPINGMESH_OTEL_COLLECTOR_ADDR", "grpc://collector:4317", "otel_collector_addr"},
		{"RPINGMESH_LOG_LEVEL", "not-a-level", "log_level"},
		{"RPINGMESH_LOG_FORMAT", "logfmt", "log_format"},
		{"RPINGMESH_GID_INDEX", "-1", "gid_index"},
		{"RPINGMESH_GID_INDEX", "255", ""},
		{"RPINGMESH_GID_INDEX", "256", "gid_index"},
		{"RPINGMESH_SERVICE_LEVEL", "-1", "service_level"},
		{"RPINGMESH_SERVICE_LEVEL", "8", "service_level"},
		{"RPINGMESH_TRAFFIC_CLASS", "-1", "traffic_class"},
		{"RPINGMESH_TRAFFIC_CLASS", "256", "traffic_class"},
		{"RPINGMESH_CQ_POLL_MODE", "spin", "cq_poll_mode"},
		{"RPINGMESH_EVENT_RING_CAPACITY", "8192", ""},
		{"RPINGMESH_EVENT_RING_CAPACITY", "3000", "event_ring_capacity"},
		{"RPINGMESH_METRICS_TARGET_RNIC_LABELS", "histograms", "metrics_target_rnic_labels"},
		{"RPINGMESH_METRICS_TARGET_RNIC_LABELS_SCOPE", "inter_tor", "metrics_target_rnic_labels_scope"},
		// A limit below the SDK default would also cap the default
		// instruments; only 0 or a raised limit is accepted.
		{"RPINGMESH_METRICS_CARDINALITY_LIMIT", "-1", "metrics_cardinality_limit"},
		{"RPINGMESH_METRICS_CARDINALITY_LIMIT", "1", "metrics_cardinality_limit"},
		{"RPINGMESH_METRICS_CARDINALITY_LIMIT", "1999", "metrics_cardinality_limit"},
		{"RPINGMESH_METRICS_CARDINALITY_LIMIT", "2000", ""},
		// probe_interval_ms=0 would panic time.NewTicker.
		{"RPINGMESH_PROBE_INTERVAL_MS", "0", "probe_interval_ms"},
		{"RPINGMESH_TLS_MODE", TLSModeMTLS, "tls_ca_file is required"},
		{"RPINGMESH_TLS_MODE", "bogus", "tls_mode must be one of"},
	} {
		t.Run(tc.env+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.env, tc.value)
			_, err := LoadAgentConfig("", nil)
			checkErr(t, err, tc.wantErr)
		})
	}
}

// TestLoadAgentConfig_YAMLValidation covers rules on list and map keys,
// which environment variables cannot express.
func TestLoadAgentConfig_YAMLValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		yaml, wantErr string
	}{
		"device_tor_ids empty value":    {"device_tor_ids:\n  mlx5_0: \"  \"\n", "device_tor_ids[mlx5_0] must not be empty"},
		"device_tor_ids reserved value": {"device_tor_ids:\n  mlx5_0: \"unspecified\"\n", "is reserved for untagged agents"},
		"device_plane_ids empty value":  {"device_plane_ids:\n  mlx5_0: \"  \"\n", "device_plane_ids[mlx5_0] must not be empty"},
		"excluded_device_names empty":   {"excluded_device_names: [\"  \"]\n", "excluded_device_names has an empty device name"},
		"device both allowed and excluded": {
			"allowed_device_names: [mlx5_0, mlx5_1]\nexcluded_device_names: [MLX5_1]\n",
			"listed in both allowed_device_names and excluded_device_names",
		},
		"excluded_gid_cidrs bare address": {"excluded_gid_cidrs: [10.0.0.1]\n", "excluded_gid_cidrs"},
		"excluded_gid_cidrs garbage":      {"excluded_gid_cidrs: [mgmt]\n", "excluded_gid_cidrs"},
		"mapped_devices_only without map": {"mapped_devices_only: true\n", "mapped_devices_only requires"},
		"lldp_tor_id_field unknown":       {"lldp_tor_id_field: port_id\n", "lldp_tor_id_field"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadAgentConfig(writeYAML(t, "agent.yaml", tc.yaml), nil)
			checkErr(t, err, tc.wantErr)
		})
	}
}

func TestLoadAgentConfig_CQPollModeFromEnv(t *testing.T) {
	for _, mode := range []string{CQPollModeAuto, CQPollModeEvent, CQPollModeBusy} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("RPINGMESH_CQ_POLL_MODE", mode)
			cfg, err := LoadAgentConfig("", nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.CQPollMode != mode {
				t.Errorf("CQPollMode = %q, want %q", cfg.CQPollMode, mode)
			}
		})
	}
}

func TestLoadAgentConfig_MetricsTargetRnicLabelsFromEnv(t *testing.T) {
	t.Setenv("RPINGMESH_METRICS_TARGET_RNIC_LABELS", MetricsTargetRnicLabelsAll)
	t.Setenv("RPINGMESH_METRICS_TARGET_RNIC_LABELS_SCOPE", MetricsTargetRnicLabelsScopeAll)
	t.Setenv("RPINGMESH_METRICS_CARDINALITY_LIMIT", "10000")
	t.Setenv("RPINGMESH_METRICS_PROBER_DELAY_TARGET_TOR", "true")
	t.Setenv("RPINGMESH_METRICS_RESPONDER_DELAY_TARGET_TOR", "false")

	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MetricsTargetRnicLabels != MetricsTargetRnicLabelsAll {
		t.Errorf("MetricsTargetRnicLabels = %q, want %q", cfg.MetricsTargetRnicLabels, MetricsTargetRnicLabelsAll)
	}
	if cfg.MetricsTargetRnicLabelsScope != MetricsTargetRnicLabelsScopeAll {
		t.Errorf("MetricsTargetRnicLabelsScope = %q, want %q",
			cfg.MetricsTargetRnicLabelsScope, MetricsTargetRnicLabelsScopeAll)
	}
	if cfg.MetricsCardinalityLimit != 10000 {
		t.Errorf("MetricsCardinalityLimit = %d, want 10000", cfg.MetricsCardinalityLimit)
	}
	if !cfg.MetricsProberDelayTargetTor {
		t.Error("MetricsProberDelayTargetTor = false, want true")
	}
	if cfg.MetricsResponderDelayTargetTor {
		t.Error("MetricsResponderDelayTargetTor = true, want false")
	}
}

func TestLoadAgentConfig_EventRingCapacityFromEnv(t *testing.T) {
	t.Setenv("RPINGMESH_EVENT_RING_CAPACITY", "8192")
	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := cfg.EffectiveEventRingCapacity(); got != 8192 {
		t.Errorf("EffectiveEventRingCapacity = %d, want 8192", got)
	}
	if got := (&AgentConfig{}).EffectiveEventRingCapacity(); got != DefaultEventRingCapacity {
		t.Errorf("EffectiveEventRingCapacity of a zero value = %d, want %d", got, DefaultEventRingCapacity)
	}
}

// TestEffectiveProbeRates verifies the per-pinglist-type rate resolution,
// including the backward-compatible fallback: when a type-specific rate is 0
// (unset) it inherits the legacy target_probe_rate_per_second.
func TestEffectiveProbeRates(t *testing.T) {
	cases := []struct {
		name                      string
		target, torMesh, interTor int
		wantTorMesh, wantInterTor int
	}{
		{"both_unset_falls_back_to_target", 10, 0, 0, 10, 10},
		{"differentiated_paper_rates", 10, 10, 1, 10, 1},
		{"only_inter_tor_set_tor_mesh_inherits", 8, 0, 5, 8, 5},
		{"only_tor_mesh_set_inter_tor_inherits", 7, 12, 0, 12, 7},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &AgentConfig{
				TargetProbeRatePerSecond:   tc.target,
				TorMeshProbeRatePerSecond:  tc.torMesh,
				InterTorProbeRatePerSecond: tc.interTor,
			}
			if got := cfg.EffectiveTorMeshProbeRate(); got != tc.wantTorMesh {
				t.Errorf("EffectiveTorMeshProbeRate() = %d, want %d", got, tc.wantTorMesh)
			}
			if got := cfg.EffectiveInterTorProbeRate(); got != tc.wantInterTor {
				t.Errorf("EffectiveInterTorProbeRate() = %d, want %d", got, tc.wantInterTor)
			}
		})
	}
}

func TestAgentConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(c *AgentConfig)
		wantErr string
	}{
		{"valid", func(c *AgentConfig) {}, ""},
		{"reserved tor_id", func(c *AgentConfig) { c.TorID = "unspecified" }, "tor_id"},
		{"reserved tor_id with surrounding whitespace", func(c *AgentConfig) { c.TorID = " unspecified " }, "tor_id"},
		{"unknown is a valid named ToR", func(c *AgentConfig) { c.TorID = "unknown" }, ""},
		{
			"device_tor_ids empty device name",
			func(c *AgentConfig) { c.DeviceTorIDs = map[string]string{" ": "leaf-a"} },
			"device_tor_ids has an empty device name",
		},
		{
			"device_plane_ids empty device name",
			func(c *AgentConfig) { c.DevicePlaneIDs = map[string]string{" ": "rail0"} },
			"device_plane_ids has an empty device name",
		},
		{"negative gid index", func(c *AgentConfig) { c.GIDIndex = -1 }, "gid_index"},
		{"gid index at max is valid", func(c *AgentConfig) { c.GIDIndex = MaxGIDIndex }, ""},
		{"gid index exceeds max", func(c *AgentConfig) { c.GIDIndex = MaxGIDIndex + 1 }, "gid_index"},
		{"valid service level and traffic class at bounds", func(c *AgentConfig) { c.ServiceLevel = 7; c.TrafficClass = 255 }, ""},
		{"negative service level", func(c *AgentConfig) { c.ServiceLevel = -1 }, "service_level"},
		{"service level exceeds max", func(c *AgentConfig) { c.ServiceLevel = 8 }, "service_level"},
		{"negative traffic class", func(c *AgentConfig) { c.TrafficClass = -1 }, "traffic_class"},
		{"traffic class exceeds max", func(c *AgentConfig) { c.TrafficClass = 256 }, "traffic_class"},
		{"invalid cq poll mode", func(c *AgentConfig) { c.CQPollMode = "spin" }, "cq_poll_mode"},
		{"busy cq poll mode", func(c *AgentConfig) { c.CQPollMode = CQPollModeBusy }, ""},
		{"event ring capacity at min", func(c *AgentConfig) { c.EventRingCapacity = MinEventRingCapacity }, ""},
		{"event ring capacity at max", func(c *AgentConfig) { c.EventRingCapacity = MaxEventRingCapacity }, ""},
		{"event ring capacity below min", func(c *AgentConfig) { c.EventRingCapacity = MinEventRingCapacity / 2 }, "event_ring_capacity"},
		{"event ring capacity above max", func(c *AgentConfig) { c.EventRingCapacity = MaxEventRingCapacity * 2 }, "event_ring_capacity"},
		{"event ring capacity not a power of two", func(c *AgentConfig) { c.EventRingCapacity = 3000 }, "event_ring_capacity"},
		{"zero probe interval", func(c *AgentConfig) { c.ProbeIntervalMS = 0 }, "probe_interval_ms"},
		{"zero flow label rotation period", func(c *AgentConfig) { c.FlowLabelRotationPeriodSec = 0 }, "flow_label_rotation_period_sec"},
		// A negative per-type rate would be silently read as "disabled" by
		// the limiter, defeating the intended cap.
		{"negative tor-mesh probe rate", func(c *AgentConfig) { c.TorMeshProbeRatePerSecond = -1 }, "tor_mesh_probe_rate_per_second"},
		{"negative inter-tor probe rate", func(c *AgentConfig) { c.InterTorProbeRatePerSecond = -1 }, "inter_tor_probe_rate_per_second"},
		{"differentiated probe rates", func(c *AgentConfig) { c.TorMeshProbeRatePerSecond = 10; c.InterTorProbeRatePerSecond = 1 }, ""},
		{"negative service tracing rate", func(c *AgentConfig) { c.ServiceTracingProbeRatePerSecond = -1 }, "service_tracing_probe_rate_per_second"},
		{"service tracing disabled ignores a zero rate", func(c *AgentConfig) { c.ServiceTracingProbeRatePerSecond = 0 }, ""},
		{
			"service tracing enabled needs a rate",
			func(c *AgentConfig) {
				c.ServiceTracingEnabled = true
				c.ServiceTracingProbeRatePerSecond = 0
				c.ServiceTracingProbeIntervalMS = 10
			},
			"service_tracing_probe_rate_per_second",
		},
		{
			"service tracing enabled needs an interval",
			func(c *AgentConfig) {
				c.ServiceTracingEnabled = true
				c.ServiceTracingProbeRatePerSecond = 100
				c.ServiceTracingProbeIntervalMS = 0
			},
			"service_tracing_probe_interval_ms",
		},
		{
			"service tracing enabled with rate and interval",
			func(c *AgentConfig) {
				c.ServiceTracingEnabled = true
				c.ServiceTracingProbeRatePerSecond = 100
				c.ServiceTracingProbeIntervalMS = 10
			},
			"",
		},
		{"analysis reporting needs a window", func(c *AgentConfig) { c.AnalysisReportEnabled = true }, "analysis_window_sec"},
		{"analysis reporting with a window", func(c *AgentConfig) { c.AnalysisReportEnabled = true; c.AnalysisWindowSec = 30 }, ""},
		{"tls_mode disabled requires no certificate files", func(c *AgentConfig) { c.TLSMode = TLSModeDisabled }, ""},
		{"unknown tls_mode is rejected", func(c *AgentConfig) { c.TLSMode = "bogus" }, "tls_mode must be one of"},
		{"tls_mode=tls without ca file is rejected", func(c *AgentConfig) { c.TLSMode = TLSModeTLS }, "tls_ca_file is required"},
		{"tls_mode=mtls without ca/cert/key is rejected", func(c *AgentConfig) { c.TLSMode = TLSModeMTLS }, "tls_ca_file is required"},
		{
			"self-protection enabled with valid thresholds",
			func(c *AgentConfig) { enableSelfProtection(c) },
			"",
		},
		{
			"self-protection enabled rejects zero watchdog interval",
			func(c *AgentConfig) { enableSelfProtection(c); c.WatchdogIntervalSec = 0 },
			"watchdog_interval_sec",
		},
		{
			"self-protection enabled rejects memory ratio of zero",
			func(c *AgentConfig) { enableSelfProtection(c); c.ThrottleMemoryRatio = 0 },
			"throttle_memory_ratio",
		},
		{
			"self-protection enabled rejects memory ratio above one",
			func(c *AgentConfig) { enableSelfProtection(c); c.ThrottleMemoryRatio = 1.5 },
			"throttle_memory_ratio",
		},
		{
			"self-protection enabled rejects cpu percent of zero",
			func(c *AgentConfig) { enableSelfProtection(c); c.ThrottleCPUPercent = 0 },
			"throttle_cpu_percent",
		},
		{
			"self-protection enabled rejects cpu percent above 100",
			func(c *AgentConfig) { enableSelfProtection(c); c.ThrottleCPUPercent = 101 },
			"throttle_cpu_percent",
		},
		{"self-protection disabled ignores throttle knobs", func(c *AgentConfig) { c.SelfProtectionEnabled = false }, ""},
		{"negative max_memory_mb rejected regardless of self-protection", func(c *AgentConfig) { c.MaxMemoryMB = -1 }, "max_memory_mb"},
		{"negative max_procs rejected regardless of self-protection", func(c *AgentConfig) { c.MaxProcs = -1 }, "max_procs"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validAgentConfig()
			tc.mutate(&cfg)
			checkErr(t, cfg.Validate(), tc.wantErr)
		})
	}
}

// enableSelfProtection turns the watchdog on with thresholds that pass
// Validate; cases then break one of them.
func enableSelfProtection(c *AgentConfig) {
	c.SelfProtectionEnabled = true
	c.WatchdogIntervalSec = 5
	c.ThrottleMemoryRatio = 0.9
	c.ThrottleCPUPercent = 90
}

// TestAgentConfig_Validate_MTLSWithRealFiles verifies that tls_mode=mtls
// passes Validate() once all three certificate files actually exist on
// disk, using freshly generated test certificates rather than a hard-coded
// stub path (real existence checking is the behavior under test).
func TestAgentConfig_Validate_MTLSWithRealFiles(t *testing.T) {
	certs := tlscerts.WriteFileSet(t)

	cfg := validAgentConfig()
	cfg.TLSMode = TLSModeMTLS
	cfg.TLSCertFile = certs.ClientCertFile
	cfg.TLSKeyFile = certs.ClientKeyFile
	cfg.TLSCAFile = certs.CAFile
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil when all tls files exist", err)
	}
}

// --- device selection and topology ---

func TestLoadAgentConfig_DeviceTorIDs(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `tor_id: "host-tor"
device_tor_ids:
  mlx5_0: "leaf-a"
  MLX5_1: " leaf-b "
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cases := map[string]string{
		"mlx5_0": "leaf-a",
		"mlx5_1": "leaf-b",   // key case and value whitespace are normalized
		"MLX5_0": "leaf-a",   // device names match case-insensitively
		"mlx5_2": "host-tor", // unlisted devices use tor_id
	}
	for dev, want := range cases {
		if got := cfg.TorIDForDevice(dev); got != want {
			t.Errorf("TorIDForDevice(%q) = %q, want %q", dev, got, want)
		}
	}
}

func TestLoadAgentConfig_ExcludedDeviceNames(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `excluded_device_names:
  - mlx5_2
  - " MLX5_3 "
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cases := map[string]bool{
		"mlx5_2": true,
		"MLX5_2": true, // device names match case-insensitively
		"mlx5_3": true, // list entries are trimmed and case-folded
		"mlx5_0": false,
		"":       false,
	}
	for dev, want := range cases {
		if got := cfg.IsDeviceExcluded(dev); got != want {
			t.Errorf("IsDeviceExcluded(%q) = %v, want %v", dev, got, want)
		}
	}
}

// Whitespace-separated env lists are a Viper convention this package relies
// on for every []string key.
func TestLoadAgentConfig_ListsFromEnv(t *testing.T) {
	t.Setenv("RPINGMESH_EXCLUDED_DEVICE_NAMES", "mlx5_4 mlx5_5")
	t.Setenv("RPINGMESH_EXCLUDED_GID_CIDRS", "10.0.0.0/24 192.168.0.0/16")
	cfg, err := LoadAgentConfig("", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsDeviceExcluded("mlx5_4") || !cfg.IsDeviceExcluded("mlx5_5") {
		t.Errorf("ExcludedDeviceNames = %v, want mlx5_4 and mlx5_5", cfg.ExcludedDeviceNames)
	}
	if _, ok := cfg.ExcludedGIDCIDR("192.168.3.4"); !ok {
		t.Errorf("ExcludedGIDCIDRs = %v, want 192.168.0.0/16 included", cfg.ExcludedGIDCIDRs)
	}
}

func TestLoadAgentConfig_ExcludedGIDCIDRs(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `excluded_gid_cidrs:
  - 10.0.0.0/24
  - " fd00:1::/64 "
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cases := map[string]string{
		"10.0.0.7":        "10.0.0.0/24",
		"::ffff:10.0.0.7": "10.0.0.0/24", // IPv4-mapped form matches IPv4 networks
		"10.0.1.7":        "",
		"fd00:0001:0000:0000:0000:0000:0000:0005": "fd00:1::/64", // full-width GID text
		"fe80::1":   "",
		"":          "",
		"not-an-ip": "",
	}
	for ip, want := range cases {
		got, ok := cfg.ExcludedGIDCIDR(ip)
		if got != want || ok != (want != "") {
			t.Errorf("ExcludedGIDCIDR(%q) = (%q, %v), want %q", ip, got, ok, want)
		}
	}
}

func TestLoadAgentConfig_MappedDevicesOnly(t *testing.T) {
	path := writeYAML(t, "agent.yaml", "mapped_devices_only: true\ndevice_tor_ids:\n  mlx5_0: leaf-a\n")
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.MappedDevicesOnly {
		t.Error("MappedDevicesOnly = false, want true")
	}
}

func TestLoadAgentConfig_LLDPSettings(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `lldp_tor_discovery: true
lldp_tor_id_field: chassis_id
lldpcli_path: /usr/sbin/lldpcli
lldp_discovery_timeout_sec: 0
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.LLDPTorDiscovery || cfg.LLDPTorIDField != "chassis_id" ||
		cfg.LLDPCLIPath != "/usr/sbin/lldpcli" || cfg.LLDPDiscoveryTimeoutSec != 0 {
		t.Errorf("unexpected LLDP settings: %+v", cfg)
	}
	if _, ok := cfg.DeviceTorID("mlx5_0"); ok {
		t.Error("DeviceTorID should report no entry without device_tor_ids")
	}
}

func TestLoadAgentConfig_DevicePlaneIDs(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `plane_id: " host-plane "
device_plane_ids:
  mlx5_0: "rail0"
  MLX5_1: " rail1 "
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PlaneID != "host-plane" {
		t.Errorf("PlaneID = %q, want host-plane (trimmed)", cfg.PlaneID)
	}
	cases := map[string]string{
		"mlx5_0": "rail0",
		"mlx5_1": "rail1",      // key case and value whitespace are normalized
		"MLX5_0": "rail0",      // device names match case-insensitively
		"mlx5_2": "host-plane", // unlisted devices use plane_id
	}
	for dev, want := range cases {
		if got := cfg.PlaneIDForDevice(dev); got != want {
			t.Errorf("PlaneIDForDevice(%q) = %q, want %q", dev, got, want)
		}
	}
}

func TestLoadAgentConfig_PlaneIDPrecedence(t *testing.T) {
	path := writeYAML(t, "agent.yaml", "plane_id: file-plane\n")
	t.Setenv("RPINGMESH_PLANE_ID", "env-plane")

	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PlaneID != "env-plane" {
		t.Errorf("PlaneID = %q, want env-plane (env overrides file)", cfg.PlaneID)
	}

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	BindAgentFlags(flags)
	if err := flags.Set("plane-id", "flag-plane"); err != nil {
		t.Fatalf("flags.Set: %v", err)
	}
	cfg, err = LoadAgentConfig(path, flags)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PlaneID != "flag-plane" {
		t.Errorf("PlaneID = %q, want flag-plane (flag overrides env)", cfg.PlaneID)
	}
}

// TestLoadAgentConfig_DevicePlaneIDsToleratesExcludedDevices checks that a
// fleet-wide device_plane_ids map naming a device this host excludes (or does
// not allow) still loads; the agent only warns about such entries.
func TestLoadAgentConfig_DevicePlaneIDsToleratesExcludedDevices(t *testing.T) {
	path := writeYAML(t, "agent.yaml", `allowed_device_names: [mlx5_0]
excluded_device_names: [mlx5_1]
device_plane_ids:
  mlx5_0: rail0
  mlx5_1: rail1
  mlx5_2: rail2
`)
	cfg, err := LoadAgentConfig(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsDeviceAllowed("MLX5_0") || cfg.IsDeviceAllowed("mlx5_2") {
		t.Errorf("IsDeviceAllowed: mlx5_0=%v mlx5_2=%v, want true/false",
			cfg.IsDeviceAllowed("MLX5_0"), cfg.IsDeviceAllowed("mlx5_2"))
	}
	if !(&AgentConfig{}).IsDeviceAllowed("anything") {
		t.Error("IsDeviceAllowed with no allowed_device_names should be true")
	}
}

// --- log_format ---

// TestLoadConfig_LogFormatPrecedence checks flag > env > YAML > default for
// log_format on both binaries.
func TestLoadConfig_LogFormatPrecedence(t *testing.T) {
	type loader func(path string, flags *pflag.FlagSet) (string, error)
	loaders := map[string]struct {
		bind func(*pflag.FlagSet)
		load loader
	}{
		"agent": {BindAgentFlags, func(p string, f *pflag.FlagSet) (string, error) {
			c, err := LoadAgentConfig(p, f)
			if err != nil {
				return "", err
			}
			return c.LogFormat, nil
		}},
		"controller": {BindControllerFlags, func(p string, f *pflag.FlagSet) (string, error) {
			c, err := LoadControllerConfig(p, f)
			if err != nil {
				return "", err
			}
			return c.LogFormat, nil
		}},
	}
	for name, l := range loaders {
		t.Run(name, func(t *testing.T) {
			path := writeYAML(t, "cfg.yaml", "log_format: json\n")
			if got, err := l.load(path, nil); err != nil || got != "json" {
				t.Fatalf("YAML: got %q, %v; want json", got, err)
			}

			t.Setenv("RPINGMESH_LOG_FORMAT", "console")
			if got, err := l.load(path, nil); err != nil || got != "console" {
				t.Fatalf("env over YAML: got %q, %v; want console", got, err)
			}

			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			l.bind(flags)
			if got, err := l.load(path, flags); err != nil || got != "console" {
				t.Fatalf("unset flag must not override env: got %q, %v", got, err)
			}
			if err := flags.Set("log-format", "json"); err != nil {
				t.Fatalf("flags.Set: %v", err)
			}
			if got, err := l.load(path, flags); err != nil || got != "json" {
				t.Fatalf("flag over env: got %q, %v; want json", got, err)
			}
		})
	}
}

// TestLoadControllerConfig_RenamedKeys covers the deprecated analyzer_sla_*
// aliases of analyzer_slo_*: each source (file, env, flag) still sets the
// new field, the load reports one deprecation per alias in use, the new key
// wins when both are set, and a configuration without the old keys reports
// nothing.
func TestLoadControllerConfig_RenamedKeys(t *testing.T) {
	t.Run("old keys in file", func(t *testing.T) {
		path := writeYAML(t, "controller.yaml",
			"analyzer_sla_loss_ratio: 0.05\nanalyzer_sla_network_rtt_p99_ns: 250000\n")
		cfg, err := LoadControllerConfig(path, nil)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if cfg.AnalyzerSLOLossRatio != 0.05 {
			t.Errorf("AnalyzerSLOLossRatio = %v, want 0.05 (from analyzer_sla_loss_ratio)", cfg.AnalyzerSLOLossRatio)
		}
		if cfg.AnalyzerSLONetworkRTTP99Ns != 250000 {
			t.Errorf("AnalyzerSLONetworkRTTP99Ns = %d, want 250000 (from analyzer_sla_network_rtt_p99_ns)", cfg.AnalyzerSLONetworkRTTP99Ns)
		}
		if len(cfg.Deprecations) != 2 {
			t.Fatalf("Deprecations = %q, want one warning per old key", cfg.Deprecations)
		}
		for i, want := range []string{"analyzer_sla_loss_ratio", "analyzer_sla_network_rtt_p99_ns"} {
			if !strings.Contains(cfg.Deprecations[i], `"`+want+`"`) || !strings.Contains(cfg.Deprecations[i], "deprecated") {
				t.Errorf("Deprecations[%d] = %q, want a deprecation warning naming %q", i, cfg.Deprecations[i], want)
			}
		}
	})

	t.Run("old env var", func(t *testing.T) {
		t.Setenv("RPINGMESH_ANALYZER_SLA_LOSS_RATIO", "0.1")
		cfg, err := LoadControllerConfig("", nil)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if cfg.AnalyzerSLOLossRatio != 0.1 {
			t.Errorf("AnalyzerSLOLossRatio = %v, want 0.1 (from RPINGMESH_ANALYZER_SLA_LOSS_RATIO)", cfg.AnalyzerSLOLossRatio)
		}
		if len(cfg.Deprecations) != 1 || !strings.Contains(cfg.Deprecations[0], "RPINGMESH_ANALYZER_SLA_LOSS_RATIO") {
			t.Errorf("Deprecations = %q, want one warning naming the env var", cfg.Deprecations)
		}
	})

	t.Run("new env var", func(t *testing.T) {
		t.Setenv("RPINGMESH_ANALYZER_SLO_NETWORK_RTT_P99_NS", "750000")
		cfg, err := LoadControllerConfig("", nil)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if cfg.AnalyzerSLONetworkRTTP99Ns != 750000 {
			t.Errorf("AnalyzerSLONetworkRTTP99Ns = %d, want 750000", cfg.AnalyzerSLONetworkRTTP99Ns)
		}
		if len(cfg.Deprecations) != 0 {
			t.Errorf("Deprecations = %q, want none for the new key", cfg.Deprecations)
		}
	})

	t.Run("old flag", func(t *testing.T) {
		flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
		BindControllerFlags(flags)
		if err := flags.Parse([]string{"--analyzer-sla-loss-ratio=0.2"}); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		cfg, err := LoadControllerConfig("", flags)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if cfg.AnalyzerSLOLossRatio != 0.2 {
			t.Errorf("AnalyzerSLOLossRatio = %v, want 0.2 (from --analyzer-sla-loss-ratio)", cfg.AnalyzerSLOLossRatio)
		}
		if len(cfg.Deprecations) != 1 || !strings.Contains(cfg.Deprecations[0], "--analyzer-sla-loss-ratio") {
			t.Errorf("Deprecations = %q, want one warning naming the flag", cfg.Deprecations)
		}
	})

	t.Run("new key wins over old key", func(t *testing.T) {
		// The old key comes from the environment, which outranks the file
		// for one key; the new key still wins because it is set at all.
		path := writeYAML(t, "controller.yaml", "analyzer_slo_loss_ratio: 0.03\n")
		t.Setenv("RPINGMESH_ANALYZER_SLA_LOSS_RATIO", "0.5")
		cfg, err := LoadControllerConfig(path, nil)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if cfg.AnalyzerSLOLossRatio != 0.03 {
			t.Errorf("AnalyzerSLOLossRatio = %v, want 0.03 (new key set, old key ignored)", cfg.AnalyzerSLOLossRatio)
		}
		if len(cfg.Deprecations) != 1 || !strings.Contains(cfg.Deprecations[0], "ignored") {
			t.Errorf("Deprecations = %q, want one warning that the old key is ignored", cfg.Deprecations)
		}
	})

	t.Run("old key is validated under the new name", func(t *testing.T) {
		path := writeYAML(t, "controller.yaml", "analyzer_sla_loss_ratio: 1.5\n")
		_, err := LoadControllerConfig(path, nil)
		checkErr(t, err, "analyzer_slo_loss_ratio")
	})

	t.Run("no old keys", func(t *testing.T) {
		cfg, err := LoadControllerConfig("", nil)
		if err != nil {
			t.Fatalf("LoadControllerConfig: %v", err)
		}
		if len(cfg.Deprecations) != 0 {
			t.Errorf("Deprecations = %q, want none", cfg.Deprecations)
		}
	})
}

func TestRedactDatabaseURI(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://localhost:4001", "http://localhost:4001"},
		{"http://rq:s3cret@rqlite.example:4001", "http://rq:xxxxx@rqlite.example:4001"},
		{"http://rq:s3%cret@rqlite.example:4001", "http://rq:xxxxx@rqlite.example:4001"},
		{"postgres://rpm@db.example/rpingmesh?sslmode=verify-full", "postgres://rpm@db.example/rpingmesh?sslmode=verify-full"},
		{"postgres://rpm:s3cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:s3%cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:s3cret@[2001:db8::1]:5432,[2001:db8::2]:5432/rpingmesh", "postgres://rpm:xxxxx@[2001:db8::1]:5432,[2001:db8::2]:5432/rpingmesh"},
		// Passwords that pgx accepts and net/url splits elsewhere.
		{"postgres://rpm:2024#s3cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:?s3cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:#s3cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:42?s3cret@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://db.example/rpingmesh?user=rpm&Password=s3cret", "postgres://db.example/rpingmesh?user=rpm&Password=xxxxx"},
		{"postgres://db.example/rpingmesh?sslpassword=s3cret&sslmode=verify-full", "postgres://db.example/rpingmesh?sslpassword=xxxxx&sslmode=verify-full"},
		{"postgres://db.example/rpingmesh?user=rpm&password=s3;cret", "postgres://db.example/rpingmesh?user=rpm&password=xxxxx"},
		{"postgres://db.example/rpingmesh?password=s3%zzcret", "postgres://db.example/rpingmesh?password=xxxxx"},
		{"postgres://db.example/rpingmesh?pass%77ord=s3cret", "postgres://db.example/rpingmesh?pass%77ord=xxxxx"},
		{"postgres://db.example/rpingmesh?pass%zzord=s3cret", "postgres://db.example/rpingmesh?pass%zzord=xxxxx"},
		// Where the password ends is ambiguous: an unescaped '/' in it.
		{"postgres://rpm:s3/cret@db.example/rpingmesh", "postgres://(not shown)"},
		{"http://rq:s3cret@rqlite.example:4001/#frag", "http://(not shown)"},
		{"not a URI s3cret", "(not shown)"},
	} {
		got := RedactDatabaseURI(tc.in)
		if got != tc.want {
			t.Errorf("RedactDatabaseURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "s3") || strings.Contains(got, "cret") {
			t.Errorf("RedactDatabaseURI(%q) leaks the password: %q", tc.in, got)
		}
	}
}

// TestRedactDatabaseURI_AmbiguousForms checks strings that also read as a
// keyword/value connection string of libpq and pgx, or whose scheme is not a
// URI scheme: no reading of them may show a password.
func TestRedactDatabaseURI_AmbiguousForms(t *testing.T) {
	for _, tc := range []struct{ in, want, secret string }{
		// Found by FuzzRedactDatabaseURI: "0=" is not a scheme, and pgx reads
		// the string as keyword/value with password 0000.
		{"0=:// password=0000", "(not shown)", "0000"},
		// Keyword/value strings, with and without a "://" in a value.
		{"host=db.example password=s3cret dbname=rpingmesh", "(not shown)", "s3cret"},
		{"host=db.example options=-cx://y password=s3cret", "(not shown)", "s3cret"},
		{"password=s3cret host=x://y", "(not shown)", "s3cret"},
		{"password='s3 cret' host=x://y", "(not shown)", "s3 cret"},
		{`password='a b\'s3cret' host=x://y`, "(not shown)", "s3cret"},
		{`host=x://y password=a\ s3cret`, "(not shown)", "s3cret"},
		// A valid scheme, then a second pair after whitespace or a quote.
		{"x://y password=s3cret", "x://(not shown)", "s3cret"},
		{"x://y\tpassword=s3cret", "x://(not shown)", "s3cret"},
		{"x://y\npassword=s3cret", "x://(not shown)", "s3cret"},
		{"x://y='z'password=s3cret", "x://(not shown)", "s3cret"},
		{"POSTGRES://db.example password=s3cret", "POSTGRES://(not shown)", "s3cret"},
		{"postgres://db.example/rpingmesh password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rpingmesh?sslmode=disable password=s3cret", "postgres://(not shown)", "s3cret"},
		{"http://rq:s3cret@rqlite.example:4001 password=s3cret", "http://(not shown)", "s3cret"},
		// Malformed URIs: a space or a quote in the user information.
		{"postgres://rpm:s3 cret@db.example/rpingmesh", "postgres://(not shown)", "s3 cret"},
		{"postgres://rpm:it's3cret@db.example/rpingmesh", "postgres://(not shown)", "s3cret"},
		{"postgres://rpm: s3cret@db.example/rpingmesh", "postgres://(not shown)", "s3cret"},
		// A '?' in the user information starts the query for net/url, which
		// then reads a password parameter after the '@'.
		{"A://?@&pAssword=0000", "A://(not shown)", "0000"},
		{"http://?@&password=s3cret", "http://(not shown)", "s3cret"},
		{"http://?password=s3cret@rqlite.example:4001", "http://(not shown)", "s3cret"},
		{"postgres://rpm:?x@db.example/rpingmesh?password=s3cret", "postgres://(not shown)", "s3cret"},
		// "@host" forgotten: the password reads as a port that is not digits.
		{"postgres://rpm:s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://rpm:s3cret/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://rpm:s3cret?sslmode=disable", "postgres://(not shown)", "s3cret"},
		{"http://rq:s3cret", "http://(not shown)", "s3cret"},
		{"postgres://db1.example:5432,rpm:s3cret/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://rpm:s3:5432/rp", "postgres://(not shown)", "rpm:s3"},
		{"postgres://[2001:db8::1]:s3cret/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://[2001:db8::1]s3cret/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://[2001:db8::s3cret/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://rpm:pw@db.example:s3cret/rp", "postgres://(not shown)", "s3cret"},
		// A password= outside the query parameters.
		{"postgres://rpm:s3cret@db.example/rp;password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp&password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp?options=x;PASSWORD=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp?sslmode=disable;sslpassword=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://password=s3cret@db.example/rp", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp?application_name=password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp?password=xxxxxs3cret", "postgres://db.example/rp?password=xxxxx", "s3cret"},
		// Invalid UTF-8 and letters whose lower case is longer must not shift
		// where a password= is found.
		{"postgres://db.example/\xda\xda\xdarp?password=s3cret", "postgres://db.example/\xda\xda\xdarp?password=xxxxx", "s3cret"},
		{"postgres://db.example/Ⱥrp;password=s3cret", "postgres://(not shown)", "s3cret"},
		{"postgres://db.example/rp?PASSWORD=s3cret\xda", "postgres://db.example/rp?PASSWORD=xxxxx", "s3cret"},
		// Not a URI scheme before "://".
		{"://rpm:s3cret@db.example/rpingmesh", "(not shown)", "s3cret"},
		{"1postgres://rpm:s3cret@db.example/rpingmesh", "(not shown)", "s3cret"},
		{"post gres://rpm:s3cret@db.example/rpingmesh", "(not shown)", "s3cret"},
		{"pg=x://rpm:s3cret@db.example/rpingmesh", "(not shown)", "s3cret"},
		{"", "(not shown)", ""},
	} {
		got := RedactDatabaseURI(tc.in)
		if got != tc.want {
			t.Errorf("RedactDatabaseURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if tc.secret != "" && strings.Contains(got, tc.secret) {
			t.Errorf("RedactDatabaseURI(%q) leaks the password %q: %q", tc.in, tc.secret, got)
		}
	}
}

// TestRedactDatabaseURI_URIForms checks the URI forms the controller accepts:
// the host, the port, the database and the other parameters stay readable.
func TestRedactDatabaseURI_URIForms(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"postgres://", "postgres://"},
		{"POSTGRES://rpm:s3cret@db.example/rpingmesh", "POSTGRES://rpm:xxxxx@db.example/rpingmesh"},
		{"postgresql://rpm:s3cret@db.example:5433/rpingmesh?sslmode=verify-full", "postgresql://rpm:xxxxx@db.example:5433/rpingmesh?sslmode=verify-full"},
		{"postgres://rpm:@db.example/rpingmesh", "postgres://rpm:xxxxx@db.example/rpingmesh"},
		{"postgres://:s3cret@db.example/rpingmesh", "postgres://:xxxxx@db.example/rpingmesh"},
		{"postgres://rpm:s3cret@db.example/rpingmesh?password=s3cret2&sslpassword=s3key", "postgres://rpm:xxxxx@db.example/rpingmesh?password=xxxxx&sslpassword=xxxxx"},
		{"postgres://db.example/rpingmesh?SSLPASSWORD=s3key&application_name=rpm", "postgres://db.example/rpingmesh?SSLPASSWORD=xxxxx&application_name=rpm"},
		{"postgres://db.example/rpingmesh?password", "postgres://db.example/rpingmesh?password=xxxxx"},
		{"postgres://db.example/rpingmesh?password=s3=cret", "postgres://db.example/rpingmesh?password=xxxxx"},
		{"postgres://db.example?password=s3cret", "postgres://db.example?password=xxxxx"},
		{"postgres://%2Fvar%2Frun%2Fpostgresql/rpingmesh?user=rpm&password=s3%63ret", "postgres://%2Fvar%2Frun%2Fpostgresql/rpingmesh?user=rpm&password=xxxxx"},
		{"http://rq@rqlite.example:4001", "http://rq@rqlite.example:4001"},
		{"https://rq:s3cret@rqlite.example:4001/?level=strong&timeout=5", "https://rq:xxxxx@rqlite.example:4001/?level=strong&timeout=5"},
		{"http://rq:s3cret@rqlite.example:4001?disableClusterDiscovery=true", "http://rq:xxxxx@rqlite.example:4001?disableClusterDiscovery=true"},
		// Ports that are decimal digits or empty, in every host form.
		{"postgres://db.example:5432/rpingmesh", "postgres://db.example:5432/rpingmesh"},
		{"postgres://db.example:/rpingmesh", "postgres://db.example:/rpingmesh"},
		{"postgres://db1.example:5432,db2.example:5433,db3.example/rpingmesh", "postgres://db1.example:5432,db2.example:5433,db3.example/rpingmesh"},
		{"postgres://rpm:s3cret@db1.example:5432,db2.example:5433/rpingmesh", "postgres://rpm:xxxxx@db1.example:5432,db2.example:5433/rpingmesh"},
		{"postgres://[2001:db8::1]/rpingmesh", "postgres://[2001:db8::1]/rpingmesh"},
		{"postgres://[2001:db8::1]:5432,[2001:db8::2]/rpingmesh?sslmode=verify-full", "postgres://[2001:db8::1]:5432,[2001:db8::2]/rpingmesh?sslmode=verify-full"},
		{"postgres://192.0.2.10:5432?dbname=rpingmesh", "postgres://192.0.2.10:5432?dbname=rpingmesh"},
		{"postgres:///rpingmesh?host=%2Fvar%2Frun%2Fpostgresql", "postgres:///rpingmesh?host=%2Fvar%2Frun%2Fpostgresql"},
		{"postgres://db.example/rpingmesh?password=s3cret&sslpassword=s3key&sslmode=verify-full", "postgres://db.example/rpingmesh?password=xxxxx&sslpassword=xxxxx&sslmode=verify-full"},
		{"http://localhost:4001/", "http://localhost:4001/"},
	} {
		got := RedactDatabaseURI(tc.in)
		if got != tc.want {
			t.Errorf("RedactDatabaseURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestControllerConfig_ValidateRedactsDatabaseURI checks that a rejected
// database_uri is quoted without its password.
func TestControllerConfig_ValidateRedactsDatabaseURI(t *testing.T) {
	for _, uri := range []string{
		"mysql://rpm:s3cret@db.example/rpingmesh",
		"http://rq:s3cret@/db",
		"http://rq:s3%cret@rqlite.example:4001",
		"mysql://rpm:s3%cret@db.example/rpingmesh",
		// Keyword/value strings, which the controller does not accept.
		"host=db.example options=-cx://y password=s3cret",
		"x://y password=s3cret",
		"http://rq@rqlite.example:4001 password=s3cret",
		// "@host" forgotten.
		"http://rq:s3cret",
		"http://rq:s3cret/db",
	} {
		c := validControllerConfig()
		c.DatabaseURI = uri
		err := c.Validate()
		if err == nil {
			t.Errorf("Validate(%q) = nil, want an error", uri)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "s3%cret") {
			t.Errorf("Validate(%q) error leaks the password: %v", uri, err)
		}
	}
}
