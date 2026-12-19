package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/yuuki/rpingmesh/internal/logging"
	"github.com/yuuki/rpingmesh/internal/probe"
)

// Default threshold values for the controller's RNIC registry. These mirror
// registry.Default{Active,Stale}ThresholdSec, pinglist.DefaultInterTorSampleSize
// and pinglist.DefaultUnspecifiedMeshMaxTargets so that config defaults and
// the packages' own fallbacks stay in sync without the config package
// importing the controller packages; TestDefaultsMatchControllerPackages pins
// them equal.
const (
	// DefaultActiveThresholdSec is the window (seconds) within which an
	// RNIC entry is considered "active" for pinglist generation.
	DefaultActiveThresholdSec = 300
	// DefaultStaleThresholdSec is the window (seconds) after which an RNIC
	// entry is considered stale and removed.
	DefaultStaleThresholdSec = 900
	// DefaultInterTorSampleSize is the default number of distinct ToRs
	// sampled for inter-ToR pinglist generation.
	DefaultInterTorSampleSize = 5
	// DefaultUnspecifiedMeshMaxTargets caps ToR-mesh pinglist size for
	// agents that omit tor_id. 0 means unlimited.
	DefaultUnspecifiedMeshMaxTargets = 32
	// DefaultDatabaseConnectTimeoutSec is how long (seconds) the controller
	// keeps retrying its database connection and schema initialization at
	// startup before exiting. 0 disables retries (a single attempt).
	DefaultDatabaseConnectTimeoutSec = 120

	// DefaultEcmpPathsAssumed is the assumed ECMP fabric width (m) used by
	// Eq.(1) to size the per-target flow-label set. It cannot be measured
	// from the agent, so it is an operator assumption.
	DefaultEcmpPathsAssumed = 16
	// DefaultEcmpCoverageProbability is the target probability (p) that the
	// generated flow-label set exercises all m ECMP paths.
	DefaultEcmpCoverageProbability = 0.9
	// DefaultEcmpMaxFlowLabels caps the computed label count (n) to bound
	// probe amplification.
	DefaultEcmpMaxFlowLabels = 64

	// MaxEcmpFlowLabels is the operational ceiling on ecmp_max_flow_labels;
	// see probe.MaxDistinctFlowLabels, which the agent also clamps to.
	MaxEcmpFlowLabels = probe.MaxDistinctFlowLabels

	// DefaultAnalyzerSLOLossRatio is the default per-path loss ratio
	// (probe_failed / probe_total) above which the analyzer flags a window as
	// a loss SLO violation.
	DefaultAnalyzerSLOLossRatio = 0.02
	// DefaultAnalyzerSLONetworkRTTP99Ns is the default per-path p99 network-RTT
	// threshold (ns) above which the analyzer flags an RTT SLO violation.
	DefaultAnalyzerSLONetworkRTTP99Ns = 500_000
	// DefaultAnalyzerWindowRetention is the default of
	// analyzer_window_retention. The key has no effect: it sized the
	// analyzer's in-memory window ring, which nothing read and which was
	// removed. The key is kept for compatibility.
	DefaultAnalyzerWindowRetention = 20
	// DefaultAnalyzerMetricsCardinalityLimit is the default cap on attribute
	// sets per analyzer instrument. rpingmesh.analyzer.slo_violations_total
	// has one series per (network, source_tor, target_tor, kind): at most
	// 4 x T x (T-1) for T ToRs, all of which can appear at once in a wide
	// outage, when the labels matter most. 20000 covers about 70 ToRs; the
	// OTel SDK default of 2000 would fold the series of a 23-ToR fabric into
	// one overflow series. The analyzer is a single process, so the memory
	// is bounded fleet-wide.
	DefaultAnalyzerMetricsCardinalityLimit = 20000
	// DefaultControllerOtelCollectorAddr is the default OTLP gRPC collector
	// endpoint the analyzer exports its metrics to.
	DefaultControllerOtelCollectorAddr = "localhost:4317"

	// Defaults and bounds of the analyzer's fault localization (Phase 2).
	// They mirror analyzer.DefaultLocalization* and
	// analyzer.MaxLocalizationWindows, for the reason given above;
	// TestDefaultsMatchControllerPackages pins them equal.

	// DefaultAnalyzerLocalizationWindows is the default evidence span: the
	// number of most recent closed windows pooled per evaluation.
	DefaultAnalyzerLocalizationWindows = 4
	// MaxAnalyzerLocalizationWindows is the longest evidence span.
	MaxAnalyzerLocalizationWindows = 64
	// DefaultAnalyzerLocalizationBaselineLossRatio is the default loss ratio
	// of a healthy path: a component is suspected only for loss beyond it.
	DefaultAnalyzerLocalizationBaselineLossRatio = 0.001
	// DefaultAnalyzerLocalizationMinConfidence is the default posterior
	// probability a suspect needs to be reported as localized.
	DefaultAnalyzerLocalizationMinConfidence = 0.95
	// DefaultAnalyzerLocalizationMaxPathsPerWindow is the default cap on the
	// paths the localizer keeps per window.
	DefaultAnalyzerLocalizationMaxPathsPerWindow = 200_000
)

// ControllerConfig holds all configuration for the controller.
type ControllerConfig struct {
	ListenAddr string `mapstructure:"listen_addr"`
	// DatabaseURI locates the RNIC registry database. Its scheme selects the
	// backend: http or https for rqlite, postgres or postgresql for
	// PostgreSQL. It may carry a password: log it only through
	// RedactDatabaseURI.
	DatabaseURI string `mapstructure:"database_uri"`
	// DatabaseConnectTimeoutSec bounds the startup retry of the database
	// connection (exponential backoff, 1s to 30s). 0 makes a single attempt.
	DatabaseConnectTimeoutSec int    `mapstructure:"database_connect_timeout_sec"`
	LogLevel                  string `mapstructure:"log_level"`
	// LogFormat selects the log output format: "console" (default,
	// human-readable) or "json" (one zerolog JSON object per line on stderr).
	LogFormat                 string `mapstructure:"log_format"`
	ActiveThresholdSec        int    `mapstructure:"active_threshold_sec"`
	StaleThresholdSec         int    `mapstructure:"stale_threshold_sec"`
	InterTorSampleSize        int    `mapstructure:"inter_tor_sample_size"`
	UnspecifiedMeshMaxTargets int    `mapstructure:"unspecified_mesh_max_targets"`
	// EcmpPathsAssumed (m), EcmpCoverageProbability (p), and EcmpMaxFlowLabels
	// (cap on n) drive R-Pingmesh Eq.(1) sizing of the per-target flow-label
	// set for probabilistic ECMP path coverage.
	EcmpPathsAssumed        int     `mapstructure:"ecmp_paths_assumed"`
	EcmpCoverageProbability float64 `mapstructure:"ecmp_coverage_probability"`
	EcmpMaxFlowLabels       int     `mapstructure:"ecmp_max_flow_labels"`

	// Analyzer (Phase 1) settings. AnalyzerEnabled turns on ingestion of
	// agent-reported per-path summaries and SLO-violation detection.
	AnalyzerEnabled            bool    `mapstructure:"analyzer_enabled"`
	AnalyzerSLOLossRatio       float64 `mapstructure:"analyzer_slo_loss_ratio"`
	AnalyzerSLONetworkRTTP99Ns uint64  `mapstructure:"analyzer_slo_network_rtt_p99_ns"`
	// AnalyzerServiceSLOLossRatio and AnalyzerServiceSLONetworkRTTP99Ns are
	// the SLO thresholds for the service network: path summaries of probes
	// sent along traced application flows (pinglist_type SERVICE_TRACING),
	// which the analyzer evaluates apart from the cluster paths. They default
	// to the cluster thresholds' defaults but are independent settings.
	AnalyzerServiceSLOLossRatio       float64 `mapstructure:"analyzer_service_slo_loss_ratio"`
	AnalyzerServiceSLONetworkRTTP99Ns uint64  `mapstructure:"analyzer_service_slo_network_rtt_p99_ns"`
	AnalyzerWindowRetention           int     `mapstructure:"analyzer_window_retention"`
	// AnalyzerMetricsCardinalityLimit caps the attribute sets each analyzer
	// instrument keeps; extra sets fold into one otel.metric.overflow
	// series. 0 keeps the OTel SDK default (2000); otherwise it must be at
	// least MinMetricsCardinalityLimit, as for the agent's
	// metrics_cardinality_limit. See DefaultAnalyzerMetricsCardinalityLimit
	// for the sizing.
	AnalyzerMetricsCardinalityLimit int `mapstructure:"analyzer_metrics_cardinality_limit"`
	// AnalyzerLocalizationEnabled turns on fault localization (Phase 2): the
	// analyzer then names the component that degraded paths share. It is off
	// by default and needs the analyzer (analyzer_enabled).
	AnalyzerLocalizationEnabled bool `mapstructure:"analyzer_localization_enabled"`
	// AnalyzerLocalizationTopologyFile is the path of the optional topology
	// file that states the rail and the spine group of each ToR. Without
	// it, faults above the ToRs are reported as not localizable. It is read
	// once at startup; an invalid file stops the controller.
	AnalyzerLocalizationTopologyFile string `mapstructure:"analyzer_localization_topology_file"`
	// AnalyzerLocalizationWindows is the evidence span, in closed windows.
	AnalyzerLocalizationWindows int `mapstructure:"analyzer_localization_windows"`
	// AnalyzerLocalizationBaselineLossRatio is the loss ratio of a healthy
	// path, in (0, 1).
	AnalyzerLocalizationBaselineLossRatio float64 `mapstructure:"analyzer_localization_baseline_loss_ratio"`
	// AnalyzerLocalizationMinConfidence is the posterior probability, in
	// [0.5, 1), a suspect needs to be reported as localized.
	AnalyzerLocalizationMinConfidence float64 `mapstructure:"analyzer_localization_min_confidence"`
	// AnalyzerLocalizationMaxPathsPerWindow caps the paths the localizer
	// keeps per window, which bounds its memory.
	AnalyzerLocalizationMaxPathsPerWindow int `mapstructure:"analyzer_localization_max_paths_per_window"`
	// OtelCollectorAddr is the OTLP gRPC endpoint the analyzer exports its
	// metrics to (service.name=rpingmesh-analyzer). Only used when the analyzer
	// is enabled; export is best-effort.
	OtelCollectorAddr string `mapstructure:"otel_collector_addr"`
	// OtelCollectorTLSEnabled, OtelCollectorTLSCAFile,
	// OtelCollectorTLSServerName and OtelCollectorBearerTokenFile secure the
	// analyzer's OTLP export; see OTLPExporterConfig. They are independent of
	// the tls_* keys of the gRPC server.
	OtelCollectorTLSEnabled      bool   `mapstructure:"otel_collector_tls_enabled"`
	OtelCollectorTLSCAFile       string `mapstructure:"otel_collector_tls_ca_file"`
	OtelCollectorTLSServerName   string `mapstructure:"otel_collector_tls_server_name"`
	OtelCollectorBearerTokenFile string `mapstructure:"otel_collector_bearer_token_file"`
	// TLS settings for the gRPC server. See internal/config/tls.go for mode
	// semantics. TLSMode defaults to TLSModeDisabled, preserving plaintext
	// gRPC for backward compatibility. These keys are symmetric with
	// AgentConfig's; TLSServerName is not used by the controller (server)
	// role but is kept for config-key symmetry across agent.yaml/controller.yaml.
	TLSMode       string `mapstructure:"tls_mode"`
	TLSCertFile   string `mapstructure:"tls_cert_file"`
	TLSKeyFile    string `mapstructure:"tls_key_file"`
	TLSCAFile     string `mapstructure:"tls_ca_file"`
	TLSServerName string `mapstructure:"tls_server_name"`

	// Deprecations lists, one message each, the deprecated configuration
	// keys the loaded configuration used (see controllerRenamedKeys). The
	// binary logs them as warnings once logging is configured; they are not
	// errors, since the old keys still take effect.
	Deprecations []string `mapstructure:"-"`
}

// controllerRenamedKeys are the controller keys that were renamed. The old
// names keep working as deprecated aliases (see applyRenamedKeys) until the
// next minor release. The analyzer thresholds were renamed from "SLA" to
// "SLO": they are internal objectives on the measured loss ratio and p99 RTT
// (the SLIs), not a customer agreement.
var controllerRenamedKeys = []renamedKey{
	{old: "analyzer_sla_loss_ratio", new: "analyzer_slo_loss_ratio"},
	{old: "analyzer_sla_network_rtt_p99_ns", new: "analyzer_slo_network_rtt_p99_ns"},
}

// controllerKeys is the single source of controller config keys, defaults
// and flag help. Order matches the ControllerConfig field order; it does not
// affect --help, which pflag sorts by name.
var controllerKeys = []keySpec{
	{key: "listen_addr", def: ":50051", help: "Address to listen on for gRPC connections"},
	{key: "database_uri", def: "http://localhost:4001", help: "Registry database URI: http(s)://host:port for rqlite, postgres://user@host:port/dbname for PostgreSQL"},
	{key: "database_connect_timeout_sec", def: DefaultDatabaseConnectTimeoutSec, help: "Seconds to keep retrying the database connection at startup (0 = single attempt)"},
	{key: "log_level", def: "info", help: "Log level (debug, info, warn, error)"},
	{key: "log_format", def: logging.DefaultFormat, help: "Log output format: console or json"},
	{key: "active_threshold_sec", def: DefaultActiveThresholdSec, help: "Window (seconds) within which an RNIC is considered active"},
	{key: "stale_threshold_sec", def: DefaultStaleThresholdSec, help: "Window (seconds) after which an inactive RNIC is removed"},
	{key: "inter_tor_sample_size", def: DefaultInterTorSampleSize, help: "Number of distinct ToRs sampled for inter-ToR pinglists"},
	{key: "unspecified_mesh_max_targets", def: DefaultUnspecifiedMeshMaxTargets, help: "Cap on ToR-mesh targets for agents with unset tor_id (0 = unlimited)"},
	{key: "ecmp_paths_assumed", def: DefaultEcmpPathsAssumed, help: "Assumed ECMP fabric width (m) for Eq.(1) flow-label coverage sizing"},
	{key: "ecmp_coverage_probability", def: DefaultEcmpCoverageProbability, help: "Target probability (p, in (0,1)) that generated flow labels cover all ECMP paths"},
	{key: "ecmp_max_flow_labels", def: DefaultEcmpMaxFlowLabels, help: "Hard cap on the number of flow labels per target (bounds probe amplification)"},
	{key: "analyzer_enabled", def: true, help: "Enable the Phase 1 analyzer (ingest agent summaries, detect SLO violations)"},
	{key: "analyzer_slo_loss_ratio", def: DefaultAnalyzerSLOLossRatio, help: "Per-path loss ratio (0..1) above which a window is an SLO violation"},
	{key: "analyzer_slo_network_rtt_p99_ns", def: uint64(DefaultAnalyzerSLONetworkRTTP99Ns), help: "Per-path p99 network-RTT threshold (ns) above which a window is an SLO violation (0 disables)"},
	{key: "analyzer_service_slo_loss_ratio", def: DefaultAnalyzerSLOLossRatio, help: "Service-network (service tracing) per-path loss ratio (0..1) above which a window is an SLO violation"},
	{key: "analyzer_service_slo_network_rtt_p99_ns", def: uint64(DefaultAnalyzerSLONetworkRTTP99Ns), help: "Service-network (service tracing) per-path p99 network-RTT threshold (ns) above which a window is an SLO violation (0 disables)"},
	{key: "analyzer_window_retention", def: DefaultAnalyzerWindowRetention, help: "No effect; kept for compatibility (it sized a removed in-memory window ring)"},
	{key: "analyzer_metrics_cardinality_limit", def: DefaultAnalyzerMetricsCardinalityLimit, help: "Maximum attribute sets per analyzer metric instrument (0 = OTel SDK default 2000, otherwise >= 2000)"},
	{key: "analyzer_localization_enabled", def: false, help: "Enable fault localization (Phase 2): name the component that degraded paths share (requires analyzer-enabled)"},
	{key: "analyzer_localization_topology_file", def: "", help: "Topology file stating the rail and spine group of each ToR (empty = faults above the ToRs are not localizable)"},
	{key: "analyzer_localization_windows", def: DefaultAnalyzerLocalizationWindows, help: "Evidence span of fault localization: recent closed windows pooled per evaluation (1..64)"},
	{key: "analyzer_localization_baseline_loss_ratio", def: DefaultAnalyzerLocalizationBaselineLossRatio, help: "Loss ratio of a healthy path, in (0, 1): a component is suspected only for loss beyond it"},
	{key: "analyzer_localization_min_confidence", def: DefaultAnalyzerLocalizationMinConfidence, help: "Posterior probability, in [0.5, 1), a suspect needs to be reported as localized"},
	{key: "analyzer_localization_max_paths_per_window", def: DefaultAnalyzerLocalizationMaxPathsPerWindow, help: "Cap on the paths fault localization keeps per window (bounds its memory)"},
	{key: "otel_collector_addr", def: DefaultControllerOtelCollectorAddr, help: "OTLP gRPC collector endpoint for analyzer metrics"},
	{key: "otel_collector_tls_enabled", def: false, help: "Export analyzer metrics over TLS, verifying the collector's certificate and host name"},
	{key: "otel_collector_tls_ca_file", def: "", help: "PEM CA bundle that verifies the collector's certificate (empty = system roots; requires otel-collector-tls-enabled)"},
	{key: "otel_collector_tls_server_name", def: "", help: "Name verified against the collector's certificate (empty = host of otel-collector-addr; requires otel-collector-tls-enabled)"},
	{key: "otel_collector_bearer_token_file", def: "", help: "File holding the bearer token sent to the collector (requires otel-collector-tls-enabled)"},
	{key: "tls_mode", def: TLSModeDisabled, help: "gRPC transport security mode (disabled|tls|mtls)"},
	{key: "tls_cert_file", def: "", help: "Server certificate file (required when tls-mode is tls or mtls)"},
	{key: "tls_key_file", def: "", help: "Server private key file (required when tls-mode is tls or mtls)"},
	{key: "tls_ca_file", def: "", help: "CA file used to verify client certificates (required when tls-mode=mtls)"},
	{key: "tls_server_name", def: "", help: "Reserved for config-key symmetry with the agent; unused by the controller (server) role"},
}

// LoadControllerConfig loads controller configuration from a YAML file,
// environment variables, CLI flags, and applies defaults. Precedence
// (highest to lowest) is: CLI flag > environment variable > YAML file >
// default. Environment variables are RPINGMESH_ plus the upper-cased config
// key (e.g., RPINGMESH_LISTEN_ADDR). If flags is non-nil, it is bound to
// viper so that explicitly-set flags take priority; pass the same FlagSet
// given to BindControllerFlags.
func LoadControllerConfig(configPath string, flags *pflag.FlagSet) (*ControllerConfig, error) {
	v, err := newViper("controller", configPath, flags, controllerKeys)
	if err != nil {
		return nil, err
	}
	deprecations := applyRenamedKeys(v, flags, controllerRenamedKeys)
	// Parsed strictly: a typo must not silently mean plaintext.
	otlpTLSEnabled, err := strictBool(v, "otel_collector_tls_enabled")
	if err != nil {
		return nil, err
	}

	config := &ControllerConfig{
		ListenAddr:                v.GetString("listen_addr"),
		DatabaseURI:               v.GetString("database_uri"),
		DatabaseConnectTimeoutSec: v.GetInt("database_connect_timeout_sec"),
		LogLevel:                  v.GetString("log_level"),
		LogFormat:                 v.GetString("log_format"),
		ActiveThresholdSec:        v.GetInt("active_threshold_sec"),
		StaleThresholdSec:         v.GetInt("stale_threshold_sec"),
		InterTorSampleSize:        v.GetInt("inter_tor_sample_size"),
		UnspecifiedMeshMaxTargets: v.GetInt("unspecified_mesh_max_targets"),
		EcmpPathsAssumed:          v.GetInt("ecmp_paths_assumed"),
		EcmpCoverageProbability:   v.GetFloat64("ecmp_coverage_probability"),
		EcmpMaxFlowLabels:         v.GetInt("ecmp_max_flow_labels"),

		AnalyzerEnabled:                   v.GetBool("analyzer_enabled"),
		AnalyzerSLOLossRatio:              v.GetFloat64("analyzer_slo_loss_ratio"),
		AnalyzerSLONetworkRTTP99Ns:        v.GetUint64("analyzer_slo_network_rtt_p99_ns"),
		AnalyzerServiceSLOLossRatio:       v.GetFloat64("analyzer_service_slo_loss_ratio"),
		AnalyzerServiceSLONetworkRTTP99Ns: v.GetUint64("analyzer_service_slo_network_rtt_p99_ns"),
		AnalyzerWindowRetention:           v.GetInt("analyzer_window_retention"),
		AnalyzerMetricsCardinalityLimit:   v.GetInt("analyzer_metrics_cardinality_limit"),

		AnalyzerLocalizationEnabled:           v.GetBool("analyzer_localization_enabled"),
		AnalyzerLocalizationTopologyFile:      v.GetString("analyzer_localization_topology_file"),
		AnalyzerLocalizationWindows:           v.GetInt("analyzer_localization_windows"),
		AnalyzerLocalizationBaselineLossRatio: v.GetFloat64("analyzer_localization_baseline_loss_ratio"),
		AnalyzerLocalizationMinConfidence:     v.GetFloat64("analyzer_localization_min_confidence"),
		AnalyzerLocalizationMaxPathsPerWindow: v.GetInt("analyzer_localization_max_paths_per_window"),

		OtelCollectorAddr:            v.GetString("otel_collector_addr"),
		OtelCollectorTLSEnabled:      otlpTLSEnabled,
		OtelCollectorTLSCAFile:       v.GetString("otel_collector_tls_ca_file"),
		OtelCollectorTLSServerName:   v.GetString("otel_collector_tls_server_name"),
		OtelCollectorBearerTokenFile: v.GetString("otel_collector_bearer_token_file"),
		TLSMode:                      v.GetString("tls_mode"),
		TLSCertFile:                  v.GetString("tls_cert_file"),
		TLSKeyFile:                   v.GetString("tls_key_file"),
		TLSCAFile:                    v.GetString("tls_ca_file"),
		TLSServerName:                v.GetString("tls_server_name"),

		Deprecations: deprecations,
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	return config, nil
}

// BindControllerFlags binds common controller CLI flags to a pflag.FlagSet,
// plus a hidden, deprecated flag for every renamed key. These flags can
// later be bound to a viper instance for unified config resolution.
func BindControllerFlags(flags *pflag.FlagSet) {
	registerFlags(flags, controllerKeys)
	registerDeprecatedFlags(flags, controllerKeys, controllerRenamedKeys)
}

// Validate checks that the controller configuration is well-formed. It
// returns an error describing the first invalid field encountered. The
// helpers run in a fixed order so that the first error for a given input is
// stable.
func (c *ControllerConfig) Validate() error {
	if err := c.validateEndpoints(); err != nil {
		return err
	}
	if err := c.validateLogging(); err != nil {
		return err
	}
	if err := c.validateRegistry(); err != nil {
		return err
	}
	if err := c.validateECMP(); err != nil {
		return err
	}
	if err := c.validateAnalyzer(); err != nil {
		return err
	}
	if err := c.OTLPExporter().Validate(); err != nil {
		return err
	}
	// The controller is the gRPC server of the controller-agent connection:
	// fail fast if the certificate files required by tls_mode are missing,
	// rather than at the first client handshake.
	return validateTLSFiles(tlsRoleServer, c.TLSMode, c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile)
}

// OTLPExporter returns the connection settings of the analyzer's OTLP metric
// exporter.
func (c *ControllerConfig) OTLPExporter() OTLPExporterConfig {
	return OTLPExporterConfig{
		Endpoint:        c.OtelCollectorAddr,
		TLSEnabled:      c.OtelCollectorTLSEnabled,
		CAFile:          c.OtelCollectorTLSCAFile,
		ServerName:      c.OtelCollectorTLSServerName,
		BearerTokenFile: c.OtelCollectorBearerTokenFile,
	}
}

// validateEndpoints checks listen_addr and the database settings.
func (c *ControllerConfig) validateEndpoints() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return fmt.Errorf("listen_addr must not be empty")
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("listen_addr %q is not a valid address: %w", c.ListenAddr, err)
	}

	if strings.TrimSpace(c.DatabaseURI) == "" {
		return fmt.Errorf("database_uri must not be empty")
	}
	// The URI may carry a password, so errors quote it redacted.
	switch scheme := databaseURIScheme(c.DatabaseURI); scheme {
	case "http", "https": // rqlite
		u, err := url.Parse(c.DatabaseURI)
		if err != nil {
			return fmt.Errorf("database_uri %q is not a valid URL", RedactDatabaseURI(c.DatabaseURI))
		}
		if u.Host == "" {
			return fmt.Errorf("database_uri %q is not a valid URL: it has no host", RedactDatabaseURI(c.DatabaseURI))
		}
	case "postgres", "postgresql":
		// pgx parses the rest when the registry opens, and rejects a
		// malformed URI before any connection attempt. net/url is not used
		// here: it rejects URIs pgx accepts, such as a list of IPv6 hosts.
		// The host may also come from PGHOST or default to the local Unix
		// socket, as in libpq.
	default:
		return fmt.Errorf("database_uri %q has an unsupported scheme %q: use http or https for rqlite, postgres or postgresql for PostgreSQL",
			RedactDatabaseURI(c.DatabaseURI), scheme)
	}
	if c.DatabaseConnectTimeoutSec < 0 {
		return fmt.Errorf("database_connect_timeout_sec must be >= 0, got: %d", c.DatabaseConnectTimeoutSec)
	}
	return nil
}

// validateLogging checks log_level and log_format.
func (c *ControllerConfig) validateLogging() error {
	if _, err := zerolog.ParseLevel(c.LogLevel); err != nil {
		return fmt.Errorf("log_level %q is not a known level: %w", c.LogLevel, err)
	}
	return logging.ValidateFormat(c.LogFormat)
}

// validateRegistry checks the RNIC registry thresholds and pinglist sizing.
func (c *ControllerConfig) validateRegistry() error {
	if c.ActiveThresholdSec <= 0 {
		return fmt.Errorf("active_threshold_sec must be > 0, got: %d", c.ActiveThresholdSec)
	}
	if c.StaleThresholdSec <= 0 {
		return fmt.Errorf("stale_threshold_sec must be > 0, got: %d", c.StaleThresholdSec)
	}
	if c.StaleThresholdSec < c.ActiveThresholdSec {
		return fmt.Errorf("stale_threshold_sec (%d) must be >= active_threshold_sec (%d)", c.StaleThresholdSec, c.ActiveThresholdSec)
	}
	if c.InterTorSampleSize <= 0 {
		return fmt.Errorf("inter_tor_sample_size must be > 0, got: %d", c.InterTorSampleSize)
	}
	if c.UnspecifiedMeshMaxTargets < 0 {
		return fmt.Errorf("unspecified_mesh_max_targets must be >= 0, got: %d", c.UnspecifiedMeshMaxTargets)
	}
	return nil
}

// validateECMP checks the Eq.(1) flow-label sizing inputs.
func (c *ControllerConfig) validateECMP() error {
	if c.EcmpPathsAssumed < 1 {
		return fmt.Errorf("ecmp_paths_assumed must be >= 1, got: %d", c.EcmpPathsAssumed)
	}
	// p must be a strict probability: 0 and 1 are degenerate for Eq.(1)
	// (0 needs no coverage; 1 is unreachable by random sampling).
	if c.EcmpCoverageProbability <= 0 || c.EcmpCoverageProbability >= 1 {
		return fmt.Errorf("ecmp_coverage_probability must be in (0, 1), got: %v", c.EcmpCoverageProbability)
	}
	if c.EcmpMaxFlowLabels < 1 {
		return fmt.Errorf("ecmp_max_flow_labels must be >= 1, got: %d", c.EcmpMaxFlowLabels)
	}
	// Bound per-target probe amplification and agent memory: an operational cap
	// far below the 20-bit flow-label space (see MaxEcmpFlowLabels).
	if c.EcmpMaxFlowLabels > MaxEcmpFlowLabels {
		return fmt.Errorf("ecmp_max_flow_labels must be <= %d, got: %d", MaxEcmpFlowLabels, c.EcmpMaxFlowLabels)
	}
	return nil
}

// validateAnalyzer checks the analyzer thresholds, which are only enforced
// when the analyzer is enabled.
func (c *ControllerConfig) validateAnalyzer() error {
	if !c.AnalyzerEnabled {
		if !c.AnalyzerLocalizationEnabled {
			return nil
		}
		// Fault localization reads the path summaries the analyzer ingests:
		// without the analyzer it would run on nothing, and say nothing,
		// while the operator believes it is on. Its own settings are
		// checked first, so that this error does not hide a second one.
		if err := c.validateLocalization(); err != nil {
			return err
		}
		return fmt.Errorf("analyzer_localization_enabled requires analyzer_enabled: fault localization reads the path summaries the analyzer ingests")
	}
	// A loss ratio is a probability in [0, 1]; outside that range the
	// threshold is meaningless (a negative ratio flags everything, > 1
	// flags nothing).
	if c.AnalyzerSLOLossRatio < 0 || c.AnalyzerSLOLossRatio > 1 {
		return fmt.Errorf("analyzer_slo_loss_ratio must be in [0, 1], got: %v", c.AnalyzerSLOLossRatio)
	}
	if c.AnalyzerServiceSLOLossRatio < 0 || c.AnalyzerServiceSLOLossRatio > 1 {
		return fmt.Errorf("analyzer_service_slo_loss_ratio must be in [0, 1], got: %v", c.AnalyzerServiceSLOLossRatio)
	}
	// The window ring must retain at least one window.
	if c.AnalyzerWindowRetention < 1 {
		return fmt.Errorf("analyzer_window_retention must be >= 1, got: %d", c.AnalyzerWindowRetention)
	}
	// As for the agent: a negative limit would disable the SDK's cap and a
	// limit below the SDK default would cap every instrument harder than
	// the default does.
	if c.AnalyzerMetricsCardinalityLimit != 0 && c.AnalyzerMetricsCardinalityLimit < MinMetricsCardinalityLimit {
		return fmt.Errorf("analyzer_metrics_cardinality_limit must be 0 (OTel SDK default) or >= %d, got: %d",
			MinMetricsCardinalityLimit, c.AnalyzerMetricsCardinalityLimit)
	}
	return c.validateLocalization()
}

// validateLocalization checks the fault localization settings, which are
// only enforced when localization is enabled. The topology file is only
// checked to exist here; the controller parses it at startup and exits when
// it is invalid.
func (c *ControllerConfig) validateLocalization() error {
	if !c.AnalyzerLocalizationEnabled {
		return nil
	}
	if c.AnalyzerLocalizationWindows < 1 || c.AnalyzerLocalizationWindows > MaxAnalyzerLocalizationWindows {
		return fmt.Errorf("analyzer_localization_windows must be in [1, %d], got: %d",
			MaxAnalyzerLocalizationWindows, c.AnalyzerLocalizationWindows)
	}
	// The baseline is the rate every excess is measured against: at 0 any
	// lost probe would be infinitely unlikely, at 1 none could exceed it.
	if !(c.AnalyzerLocalizationBaselineLossRatio > 0 && c.AnalyzerLocalizationBaselineLossRatio < 1) {
		return fmt.Errorf("analyzer_localization_baseline_loss_ratio must be in (0, 1), got: %v",
			c.AnalyzerLocalizationBaselineLossRatio)
	}
	// Below 0.5 a suspect would be reported as localized although another
	// component is the more probable one; 1 can never be reached.
	if !(c.AnalyzerLocalizationMinConfidence >= 0.5 && c.AnalyzerLocalizationMinConfidence < 1) {
		return fmt.Errorf("analyzer_localization_min_confidence must be in [0.5, 1), got: %v",
			c.AnalyzerLocalizationMinConfidence)
	}
	if c.AnalyzerLocalizationMaxPathsPerWindow < 1 {
		return fmt.Errorf("analyzer_localization_max_paths_per_window must be >= 1, got: %d",
			c.AnalyzerLocalizationMaxPathsPerWindow)
	}
	if path := c.AnalyzerLocalizationTopologyFile; strings.TrimSpace(path) != "" {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("analyzer_localization_topology_file %q: %w", path, err)
		}
	}
	return nil
}

// databaseURIScheme returns the lower-cased scheme of a database_uri (the
// text before "://"), or "" when it has none.
func databaseURIScheme(uri string) string {
	scheme, _, ok := strings.Cut(uri, "://")
	if !ok {
		return ""
	}
	return strings.ToLower(scheme)
}

// redactedQueryParams are the URI query parameters that carry a secret:
// PostgreSQL's password and the passphrase of its client key.
var redactedQueryParams = []string{"password", "sslpassword"}

// keywordValueSeparators are the bytes that can end a value of a
// keyword/value connection string and so start another pair: the whitespace
// of libpq and pgx, and the single quote that closes a quoted value.
const keywordValueSeparators = " \t\n\v\f\r'"

// isURIScheme reports whether s is a URI scheme as RFC 3986 defines it: a
// letter followed by letters, digits, '+', '-' or '.'.
func isURIScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// RedactDatabaseURI returns uri with its passwords replaced by "xxxxx", for
// logs and error messages: the password of the user information and the
// values of the password and sslpassword query parameters.
//
// The URI is split as libpq and pgx split it, not as net/url does: the user
// information ends at the first '@' before any '/', and the query starts at
// the first '?' after it and splits on '&' only. net/url disagrees on
// passwords holding '#', '?' or ';', and would print them. When an '@' or a
// '#' remains after the user information, the parsers may disagree on where
// the password ends (an unescaped '/' in it, say), so only the scheme is
// shown; of a string without a scheme, nothing is. The same holds when the
// user information has a '?' and the string a '=': net/url starts the query
// at that '?'.
//
// Two mistakes in writing a URI can print a secret that no parser reads as a
// password, so only the scheme is shown for them too: a port that is not
// decimal digits (postgres://rpm:s3cret, with "@host" forgotten), and a
// password= or sslpassword= anywhere but as a query parameter, such as in the
// path (postgres://db.example/rp;password=s3cret).
//
// A string can also read as a keyword/value connection string of libpq and
// pgx (host=db.example password=s3cret), which has no scheme and in which
// "://" can appear inside a value. Such a string either has no valid URI
// scheme before its first "://" (the text there holds a '=' or a space), or
// it separates its pairs with whitespace or a quoted value. So a string is
// read as a URI only when the text before "://" is a URI scheme (RFC 3986)
// and the string has no whitespace and no single quote, which a valid URI
// does not hold unescaped; otherwise only a valid scheme is shown.
func RedactDatabaseURI(uri string) string {
	const mask = "xxxxx"
	scheme, rest, ok := strings.Cut(uri, "://")
	if !ok || !isURIScheme(scheme) {
		return "(not shown)"
	}
	if strings.ContainsAny(rest, keywordValueSeparators) {
		return scheme + "://(not shown)"
	}
	var b strings.Builder
	b.WriteString(scheme + "://")
	if i := strings.IndexAny(rest, "@/"); i >= 0 && rest[i] == '@' {
		// net/url, which rqlite's client uses, ends the host at a '?': for
		// it, a query starts inside the user information and runs over
		// what follows, where a password=... parameter would be printed.
		if strings.Contains(rest[:i], "?") && strings.Contains(rest, "=") {
			return scheme + "://(not shown)"
		}
		user, _, hasPassword := strings.Cut(rest[:i], ":")
		b.WriteString(user)
		if hasPassword {
			b.WriteString(":" + mask)
		}
		b.WriteByte('@')
		rest = rest[i+1:]
	}
	if strings.ContainsAny(rest, "@#") {
		return scheme + "://(not shown)"
	}
	// A password typed where a host belongs (postgres://rpm:s3cret, with
	// "@host" forgotten) reads as an invalid port.
	if authority, _, _ := strings.Cut(rest, "/"); !validHostList(strings.SplitN(authority, "?", 2)[0]) {
		return scheme + "://(not shown)"
	}
	base, query, hasQuery := strings.Cut(rest, "?")
	b.WriteString(base)
	if hasQuery {
		params := strings.Split(query, "&")
		for i, param := range params {
			rawKey, _, _ := strings.Cut(param, "=")
			key, err := url.QueryUnescape(rawKey)
			if err != nil || slices.ContainsFunc(redactedQueryParams, func(secret string) bool { return strings.EqualFold(key, secret) }) {
				params[i] = rawKey + "=" + mask
			}
		}
		b.WriteString("?" + strings.Join(params, "&"))
	}
	redacted := b.String()
	// A password=... written in a wrong place (in the path, after a ';', in
	// a query value) is not a password for the parsers, but a person meant
	// one: only the scheme is shown when any password= is not masked.
	if hasUnmaskedPasswordKey(redacted, mask) {
		return scheme + "://(not shown)"
	}
	return redacted
}

// hasUnmaskedPasswordKey reports whether s holds a "password=" (of any case,
// so also "sslpassword=") that is not followed by mask and then a '&' or the
// end of s, which is how RedactDatabaseURI writes a masked query parameter.
func hasUnmaskedPasswordKey(s, mask string) bool {
	const key = "password="
	lower := asciiLower(s)
	for i := strings.Index(lower, key); i >= 0; {
		after := s[i+len(key):]
		masked, ok := strings.CutPrefix(after, mask)
		if !ok || (masked != "" && masked[0] != '&') {
			return true
		}
		next := strings.Index(lower[i+1:], key)
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return false
}

// asciiLower returns s with its ASCII letters lowered and every other byte
// kept, so that an index into the result is an index into s. strings.ToLower
// is not used: it changes the length of invalid UTF-8 and of some letters.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// validHostList reports whether hosts, the host list of a URI after its user
// information, is a comma-separated list of hosts in which every port is
// empty or decimal digits: a host name or an IPv4 address up to its first
// ':', or an IPv6 address in brackets. A port of other text may be a
// password whose "user:" and '@' were forgotten.
func validHostList(hosts string) bool {
	for _, host := range strings.Split(hosts, ",") {
		port := ""
		if strings.HasPrefix(host, "[") {
			end := strings.IndexByte(host, ']')
			if end < 0 {
				return false
			}
			after := host[end+1:]
			if after != "" && after[0] != ':' {
				return false
			}
			port = strings.TrimPrefix(after, ":")
		} else if _, p, ok := strings.Cut(host, ":"); ok {
			port = p
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return false
			}
		}
	}
	return true
}
