package config

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/audit"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type Config struct {
	AgentVersion string        `yaml:"-"`
	InstanceID   string        `yaml:"-"`
	Panel        PanelConfig   `yaml:"panel"`
	Node         NodeConfig    `yaml:"node"`
	Kernel       KernelConfig  `yaml:"kernel"`
	Cert         CertConfig    `yaml:"cert"`
	Log          LogConfig     `yaml:"log"`
	Runtime      RuntimeConfig `yaml:"runtime"`
	Audit        AuditConfig   `yaml:"audit"`
	WS           WSConfig      `yaml:"ws"`
	// Standalone enables a local-only node that never contacts the panel.
	Standalone *StandaloneConfig `yaml:"standalone,omitempty"`
	// HealthPort enables a lightweight HTTP health-check endpoint on the
	// given port (e.g. 65530). 0 = disabled (default).
	HealthPort int `yaml:"health_port"`
	// Nodes enables multi-node mode. When set, Panel.NodeID is ignored and
	// one service instance is started per entry. All entries share the same
	// panel URL/token, kernel type, log settings and runtime tuning.
	Nodes []NodeEntry `yaml:"nodes,omitempty"`
	// Compact lists select shared REALITY aliases or original listeners only.
	// They are instance-local and mutually exclusive with legacy Nodes.
	Nodes443       NodeIDs         `yaml:"nodes_443,omitempty"`
	NodesDirect    NodeIDs         `yaml:"nodes_direct,omitempty"`
	NodeOverrides  NodeOverrideMap `yaml:"node_overrides,omitempty"`
	groupedNodes   []NodeEntry
	defaultCertDir bool // distinguish inherited defaults from deliberately shared directories

	// Machine enables machine mode: a single process manages all nodes
	// bound to this machine on the panel. Nodes are discovered dynamically
	// via GET /api/v2/server/machine/nodes. When set, Panel.NodeID, Nodes
	// and Panel.Token are ignored; the machine token is used instead.
	Machine *MachineConfig `yaml:"machine,omitempty"`
}

type AuditConfig struct {
	URL       string `yaml:"url"`
	Site      string `yaml:"site"`
	Secret    string `yaml:"secret,omitempty"`
	SecretEnv string `yaml:"secret_env,omitempty"`
	AgentID   string `yaml:"agent_id,omitempty"`
	QueueSize int    `yaml:"queue_size,omitempty"`
	BatchSize int    `yaml:"batch_size,omitempty"`
}

// MachineConfig identifies this process as a panel-managed machine that
// dynamically discovers and runs all nodes bound to it.
type MachineConfig struct {
	MachineID int    `yaml:"machine_id"`
	Token     string `yaml:"token"`
	TokenEnv  string `yaml:"token_env,omitempty"`
}

// NodeEntry describes a single node in multi-node mode.
type NodeEntry struct {
	NodeID   int    `yaml:"node_id"`
	NodeType string `yaml:"node_type,omitempty"`
	// Kernel allows per-node overrides (e.g. config_dir). nil = inherit global.
	Kernel *KernelOverride `yaml:"kernel,omitempty"`
	// Cert allows per-node certificate overrides. nil = inherit global.
	Cert *CertConfig `yaml:"cert,omitempty"`
}

type NodeIDs []int

func (ids *NodeIDs) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("node lists must be sequences of integer IDs")
	}
	for i, item := range node.Content {
		if !isIntegerNode(item) {
			return fmt.Errorf("node list[%d] must be an integer ID", i)
		}
	}
	var decoded []int
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*ids = NodeIDs(decoded)
	return nil
}

type NodeOverrideMap map[int]NodeEntry

func (overrides *NodeOverrideMap) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("node_overrides must be a mapping with integer node IDs")
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !isIntegerNode(node.Content[i]) {
			return fmt.Errorf("node_overrides keys must be integer node IDs")
		}
	}
	var decoded map[int]NodeEntry
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*overrides = NodeOverrideMap(decoded)
	return nil
}

func isIntegerNode(node *yaml.Node) bool {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node != nil && node.Kind == yaml.ScalarNode && node.ShortTag() == "!!int"
}

// KernelOverride holds the subset of KernelConfig that is useful to override
// per-node. Only non-zero fields replace the global value, except a non-nil
// SharedReality replaces the whole setting, including enabled: false.
type KernelOverride struct {
	ConfigDir     string               `yaml:"config_dir,omitempty"`
	GeoDataDir    string               `yaml:"geo_data_dir,omitempty"`
	LogLevel      string               `yaml:"log_level,omitempty"`
	CustomConfig  string               `yaml:"custom_config,omitempty"`
	SharedReality *SharedRealityConfig `yaml:"shared_reality,omitempty"`
	SNIWhitelist  ServerNameList       `yaml:"sni_whitelist,omitempty"`
}

// RuntimeConfig tunes Go runtime memory behaviour.
// These knobs let operators trade CPU against memory on constrained machines
// without recompiling.
//
// Example (config.yml):
//
//	runtime:
//	  gomemlimit: "30MiB"   # soft RSS cap; GC becomes more aggressive above this
//	  gogc: 50              # halve GC target → lower peak RSS, slightly more CPU
type RuntimeConfig struct {
	// GoMemLimit is a human-readable soft memory limit passed to runtime/debug.SetMemoryLimit.
	// Accepts bytes or decimal/binary K..T units. Empty restores the process default.
	// Recommended starting point: set to ~80% of the machine's available RAM.
	GoMemLimit string `yaml:"gomemlimit"`

	// GoGCPercent overrides GOGC (default 100).
	// Lower values (e.g. 50) trigger GC more often → lower memory, slightly higher CPU.
	// 0 means "use the default (100)".
	GoGCPercent int `yaml:"gogc"`
}

type PanelConfig struct {
	URL       string `yaml:"url"`
	Token     string `yaml:"token"`
	TokenEnv  string `yaml:"token_env,omitempty"`
	NodeID    int    `yaml:"node_id"`
	NodeType  string `yaml:"node_type"`
	MachineID int    `yaml:"-"`
}

type NodeConfig struct {
	PushInterval         int `yaml:"push_interval"`
	PullInterval         int `yaml:"pull_interval"`
	TrackInterval        int `yaml:"track_interval"`         // sec, default 10
	DeviceReportInterval int `yaml:"device_report_interval"` // sec, default 30
}

// WSConfig holds WebSocket client tuning options.
type WSConfig struct {
	StatusInterval    int `yaml:"status_interval"`    // node.status interval (sec), default 10
	HandshakeTimeout  int `yaml:"handshake_timeout"`  // WS handshake timeout (sec), default 15
	ReadTimeout       int `yaml:"read_timeout"`       // WS read idle timeout (sec), default 150
	BackoffInitial    int `yaml:"backoff_initial"`    // initial reconnect delay (sec), default 1
	BackoffMax        int `yaml:"backoff_max"`        // max reconnect delay (sec), default 60
	DiscoveryInterval int `yaml:"discovery_interval"` // WS discovery interval (sec), default 300
}

type KernelConfig struct {
	InstanceID         string     `yaml:"-" json:"-"` // Local identity for implicit standalone cache paths.
	Type               string     `yaml:"type"`       // "singbox" or "xray"
	ConfigDir          string     `yaml:"config_dir"`
	LogLevel           string     `yaml:"log_level"`
	AuditLog           string     `yaml:"audit_log"` // Deprecated: parsed for compatibility but never written locally.
	AuditSink          audit.Sink `yaml:"-"`
	ForceProxyProtocol bool       `yaml:"force_proxy_protocol"`

	// SharedReality enables an additional Xray REALITY entry for independent nodes.
	// nil or enabled: false keeps ordinary listeners unchanged.
	SharedReality *SharedRealityConfig `yaml:"shared_reality"`

	// DeviceLimitEnforce enables admission enforcement when a user exceeds
	// their device limit. When false (the default), device IPs are still
	// tracked and reported to the panel (record-only), but connections are
	// never rejected. Set to true to restore the legacy reject behaviour.
	DeviceLimitEnforce bool `yaml:"device_limit_enforce"`

	// GeoDataDir is the directory that contains GeoIP/GeoSite database files.
	// For sing-box: geoip.db and geosite.db (geoip2-format).
	// For xray:     geoip.dat and geosite.dat.
	// Defaults to config_dir when empty. You only need to set this if your
	// geo database files live somewhere other than config_dir.
	GeoDataDir string `yaml:"geo_data_dir"`

	// CustomOutbound adds outbound entries to the generated kernel config.
	// Each item is a raw kernel-native outbound object (sing-box or xray format).
	CustomOutbound []map[string]any `yaml:"custom_outbound"`

	// CustomRoute adds route rules to the generated kernel config.
	// Each item is a raw kernel-native route rule object.
	CustomRoute []map[string]any `yaml:"custom_route"`

	// CustomConfig is the path to a kernel-native config file (JSON or YAML)
	// that is deep-merged into the auto-generated config. This enables full
	// customization of dns, outbounds, endpoints, route, experimental, etc.
	// Compatible with V2bX OriginalPath format.
	CustomConfig string `yaml:"custom_config"`

	// XrayPolicy mirrors xray-core policy levels.0 (timeouts + buffer size).
	// Zero values use the recommended defaults:
	//   handshake=4, conn_idle=35, uplink_only=3, downlink_only=5, buffer_size=128
	// BufferSizeKB: 0 = default (128KB), -1 = unlimited, N = N KB.
	XrayPolicy XrayPolicyConfig `yaml:"xray_policy"`

	// IdleTimeout is the singbox TCP connection idle timeout in seconds.
	// A TCP connection with no traffic for this long is closed by an internal
	// janitor (the sing-box equivalent of xray's connIdle).
	// 0 = default (35s), -1 = disabled.
	IdleTimeout int `yaml:"idle_timeout"`

	// TCPKeepAlive / TCPKeepAliveInterval map to sing-box listen options
	// (for example "15m" / "30s"). Empty means sing-box default.
	TCPKeepAlive         string `yaml:"tcp_keep_alive"`
	TCPKeepAliveInterval string `yaml:"tcp_keep_alive_interval"`

	// UDPTimeout maps to sing-box udp_timeout (for example "5m"). Empty means
	// sing-box default.
	UDPTimeout string `yaml:"udp_timeout"`

	// SNIWhitelist restricts the TLS server names (SNI) accepted by sing-box
	// Hysteria2, TUIC and AnyTLS inbounds. A handshake without SNI or with an unlisted
	// one is rejected even if the client skips certificate verification.
	// Empty = no restriction.
	SNIWhitelist ServerNameList `yaml:"sni_whitelist,omitempty"`
}

// ServerNameList holds TLS server names. YAML accepts a comma-separated string
// ("a.com,b.com") or a sequence; entries are trimmed and lower-cased.
// "*.example.com" matches any subdomain of example.com.
type ServerNameList []string

func (l *ServerNameList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	var raw []string
	switch node.Kind {
	case yaml.ScalarNode:
		raw = []string{node.Value}
	case yaml.SequenceNode:
		if err := node.Decode(&raw); err != nil {
			return err
		}
	default:
		return fmt.Errorf("sni_whitelist must be a comma-separated string or a list of server names")
	}
	var names ServerNameList
	for _, item := range raw {
		for _, name := range strings.Split(item, ",") {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				names = append(names, name)
			}
		}
	}
	*l = names
	return nil
}

func (l ServerNameList) validate(kernelType string) error {
	if len(l) == 0 {
		return nil
	}
	if kernelType != "singbox" {
		return fmt.Errorf("kernel.sni_whitelist requires kernel.type 'singbox'")
	}
	for _, name := range l {
		if !isServerNamePattern(name) {
			return fmt.Errorf("kernel.sni_whitelist: invalid server name %q", name)
		}
	}
	return nil
}

// isServerNamePattern reports whether name is a DNS host name, optionally
// prefixed with "*.", that can appear in SNI. IP literals never appear in SNI.
func isServerNamePattern(name string) bool {
	host := strings.TrimPrefix(strings.TrimSuffix(name, "."), "*.")
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

type SharedRealityConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenIP   string `yaml:"listen_ip"`
	ListenPort int    `yaml:"listen_port"`
}

func (c *SharedRealityConfig) clone() *SharedRealityConfig {
	if c == nil {
		return nil
	}
	cloned := *c
	return &cloned
}

func (c *SharedRealityConfig) setDefaults() {
	if c == nil || !c.Enabled {
		return
	}
	if c.ListenIP == "" {
		c.ListenIP = "0.0.0.0"
	}
	if c.ListenPort == 0 {
		c.ListenPort = 443
	}
}

func (c *SharedRealityConfig) validate(kernelType string) error {
	if c == nil || !c.Enabled {
		return nil
	}
	if kernelType != "xray" {
		return fmt.Errorf("kernel.shared_reality requires kernel.type 'xray'")
	}
	if net.ParseIP(c.ListenIP) == nil {
		return fmt.Errorf("kernel.shared_reality.listen_ip must be an IP address")
	}
	if c.ListenPort < 1 || c.ListenPort > 65535 {
		return fmt.Errorf("kernel.shared_reality.listen_port must be between 1 and 65535")
	}
	return nil
}

// XrayPolicyConfig mirrors xray-core policy levels.0 fields. All timeout
// fields are in seconds. BufferSizeKB is per-connection buffer size in KB.
type XrayPolicyConfig struct {
	Handshake    int `yaml:"handshake"`     // seconds, default 4
	ConnIdle     int `yaml:"conn_idle"`     // seconds, default 35
	UplinkOnly   int `yaml:"uplink_only"`   // seconds, default 3
	DownlinkOnly int `yaml:"downlink_only"` // seconds, default 5
	BufferSizeKB int `yaml:"buffer_size"`   // KB per connection, default 128; -1 = unlimited
}

type CertConfig struct {
	pemNodeID int    // runtime only, stable across changes to the static node count
	AutoTLS   bool   `yaml:"auto_tls"`
	Domain    string `yaml:"domain"`
	Email     string `yaml:"email"`
	CertFile  string `yaml:"cert_file"`
	KeyFile   string `yaml:"key_file"`
	CertDir   string `yaml:"cert_dir"`
	HTTPPort  int    `yaml:"http_port"` // port for HTTP-01 challenge (default: 80)

	// CertMode selects the TLS certificate strategy:
	//   ""       - auto-detect: if CertFile is set → file; if AutoTLS → http; else none
	//   "http"   - ACME HTTP-01 challenge (requires port 80)
	//   "dns"    - ACME DNS-01 challenge (requires DNSProvider + DNSEnv)
	//   "self"   - generate a self-signed certificate (valid 10 years)
	//   "file"   - use manually provided CertFile/KeyFile paths
	//   "content"- cert/key PEM provided directly in CertContent/KeyContent
	//   "none"   - no TLS
	CertMode string `yaml:"cert_mode"`

	// DNSProvider specifies the DNS provider for DNS-01 challenge.
	// Supported: "cloudflare", "alidns"
	DNSProvider string `yaml:"dns_provider"`

	// DNSEnv passes credentials to the DNS provider as key=value pairs.
	// Example for cloudflare: {"CF_API_TOKEN": "xxxx"}
	DNSEnv map[string]string `yaml:"dns_env"`

	// CertContent / KeyContent hold PEM-encoded certificate and private key.
	// Used when CertMode == "content" (e.g. panel pushes a cert directly).
	// The values are written to CertDir and then referenced as files by the kernel.
	CertContent string `yaml:"cert_content,omitempty"`
	KeyContent  string `yaml:"key_content,omitempty"`
}

// PEMDir isolates restart material without changing the inherited cert_dir
// (also used for ACME storage). Explicit directories retain their layout.
func (c CertConfig) PEMDir() string {
	if c.CertDir != "" && c.pemNodeID > 0 {
		return filepath.Join(c.CertDir, fmt.Sprintf("node-%d", c.pemNodeID))
	}
	return c.CertDir
}

// WithStorageFrom keeps local storage ownership across panel replacements.
func (c CertConfig) WithStorageFrom(local CertConfig) CertConfig {
	c.CertDir, c.pemNodeID = local.CertDir, local.pemNodeID
	return c
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

type RootConfig struct {
	watcher    *Watcher
	sourceHash [sha256.Size]byte
	Instances  []Config `yaml:"instances,omitempty"`
	Config     `yaml:",inline"`
}

func LoadRoot(path string) (*RootConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return parseRootConfig(path, data)
}

func parseRootConfig(path string, data []byte) (*RootConfig, error) {
	rc := &RootConfig{sourceHash: sha256.Sum256(data)}
	if data != nil {
		if err := yaml.Unmarshal(data, rc); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		if len(rc.Instances) == 0 {
			legacy := &Config{}
			if err := yaml.Unmarshal(data, legacy); err != nil {
				return nil, fmt.Errorf("parse legacy config: %w", err)
			}
			rc.Config = *legacy
		}
	}

	// In multi-instance mode, top-level settings (log, kernel, node, ws, etc.)
	// serve as defaults that each instance inherits. Instance-level settings
	// take precedence over top-level ones.
	if len(rc.Instances) > 0 {
		// AUDIT_* variables are defaults like the rest of the top level: apply
		// them before inheritance so an instance that sets its own audit
		// fields (for example a different audit.site) keeps them.
		rc.Config.applyAuditEnvOverrides()
		for i := range rc.Instances {
			rc.Instances[i].inheritFrom(&rc.Config)
		}
	}

	// Derive default base directory from the config file's location so that
	// data (certs, sing-box cache, …) lives next to the config file when
	// config_dir is not explicitly set. This makes non-root / dev deployments
	// work without any extra configuration.
	baseDir := configBaseDir(path)

	rc.applyEnvOverrides()
	rc.resolveEnvRefs()
	if err := rc.normalizeNodeGroups(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	// Compute stable instance IDs early — they're content-based (derived from
	// panel URL + machine/node ID), so reordering instances in the YAML doesn't
	// cause data-directory mix-ups. Must run before setDefaultsFrom which uses
	// InstanceID to derive per-instance config_dir.
	if err := rc.assignInstanceIDs(); err != nil {
		return nil, err
	}

	rc.setDefaultsFrom(baseDir)

	if err := rc.validateRoot(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return rc, nil
}

func (rc *RootConfig) applyEnvOverrides() {
	if len(rc.Instances) == 0 {
		rc.Config.applyEnvOverrides()
		return
	}
	for i := range rc.Instances {
		rc.Instances[i].applyNodeEnvOverrides()
	}
}

func (rc *RootConfig) resolveEnvRefs() {
	if len(rc.Instances) == 0 {
		rc.Config.resolveEnvRefs()
		return
	}
	for i := range rc.Instances {
		rc.Instances[i].resolveEnvRefs()
	}
}

func (rc *RootConfig) setDefaultsFrom(baseDir string) {
	if len(rc.Instances) == 0 {
		rc.Config.setDefaultsFrom(baseDir)
		return
	}
	for i := range rc.Instances {
		instBase := baseDir
		// When multiple instances share the same base dir, derive a unique
		// sub-directory per instance to avoid config_dir collisions.
		// InstanceID is always populated by assignInstanceIDs() before this runs.
		if len(rc.Instances) > 1 && rc.Instances[i].Kernel.ConfigDir == "" {
			instBase = filepath.Join(baseDir, rc.Instances[i].InstanceID)
		}
		rc.Instances[i].setDefaultsFrom(instBase)
	}
}

// assignInstanceIDs computes a stable, content-based InstanceID for each
// instance that doesn't already have one. The ID is derived from the panel URL
// and machine/node ID, so reordering instances in the YAML file doesn't cause
// data directories to swap.
func (rc *RootConfig) assignInstanceIDs() error {
	standaloneCount := 0
	for i := range rc.Instances {
		if rc.Instances[i].IsStandalone() {
			standaloneCount++
		}
	}
	for i := range rc.Instances {
		if rc.Instances[i].InstanceID != "" {
			continue
		}
		id, err := rc.Instances[i].AutoInstanceID()
		if err != nil {
			return fmt.Errorf("instances[%d]: %w", i, err)
		}
		// Preserve the legacy data directory when there is only one local node.
		if standaloneCount > 1 && rc.Instances[i].IsStandalone() {
			digest := sha256.Sum256([]byte(rc.Instances[i].standaloneBinding()))
			id += "-" + hex.EncodeToString(digest[:6])
		}
		rc.Instances[i].InstanceID = id
	}
	return nil
}

// configBaseDir resolves the canonical base directory from the config file path.
// This directory is used as the default for config_dir when not explicitly set,
// so that data (certs, sing-box cache, …) lives next to the config file.
func configBaseDir(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return "/etc/xboard-node"
	}
	return filepath.Dir(abs)
}

func (rc *RootConfig) validateRoot() error {
	if len(rc.Instances) == 0 {
		return rc.Config.validate()
	}
	seen := map[string]struct{}{}
	for i := range rc.Instances {
		// InstanceID is already computed by assignInstanceIDs().
		id := rc.Instances[i].InstanceID
		if err := rc.Instances[i].validate(); err != nil {
			return fmt.Errorf("instances[%d]: %w", i, err)
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("instances[%d]: duplicate instance id %q", i, id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func (rc *RootConfig) NormalizeInstances() ([]*Config, error) {
	if len(rc.Instances) == 0 {
		id, err := rc.Config.AutoInstanceID()
		if err != nil {
			return nil, err
		}
		rc.Config.InstanceID = id
		rc.Config.Kernel.InstanceID = id
		return []*Config{&rc.Config}, nil
	}
	out := make([]*Config, 0, len(rc.Instances))
	for i := range rc.Instances {
		cfg := rc.Instances[i]
		if cfg.InstanceID == "" {
			id, err := cfg.AutoInstanceID()
			if err != nil {
				return nil, err
			}
			cfg.InstanceID = id
		}
		cfg.Kernel.InstanceID = cfg.InstanceID
		out = append(out, &cfg)
	}
	return out, nil
}

// Load reads configuration from a YAML file, then applies environment variable
// overrides. If the config file does not exist, a config is built entirely from
// environment variables (useful for Docker deployment with -e flags).
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return parseConfig(path, data)
}

func parseConfig(path string, data []byte) (*Config, error) {
	cfg := &Config{}
	if data != nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}

	baseDir := configBaseDir(path)

	cfg.applyEnvOverrides()
	cfg.resolveEnvRefs()
	if err := cfg.normalizeNodeGroups(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	cfg.setDefaultsFrom(baseDir)

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// envFirst returns the first non-empty value among the given env var names.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func (c *Config) applyEnvOverrides() {
	c.applyAuditEnvOverrides()
	c.applyNodeEnvOverrides()
}

func (c *Config) applyAuditEnvOverrides() {
	if v := envFirst("AUDIT_URL"); v != "" {
		c.Audit.URL = v
	}
	if v := envFirst("AUDIT_SITE"); v != "" {
		c.Audit.Site = v
	}
	if v := envFirst("AUDIT_SECRET"); v != "" {
		c.Audit.Secret = v
	}
	if v := envFirst("AUDIT_AGENT_ID"); v != "" {
		c.Audit.AgentID = v
	}
}

func (c *Config) applyNodeEnvOverrides() {
	if v := envFirst("apiHost", "API_HOST"); v != "" {
		c.Panel.URL = v
	}
	if v := envFirst("apiKey", "API_KEY"); v != "" {
		c.Panel.Token = v
	}
	if v := envFirst("nodeID", "NODE_ID"); v != "" {
		if id, err := strconv.Atoi(v); err == nil {
			c.Panel.NodeID = id
		}
	}
	if v := envFirst("nodeType", "NODE_TYPE"); v != "" {
		c.Panel.NodeType = v
	}
	if v := envFirst("kernel", "KERNEL_TYPE"); v != "" {
		c.Kernel.Type = v
	}
	if v := envFirst("certFile", "CERT_FILE"); v != "" {
		c.Cert.CertFile = v
	}
	if v := envFirst("keyFile", "KEY_FILE"); v != "" {
		c.Cert.KeyFile = v
	}
	if v := envFirst("domain", "DOMAIN"); v != "" {
		c.Cert.Domain = v
		c.Cert.AutoTLS = true
	}
	if v := envFirst("logLevel", "LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := envFirst("MACHINE_ID"); v != "" {
		if id, err := strconv.Atoi(v); err == nil {
			if c.Machine == nil {
				c.Machine = &MachineConfig{}
			}
			c.Machine.MachineID = id
		}
	}
	if v := envFirst("MACHINE_TOKEN"); v != "" {
		if c.Machine == nil {
			c.Machine = &MachineConfig{}
		}
		c.Machine.Token = v
	}
}

func (c *Config) resolveEnvRefs() {
	if c.Audit.Secret == "" && c.Audit.SecretEnv != "" {
		c.Audit.Secret = os.Getenv(c.Audit.SecretEnv)
	}
	if c.Panel.Token == "" && c.Panel.TokenEnv != "" {
		c.Panel.Token = os.Getenv(c.Panel.TokenEnv)
	}
	if c.Machine != nil && c.Machine.Token == "" && c.Machine.TokenEnv != "" {
		c.Machine.Token = os.Getenv(c.Machine.TokenEnv)
	}
}

// inheritFrom copies non-zero fields from the parent config into c when c's
// corresponding field is zero-valued. This lets top-level settings serve as
// defaults for each instance in multi-instance configs.
// Fields that must be unique per instance (config_dir, cert_dir, instance_id)
// are intentionally excluded.
func (c *Config) inheritFrom(parent *Config) {
	if c.Audit.URL == "" {
		c.Audit.URL = parent.Audit.URL
	}
	if c.Audit.Site == "" {
		c.Audit.Site = parent.Audit.Site
	}
	if c.Audit.Secret == "" && c.Audit.SecretEnv == "" {
		c.Audit.Secret = parent.Audit.Secret
		c.Audit.SecretEnv = parent.Audit.SecretEnv
	}
	if c.Audit.AgentID == "" {
		c.Audit.AgentID = parent.Audit.AgentID
	}
	if c.Audit.QueueSize == 0 {
		c.Audit.QueueSize = parent.Audit.QueueSize
	}
	if c.Audit.BatchSize == 0 {
		c.Audit.BatchSize = parent.Audit.BatchSize
	}
	// Log
	if c.Log.Level == "" {
		c.Log.Level = parent.Log.Level
	}
	if c.Log.Output == "" {
		c.Log.Output = parent.Log.Output
	}
	// Node intervals
	if c.Node.PushInterval == 0 {
		c.Node.PushInterval = parent.Node.PushInterval
	}
	if c.Node.PullInterval == 0 {
		c.Node.PullInterval = parent.Node.PullInterval
	}
	if c.Node.TrackInterval == 0 {
		c.Node.TrackInterval = parent.Node.TrackInterval
	}
	if c.Node.DeviceReportInterval == 0 {
		c.Node.DeviceReportInterval = parent.Node.DeviceReportInterval
	}
	// WS
	if c.WS.StatusInterval == 0 {
		c.WS.StatusInterval = parent.WS.StatusInterval
	}
	if c.WS.HandshakeTimeout == 0 {
		c.WS.HandshakeTimeout = parent.WS.HandshakeTimeout
	}
	if c.WS.ReadTimeout == 0 {
		c.WS.ReadTimeout = parent.WS.ReadTimeout
	}
	if c.WS.BackoffInitial == 0 {
		c.WS.BackoffInitial = parent.WS.BackoffInitial
	}
	if c.WS.BackoffMax == 0 {
		c.WS.BackoffMax = parent.WS.BackoffMax
	}
	if c.WS.DiscoveryInterval == 0 {
		c.WS.DiscoveryInterval = parent.WS.DiscoveryInterval
	}
	// Runtime
	if c.Runtime.GoGCPercent == 0 {
		c.Runtime.GoGCPercent = parent.Runtime.GoGCPercent
	}
	if c.Runtime.GoMemLimit == "" {
		c.Runtime.GoMemLimit = parent.Runtime.GoMemLimit
	}
	// Kernel (NOT config_dir — each instance needs unique dir)
	if c.Kernel.Type == "" {
		c.Kernel.Type = parent.Kernel.Type
	}
	if c.Kernel.SharedReality == nil {
		c.Kernel.SharedReality = parent.Kernel.SharedReality.clone()
	}
	if c.Kernel.LogLevel == "" {
		c.Kernel.LogLevel = parent.Kernel.LogLevel
	}
	if c.Kernel.AuditLog == "" {
		c.Kernel.AuditLog = parent.Kernel.AuditLog
	}
	if !c.Kernel.ForceProxyProtocol && parent.Kernel.ForceProxyProtocol {
		c.Kernel.ForceProxyProtocol = parent.Kernel.ForceProxyProtocol
	}
	if c.Kernel.GeoDataDir == "" {
		c.Kernel.GeoDataDir = parent.Kernel.GeoDataDir
	}
	if c.Kernel.CustomConfig == "" {
		c.Kernel.CustomConfig = parent.Kernel.CustomConfig
	}
	if len(c.Kernel.CustomOutbound) == 0 {
		c.Kernel.CustomOutbound = parent.Kernel.CustomOutbound
	}
	if len(c.Kernel.CustomRoute) == 0 {
		c.Kernel.CustomRoute = parent.Kernel.CustomRoute
	}
	if c.Kernel.XrayPolicy == (XrayPolicyConfig{}) {
		c.Kernel.XrayPolicy = parent.Kernel.XrayPolicy
	}
	if c.Kernel.IdleTimeout == 0 {
		c.Kernel.IdleTimeout = parent.Kernel.IdleTimeout
	}
	if c.Kernel.TCPKeepAlive == "" {
		c.Kernel.TCPKeepAlive = parent.Kernel.TCPKeepAlive
	}
	if c.Kernel.TCPKeepAliveInterval == "" {
		c.Kernel.TCPKeepAliveInterval = parent.Kernel.TCPKeepAliveInterval
	}
	if c.Kernel.UDPTimeout == "" {
		c.Kernel.UDPTimeout = parent.Kernel.UDPTimeout
	}
	if len(c.Kernel.SNIWhitelist) == 0 {
		c.Kernel.SNIWhitelist = parent.Kernel.SNIWhitelist
	}
	// Cert (NOT cert_dir — derived from config_dir later)
	if c.Cert.CertMode == "" {
		c.Cert.CertMode = parent.Cert.CertMode
	}
	if c.Cert.Domain == "" {
		c.Cert.Domain = parent.Cert.Domain
	}
	if c.Cert.Email == "" {
		c.Cert.Email = parent.Cert.Email
	}
	if c.Cert.CertFile == "" {
		c.Cert.CertFile = parent.Cert.CertFile
	}
	if c.Cert.KeyFile == "" {
		c.Cert.KeyFile = parent.Cert.KeyFile
	}
	if c.Cert.DNSProvider == "" {
		c.Cert.DNSProvider = parent.Cert.DNSProvider
	}
	if len(c.Cert.DNSEnv) == 0 {
		c.Cert.DNSEnv = parent.Cert.DNSEnv
	}
	if c.Cert.HTTPPort == 0 {
		c.Cert.HTTPPort = parent.Cert.HTTPPort
	}
	if c.Cert.CertContent == "" {
		c.Cert.CertContent = parent.Cert.CertContent
	}
	if c.Cert.KeyContent == "" {
		c.Cert.KeyContent = parent.Cert.KeyContent
	}
	// Only inherit AutoTLS when the child has no explicit cert configuration.
	// A child with cert_mode, cert_file, or cert_content explicitly chooses
	// its own cert strategy — inheriting auto_tls would override that choice.
	childHasCertConfig := c.Cert.CertMode != "" || c.Cert.CertFile != "" || c.Cert.CertContent != ""
	if !childHasCertConfig && !c.Cert.AutoTLS && parent.Cert.AutoTLS {
		c.Cert.AutoTLS = parent.Cert.AutoTLS
	}
}

func (c *Config) setDefaultsFrom(baseDir string) {
	// Without an explicit audit.site, events are attributed to the panel
	// domain; Flux maps the domains of known panels to its site keys.
	if c.Audit.URL != "" && c.Audit.Site == "" {
		c.Audit.Site = panelHost(c.Panel.URL)
	}
	if c.Kernel.Type == "" {
		c.Kernel.Type = "singbox"
	}
	c.Kernel.SharedReality.setDefaults()
	if c.Kernel.ConfigDir == "" {
		c.Kernel.ConfigDir = baseDir
	}
	if c.Kernel.GeoDataDir == "" {
		c.Kernel.GeoDataDir = c.Kernel.ConfigDir
	}
	if c.Kernel.LogLevel == "" {
		c.Kernel.LogLevel = "warn"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Output == "" {
		c.Log.Output = "stdout"
	}
	if c.Cert.CertDir == "" {
		c.Cert.CertDir = filepath.Join(c.Kernel.ConfigDir, "certs")
		c.defaultCertDir = true
		// The same managed node can be spelled panel.node_id or nodes[].
		// Its restart material must stay scoped when its siblings disappear.
		if !c.IsStandalone() && !c.IsMachineMode() && len(c.nodeEntries()) == 0 {
			c.Cert.pemNodeID = c.Panel.NodeID
		}
	}
	if c.Cert.HTTPPort == 0 {
		c.Cert.HTTPPort = 80
	}
	// WS defaults
	if c.WS.StatusInterval == 0 {
		c.WS.StatusInterval = 10
	}
	if c.WS.HandshakeTimeout == 0 {
		c.WS.HandshakeTimeout = 15
	}
	if c.WS.ReadTimeout == 0 {
		c.WS.ReadTimeout = 150
	}
	if c.WS.BackoffInitial == 0 {
		c.WS.BackoffInitial = 1
	}
	if c.WS.BackoffMax == 0 {
		c.WS.BackoffMax = 60
	}
	if c.WS.DiscoveryInterval == 0 {
		c.WS.DiscoveryInterval = 300
	}
	// Node defaults
	if c.Node.TrackInterval == 0 {
		c.Node.TrackInterval = 10
	}
	if c.Node.DeviceReportInterval == 0 {
		c.Node.DeviceReportInterval = 30
	}
}

func (c *Config) IsMachineMode() bool {
	return c.Machine != nil && c.Machine.MachineID > 0
}

func (c *Config) hasNodeGroups() bool {
	return c.Nodes443 != nil || c.NodesDirect != nil
}

func (c *Config) nodeEntries() []NodeEntry {
	if c.hasNodeGroups() {
		return c.groupedNodes
	}
	return c.Nodes
}

func (rc *RootConfig) normalizeNodeGroups() error {
	if len(rc.Instances) == 0 {
		return rc.Config.normalizeNodeGroups()
	}
	if rc.Config.hasNodeGroups() || rc.Config.NodeOverrides != nil {
		return fmt.Errorf("nodes_443, nodes_direct and node_overrides must be inside instances in multi-instance mode")
	}
	for i := range rc.Instances {
		if err := rc.Instances[i].normalizeNodeGroups(); err != nil {
			return fmt.Errorf("instances[%d]: %w", i, err)
		}
	}
	return nil
}

func (c *Config) normalizeNodeGroups() error {
	if !c.hasNodeGroups() {
		if c.NodeOverrides != nil {
			return fmt.Errorf("node_overrides requires nodes_443 or nodes_direct")
		}
		return nil
	}
	if len(c.Nodes) > 0 {
		return fmt.Errorf("nodes cannot be combined with nodes_443 or nodes_direct")
	}
	if c.IsMachineMode() || c.IsStandalone() {
		return fmt.Errorf("nodes_443 and nodes_direct cannot be combined with machine or standalone mode")
	}
	if len(c.Nodes443)+len(c.NodesDirect) == 0 {
		return fmt.Errorf("nodes_443 and nodes_direct must contain at least one node")
	}
	groups := []struct {
		name    string
		ids     []int
		enabled bool
	}{
		{"nodes_443", c.Nodes443, true},
		{"nodes_direct", c.NodesDirect, false},
	}
	seen := make(map[int]string, len(c.Nodes443)+len(c.NodesDirect))
	for _, group := range groups {
		for i, id := range group.ids {
			if id <= 0 {
				return fmt.Errorf("%s[%d] must be positive", group.name, i)
			}
			if previous, ok := seen[id]; ok {
				return fmt.Errorf("%s[%d]: duplicate node_id %d already present in %s", group.name, i, id, previous)
			}
			seen[id] = group.name
		}
	}
	overrideIDs := make([]int, 0, len(c.NodeOverrides))
	for id := range c.NodeOverrides {
		overrideIDs = append(overrideIDs, id)
	}
	sort.Ints(overrideIDs)
	for _, id := range overrideIDs {
		if id <= 0 {
			return fmt.Errorf("node_overrides keys must be positive")
		}
		if _, ok := seen[id]; !ok {
			return fmt.Errorf("node_overrides[%d] must refer to a node in nodes_443 or nodes_direct", id)
		}
		override := c.NodeOverrides[id]
		if override.NodeID != 0 {
			return fmt.Errorf("node_overrides[%d].node_id must be omitted; use the mapping key", id)
		}
		if override.Kernel != nil && override.Kernel.SharedReality != nil {
			return fmt.Errorf("node_overrides[%d].kernel.shared_reality is controlled by the node lists and kernel.shared_reality", id)
		}
	}
	entries := make([]NodeEntry, 0, len(seen))
	for _, group := range groups {
		for _, id := range group.ids {
			entry := c.NodeOverrides[id]
			entry.NodeID = id
			if entry.Kernel == nil {
				entry.Kernel = &KernelOverride{}
			} else {
				cloned := *entry.Kernel
				entry.Kernel = &cloned
			}
			shared := c.Kernel.SharedReality.clone()
			if shared == nil {
				shared = &SharedRealityConfig{}
			}
			shared.Enabled = group.enabled
			entry.Kernel.SharedReality = shared
			entries = append(entries, entry)
		}
	}
	// Keep generated entries private so YAML round trips retain the short lists.
	c.groupedNodes = entries
	return nil
}

// panelHost returns the lowercase host name of a panel URL without port or
// trailing dot, or "" when the URL has no host.
func panelHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

func (c *Config) standaloneBinding() string {
	n := c.Standalone.Node
	ip := strings.TrimSpace(n.ListenIP)
	if ip == "" {
		ip = "::"
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	return net.JoinHostPort(ip, strconv.Itoa(n.ServerPort))
}

var instanceIDPattern = regexp.MustCompile("^[A-Za-z0-9._:-]{1,64}$")

// StableInstanceID identifies a running instance without changing the local
// directory naming scheme. Credentials must never be part of its fingerprint.
func (c *Config) StableInstanceID() string {
	if id := strings.TrimSpace(os.Getenv("XBOARD_INSTANCE_ID")); instanceIDPattern.MatchString(id) {
		return id
	}
	host, _ := os.Hostname()
	fingerprint := host
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if data, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(data)) != "" {
			fingerprint = strings.TrimSpace(string(data))
			break
		}
	}
	digest := sha256.Sum256([]byte(fingerprint + "|" + host + "|" + c.Kernel.Type + "|" + c.InstanceID))
	return "inst_" + hex.EncodeToString(digest[:6])
}

func (c *Config) AutoInstanceID() (string, error) {
	if c.hasNodeGroups() && c.groupedNodes == nil {
		if err := c.normalizeNodeGroups(); err != nil {
			return "", err
		}
	}
	entries := c.nodeEntries()
	mode := "node"
	target := "0"
	baseURL := strings.TrimSpace(c.Panel.URL)
	if c.IsStandalone() {
		mode = "standalone"
		target = "local"
		baseURL = "standalone"
	} else if c.IsMachineMode() {
		mode = "machine"
		target = strconv.Itoa(c.Machine.MachineID)
	} else if len(entries) > 0 {
		// Multi-node mode: include sorted node IDs in the hash to avoid collisions.
		ids := make([]string, len(entries))
		for i, n := range entries {
			ids[i] = strconv.Itoa(n.NodeID)
		}
		sort.Strings(ids)
		target = strings.Join(ids, ",")
	} else {
		target = strconv.Itoa(c.Panel.NodeID)
	}
	normalized, slug, err := normalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	key := normalized + "|" + mode + "|" + target
	sum := sha1.Sum([]byte(key))
	short := hex.EncodeToString(sum[:])[:6]
	return fmt.Sprintf("%s-%s-%s-%s", slug, mode, target, short), nil
}

func normalizeBaseURL(raw string) (string, string, error) {
	if raw == "standalone" {
		return raw, raw, nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("invalid panel.url %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("invalid panel.url %q", raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.RawQuery = ""
	u.Fragment = ""
	pathPart := strings.TrimSuffix(u.EscapedPath(), "/")
	normalized := u.Scheme + "://" + u.Host
	if pathPart != "" && pathPart != "/" {
		normalized += pathPart
	}
	slugBase := u.Host
	if pathPart != "" && pathPart != "/" {
		slugBase += "-" + strings.Trim(pathPart, "/")
	}
	slugBase = strings.ToLower(slugBase)
	var b strings.Builder
	lastDash := false
	for _, r := range slugBase {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "panel"
	}
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	return normalized, slug, nil
}

func (c *Config) validate() error {
	entries := c.nodeEntries()
	if c.Audit.URL != "" {
		if c.Audit.Secret == "" {
			return fmt.Errorf("audit.secret (or secret_env) is required when audit.url is configured")
		}
		if c.Audit.Site == "" {
			return fmt.Errorf("audit.site is required when audit.url is configured without a panel.url")
		}
		if len(c.Audit.Site) > audit.MaxSiteBytes {
			return fmt.Errorf("audit.site must not exceed %d bytes", audit.MaxSiteBytes)
		}
		// Reject a bad URL, agent ID or queue/batch size at load time rather
		// than when the service starts.
		uploader := audit.Config{
			URL: c.Audit.URL, Secret: c.Audit.Secret, Site: c.Audit.Site,
			AgentID: c.Audit.AgentID, QueueSize: c.Audit.QueueSize, BatchSize: c.Audit.BatchSize,
		}
		if err := uploader.Validate(); err != nil {
			return err
		}
	}
	if c.IsStandalone() {
		if err := c.validateStandalone(); err != nil {
			return err
		}
	} else if c.IsMachineMode() {
		if c.Panel.URL == "" {
			return fmt.Errorf("panel.url is required")
		}
		if c.Machine.Token == "" {
			return fmt.Errorf("machine.token is required")
		}
		if len(entries) > 0 {
			return fmt.Errorf("machine mode and nodes: are mutually exclusive")
		}
	} else {
		if c.Panel.URL == "" {
			return fmt.Errorf("panel.url is required")
		}
		if c.Panel.Token == "" {
			return fmt.Errorf("panel.token is required")
		}
		// In multi-node mode panel.node_id is optional; validate each NodeEntry instead.
		if len(entries) == 0 && c.Panel.NodeID <= 0 {
			return fmt.Errorf("panel.node_id must be positive (or use nodes, nodes_443 or nodes_direct for multi-node)")
		}
		for i, n := range entries {
			if n.NodeID <= 0 {
				return fmt.Errorf("nodes[%d].node_id must be positive", i)
			}
		}
	}
	switch c.Kernel.Type {
	case "singbox", "xray":
	default:
		return fmt.Errorf("kernel.type must be 'singbox' or 'xray', got '%s'", c.Kernel.Type)
	}
	if !c.hasNodeGroups() {
		if err := c.Kernel.SharedReality.validate(c.Kernel.Type); err != nil {
			return err
		}
	}
	if err := c.Kernel.SNIWhitelist.validate(c.Kernel.Type); err != nil {
		return err
	}
	for i, entry := range entries {
		if entry.Kernel == nil {
			continue
		}
		if err := entry.Kernel.SNIWhitelist.validate(c.Kernel.Type); err != nil {
			return fmt.Errorf("nodes[%d]: %w", i, err)
		}
		if entry.Kernel.SharedReality == nil {
			continue
		}
		shared := entry.Kernel.SharedReality.clone()
		shared.setDefaults()
		if err := shared.validate(c.Kernel.Type); err != nil {
			return fmt.Errorf("nodes[%d]: %w", i, err)
		}
	}
	if c.Cert.AutoTLS && c.Cert.Domain == "" {
		return fmt.Errorf("cert.domain is required when cert.auto_tls is enabled")
	}
	// Push/pull zero means inherit the panel's interval (or 60s if absent).
	for _, interval := range []struct {
		name    string
		seconds int
	}{
		{"node.push_interval", c.Node.PushInterval}, {"node.pull_interval", c.Node.PullInterval},
		{"node.track_interval", c.Node.TrackInterval}, {"node.device_report_interval", c.Node.DeviceReportInterval},
		{"ws.discovery_interval", c.WS.DiscoveryInterval}, {"ws.status_interval", c.WS.StatusInterval},
		{"ws.handshake_timeout", c.WS.HandshakeTimeout}, {"ws.read_timeout", c.WS.ReadTimeout},
		{"ws.backoff_initial", c.WS.BackoffInitial}, {"ws.backoff_max", c.WS.BackoffMax},
	} {
		if interval.seconds < 0 || interval.seconds > 86400 {
			return fmt.Errorf("%s must be between 0 and 86400 seconds", interval.name)
		}
	}
	if c.WS.BackoffInitial > c.WS.BackoffMax {
		return fmt.Errorf("ws.backoff_initial must not exceed ws.backoff_max")
	}
	if c.HealthPort < 0 || c.HealthPort > 65535 {
		return fmt.Errorf("health_port must be between 0 and 65535")
	}
	return nil
}

// ExpandNodes returns one *Config per node to run.
// Single-node mode (Nodes empty): returns a slice containing the receiver.
// Multi-node mode: returns one derived *Config per NodeEntry, each inheriting
// shared settings and applying per-node overrides.
func (c *Config) ExpandNodes() []*Config {
	entries := c.nodeEntries()
	if len(entries) == 0 {
		return []*Config{c}
	}

	result := make([]*Config, 0, len(entries))
	for _, entry := range entries {
		nodeCfg := *c // Slices/maps are not mutated; copy mutable listener settings below.
		nodeCfg.Kernel.SharedReality = c.Kernel.SharedReality.clone()
		nodeCfg.Nodes = nil
		nodeCfg.Nodes443 = nil
		nodeCfg.NodesDirect = nil
		nodeCfg.NodeOverrides = nil
		nodeCfg.groupedNodes = nil
		nodeCfg.Panel.NodeID = entry.NodeID
		nodeCfg.Panel.NodeType = entry.NodeType

		// Per-node kernel overrides
		if entry.Kernel != nil {
			if entry.Kernel.SharedReality != nil {
				nodeCfg.Kernel.SharedReality = entry.Kernel.SharedReality.clone()
			}
			if entry.Kernel.ConfigDir != "" {
				nodeCfg.Kernel.ConfigDir = entry.Kernel.ConfigDir
				if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
					// GeoDataDir was defaulted to ConfigDir — keep it pointing at
					// the new ConfigDir unless the user set it explicitly.
					nodeCfg.Kernel.GeoDataDir = entry.Kernel.ConfigDir
				}
			}
			if entry.Kernel.GeoDataDir != "" {
				nodeCfg.Kernel.GeoDataDir = entry.Kernel.GeoDataDir
			}
			if entry.Kernel.LogLevel != "" {
				nodeCfg.Kernel.LogLevel = entry.Kernel.LogLevel
			}
			if entry.Kernel.CustomConfig != "" {
				nodeCfg.Kernel.CustomConfig = entry.Kernel.CustomConfig
			}
			if len(entry.Kernel.SNIWhitelist) > 0 {
				nodeCfg.Kernel.SNIWhitelist = entry.Kernel.SNIWhitelist
			}
		}
		if entry.Kernel == nil || (c.hasNodeGroups() && entry.Kernel.ConfigDir == "") {
			// Auto-derive a unique config_dir per node to avoid conflicts.
			nodeCfg.Kernel.ConfigDir = fmt.Sprintf("%s/node-%d", c.Kernel.ConfigDir, entry.NodeID)
			if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
				// Share the geo data dir with the base dir to avoid re-downloading.
				nodeCfg.Kernel.GeoDataDir = c.Kernel.GeoDataDir
			}
		}

		nodeCfg.Kernel.SharedReality.setDefaults()

		// Per-node cert overrides
		if entry.Cert != nil {
			nodeCfg.Cert = *entry.Cert
		}
		if nodeCfg.Cert.CertDir == "" {
			nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")
		}
		if c.defaultCertDir && (entry.Cert == nil || entry.Cert.CertDir == "") &&
			nodeCfg.Cert.CertDir == c.Cert.CertDir {
			nodeCfg.Cert.pemNodeID = entry.NodeID
		}

		result = append(result, &nodeCfg)
	}
	return result
}

func (c *Config) ExpandMachineNode(nodeID int, nodeType string) *Config {
	nodeCfg := *c
	nodeCfg.Nodes = nil
	nodeCfg.Panel.NodeID = nodeID
	nodeCfg.Panel.NodeType = nodeType
	nodeCfg.Panel.Token = c.Machine.Token
	nodeCfg.Panel.MachineID = c.Machine.MachineID

	nodeCfg.Kernel.ConfigDir = fmt.Sprintf("%s/node-%d", c.Kernel.ConfigDir, nodeID)
	if nodeCfg.Kernel.GeoDataDir == c.Kernel.ConfigDir {
		nodeCfg.Kernel.GeoDataDir = c.Kernel.GeoDataDir
	}
	nodeCfg.Cert.CertDir = filepath.Join(nodeCfg.Kernel.ConfigDir, "certs")

	return &nodeCfg
}

func InitLogger(cfg LogConfig) {
	if IsLogLevelDisabled(cfg.Level) {
		nlog.Init(io.Discard, slog.LevelError+1, false)
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return
	}

	var minLevel slog.Level
	switch cfg.Level {
	case "debug":
		minLevel = slog.LevelDebug
	case "warn":
		minLevel = slog.LevelWarn
	case "error":
		minLevel = slog.LevelError
	default:
		minLevel = slog.LevelInfo
	}

	var w io.Writer
	useColor := false
	switch cfg.Output {
	case "stdout", "":
		w = os.Stdout
		useColor = term.IsTerminal(int(os.Stdout.Fd()))
	case "stderr":
		w = os.Stderr
		useColor = term.IsTerminal(int(os.Stderr.Fd()))
	default:
		dir := filepath.Dir(cfg.Output)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "failed to create log dir, falling back to stdout: %v\n", err)
			w = os.Stdout
			useColor = term.IsTerminal(int(os.Stdout.Fd()))
		} else {
			f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				fmt.Fprintf(os.Stderr, "failed to open log file, falling back to stdout: %v\n", err)
				w = os.Stdout
				useColor = term.IsTerminal(int(os.Stdout.Fd()))
			} else {
				w = f
				useColor = false
			}
		}
	}

	nlog.Init(w, minLevel, useColor)
	// Application logging goes through nlog; silence slog.Default for stray library use.
	slog.SetDefault(slog.New(slog.DiscardHandler))
}

func IsLogLevelDisabled(level string) bool {
	return strings.EqualFold(strings.TrimSpace(level), "none")
}

// ValidateStartupLayout checks that multiple instances do not conflict on
// health ports, kernel config directories, or node bindings.
func ValidateStartupLayout(instances []*Config) error {
	healthPorts := make(map[int]string)
	configDirs := make(map[string]string)
	nodeBindings := make(map[string]string)
	cacheFiles := make(map[string]string)
	existingFiles := make(map[os.FileInfo]string)
	for _, instance := range instances {
		if instance == nil {
			continue
		}
		owner := instance.InstanceID
		if instance.HealthPort > 0 {
			if other, ok := healthPorts[instance.HealthPort]; ok {
				return fmt.Errorf("health_port %d is used by both %s and %s", instance.HealthPort, other, owner)
			}
			healthPorts[instance.HealthPort] = owner
		}
		if dir := strings.TrimSpace(instance.Kernel.ConfigDir); dir != "" {
			dir = filepath.Clean(dir)
			if other, ok := configDirs[dir]; ok && other != owner {
				return fmt.Errorf("kernel config_dir %q is shared by %s and %s", dir, other, owner)
			}
			configDirs[dir] = owner
		}
		for _, node := range instance.ExpandNodes() {
			if !node.IsMachineMode() {
				binding := fmt.Sprintf("%s/%d", strings.TrimRight(strings.TrimSpace(node.Panel.URL), "/"), node.Panel.NodeID)
				if node.IsStandalone() {
					binding = "standalone/" + node.standaloneBinding()
				}
				if other, ok := nodeBindings[binding]; ok {
					return fmt.Errorf("node binding %s is declared by both %s and %s", binding, other, owner)
				}
				nodeBindings[binding] = owner
			}
			cachePath, err := startupCachePath(node)
			if err != nil {
				return fmt.Errorf("kernel.custom_config %q for %s: %w", node.Kernel.CustomConfig, owner, err)
			}
			if cachePath == "" {
				continue
			}
			path, err := filepath.Abs(filepath.Clean(cachePath))
			if err != nil {
				return fmt.Errorf("cache path for %s: %w", owner, err)
			}
			if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
				path = filepath.Join(dir, filepath.Base(path))
			}
			label := fmt.Sprintf("%s/node-%d", owner, node.Panel.NodeID)
			if other, ok := cacheFiles[path]; ok {
				return fmt.Errorf("sing-box cache_file %q is shared by %s and %s", path, other, label)
			}
			if info, err := os.Stat(path); err == nil {
				for prev, other := range existingFiles {
					if os.SameFile(info, prev) {
						return fmt.Errorf("sing-box cache_file %q is shared by %s and %s", path, other, label)
					}
				}
				existingFiles[info] = label
			}
			cacheFiles[path] = label
		}
	}
	return nil
}

// SingBoxCachePath is shared by startup validation and the renderer.
// Legacy overrides can share ConfigDir without sharing their cache files.
func SingBoxCachePath(cacheDir string, nodeID int, instanceID string) string {
	if nodeID > 0 {
		return filepath.Join(cacheDir, fmt.Sprintf("cache-node-%d.db", nodeID))
	}
	key := strings.TrimSpace(instanceID)
	if key == "" {
		key = "standalone"
	}
	if !safeCacheKey.MatchString(key) {
		digest := sha256.Sum256([]byte(key))
		key = hex.EncodeToString(digest[:8])
	}
	return filepath.Join(cacheDir, fmt.Sprintf("cache-%s.db", key))
}

var safeCacheKey = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")

// Mirror mergeCustomSingbox: custom experimental replaces the generated
// section. Panel routes can enable Geo at any later sync, so reserve their
// prospective cache paths before the first handshake.
func startupCachePath(node *Config) (string, error) {
	k := node.Kernel
	id := node.Panel.NodeID
	if node.IsStandalone() {
		id = 0
	}
	implicit := SingBoxCachePath(k.ConfigDir, id, node.InstanceID)
	if k.CustomConfig != "" {
		data, err := os.ReadFile(k.CustomConfig)
		if err != nil {
			return "", err
		}
		var raw map[string]any
		if strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
			err = json.Unmarshal(data, &raw)
		} else {
			err = yaml.Unmarshal(data, &raw)
		}
		if err != nil {
			return "", err
		}
		if exp, ok := raw["experimental"]; ok && k.Type == "singbox" {
			section, _ := exp.(map[string]any)
			cache, _ := section["cache_file"].(map[string]any)
			enabled, _ := cache["enabled"].(bool)
			if !enabled {
				return "", nil
			}
			path, _ := cache["path"].(string)
			if path == "" {
				path = implicit
			}
			return path, nil
		}
	}
	if k.Type != "singbox" || node.IsMachineMode() {
		return "", nil
	}
	if node.IsStandalone() && !hasStandaloneGeo(node.Standalone.Node) {
		return "", nil
	}
	return implicit, nil
}

func hasStandaloneGeo(node StandaloneNodeConfig) bool {
	hasPrefix := func(values []string, prefix string) bool {
		for _, value := range values {
			if strings.HasPrefix(value, prefix) {
				return true
			}
		}
		return false
	}
	for _, r := range node.Routes {
		if hasPrefix(r.Match, "geoip:") || hasPrefix(r.Match, "geosite:") {
			return true
		}
	}
	for _, r := range node.CustomRouteRules {
		if hasPrefix(r.Match.IPCIDRs, "geoip:") || hasPrefix(r.Match.SourceCIDRs, "geoip:") ||
			hasPrefix(r.Match.Domains, "geosite:") || hasPrefix(r.Match.DomainSuffixes, "geosite:") {
			return true
		}
	}
	return false
}
