package model

import (
	"maps"
	"slices"

	"github.com/cedar2025/xboard-node/internal/config"
)

type NodeSpec struct {
	// Admission policy is metadata, excluded from both kernel and service hashes.
	DeviceLimitPolicy *DeviceLimitPolicy `json:"-"`
	NodeID            int
	Protocol          string
	ListenIP          string
	ServerPort        int
	Network           string
	NetworkSettings   map[string]any
	Routes            []RouteRule

	KernelType       string
	KernelLogLevel   string
	CustomOutbounds  []OutboundConfig
	CustomRoutes     []map[string]any
	CustomRouteRules []CustomRouteRule
	CertConfig       *config.CertConfig
	AutoTLS          bool
	Domain           string

	Cipher    string
	Plugin    string
	PluginOpt string
	ServerKey string

	TLS         int
	Flow        string
	Decryption  string
	TLSSettings map[string]any

	Host       string
	ServerName string

	Version      int
	UpMbps       int
	DownMbps     int
	Obfs         string
	ObfsPassword string

	CongestionControl string
	PaddingScheme     string
	Transport         string
	TrafficPattern    string

	Multiplex           *MultiplexConfig
	AcceptProxyProtocol bool
}

type OutboundConfig struct {
	Tag      string
	Protocol string
	Settings map[string]any
	ProxyTag string
}

type RouteRule struct {
	ID          int
	Match       []string
	Action      string
	ActionValue string
}

type MultiplexConfig struct {
	Enabled        bool
	Protocol       string
	MaxConnections int
	MinStreams     int
	MaxStreams     int
	Padding        bool
	Brutal         *BrutalConfig
}

type BrutalConfig struct {
	Enabled  bool
	UpMbps   int
	DownMbps int
}

type UserSpec struct {
	ID          int
	UUID        string
	SpeedLimit  int
	DeviceLimit int
}

func (n *NodeSpec) GetProxyProtocol() bool {
	if n == nil {
		return false
	}
	if n.AcceptProxyProtocol {
		return true
	}
	if n.NetworkSettings != nil {
		if v, ok := n.NetworkSettings["acceptProxyProtocol"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

// Clone separates mutable renderer input from the service's desired config.
// Empty slices and maps must stay non-nil because both hashes serialize JSON.
func (n *NodeSpec) Clone() *NodeSpec {
	if n == nil {
		return nil
	}
	clone := *n
	if n.DeviceLimitPolicy != nil {
		policy := *n.DeviceLimitPolicy
		clone.DeviceLimitPolicy = &policy
	}
	clone.NetworkSettings = cloneAnyMap(n.NetworkSettings)
	clone.TLSSettings = cloneAnyMap(n.TLSSettings)
	clone.Routes = slices.Clone(n.Routes)
	for i, r := range n.Routes {
		clone.Routes[i].Match = slices.Clone(r.Match)
	}
	clone.CustomOutbounds = slices.Clone(n.CustomOutbounds)
	for i, o := range n.CustomOutbounds {
		clone.CustomOutbounds[i].Settings = cloneAnyMap(o.Settings)
	}
	clone.CustomRoutes = cloneMapSlice(n.CustomRoutes)
	clone.CustomRouteRules = slices.Clone(n.CustomRouteRules)
	for i, r := range n.CustomRouteRules {
		clone.CustomRouteRules[i].Match = cloneRouteMatch(r.Match)
	}
	if n.CertConfig != nil {
		cert := *n.CertConfig
		cert.DNSEnv = maps.Clone(cert.DNSEnv)
		clone.CertConfig = &cert
	}
	if n.Multiplex != nil {
		mux := *n.Multiplex
		if mux.Brutal != nil {
			brutal := *mux.Brutal
			mux.Brutal = &brutal
		}
		clone.Multiplex = &mux
	}
	return &clone
}

// JSON/YAML configuration trees contain maps and arrays at arbitrary depths.
func cloneSetting(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneAnyMap(x)
	case []any:
		items := slices.Clone(x)
		for i, item := range x {
			items[i] = cloneSetting(item)
		}
		return items
	case []map[string]any:
		return cloneMapSlice(x)
	case map[string]string:
		return maps.Clone(x)
	case []string:
		return slices.Clone(x)
	case []byte:
		return slices.Clone(x)
	default:
		return v
	}
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = cloneSetting(v)
	}
	return out
}

func cloneMapSlice(src []map[string]any) []map[string]any {
	out := slices.Clone(src)
	for i, item := range src {
		out[i] = cloneAnyMap(item)
	}
	return out
}

func cloneStringSlice(src []string) []string { return slices.Clone(src) }
