package model

import (
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestEffectiveLimit(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		enabled               bool
		mode                  string
		grace, minimum, fixed int
		unlimited             bool
		plan, want            int
	}{
		{"T1", false, "plan_grace", 0, 0, 5, false, 2, 0},
		{"T2", true, "plan_grace", 1, 0, 5, false, 2, 3},
		{"T3", true, "plan_grace", 0, 5, 5, false, 1, 5},
		{"T4", true, "plan_grace", 2, 6, 5, true, 0, 0},
		{"T5", true, "fixed", 0, 0, 8, false, 2, 8},
		{"T6", true, "fixed", 0, 0, 8, false, 0, 0},
		{"T7", true, "fixed", 0, 0, 8, true, 0, 8},
		{"T8", true, "fixed", 0, 0, 3, false, 2, 3},
		{"unknown", true, "other", 0, 0, 3, true, 2, 0},
		{"invalid", true, "fixed", 0, 0, 0, true, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &DeviceLimitPolicy{Enforce: tc.enabled, TriggerMode: tc.mode, Grace: tc.grace, MinTrigger: tc.minimum, FixedThreshold: tc.fixed, ApplyToUnlimited: tc.unlimited}
			if got := EffectiveLimit(tc.plan, p); got != tc.want {
				t.Fatalf("limit %d, want %d", got, tc.want)
			}
			p.Enforce = false
			if EffectiveLimit(tc.plan, p) != 0 || EffectiveLimit(tc.plan, nil) != 0 {
				t.Fatal("disabled/missing policy blocked a user")
			}
		})
	}
}

func TestNormalizeRouteActionsAndPolicy(t *testing.T) {
	p := &panel.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 5}
	fromPanel := NodeSpecFromPanel(&panel.NodeConfig{DeviceLimitPolicy: p, CustomRouteRules: []panel.CustomRouteRule{{Action: panel.RouteAction{Type: " ROUTE ", Target: " MyTag "}}}})
	if got := fromPanel.ToPanel().DeviceLimitPolicy; got == nil || *got != *p {
		t.Fatal("policy lost during conversion")
	}
	sc := &config.StandaloneConfig{}
	sc.Node.CustomRouteRules = []config.StandaloneCustomRouteRule{{Action: config.StandaloneRouteAction{Type: " RoUtE ", Target: " MyTag "}}}
	for _, spec := range []*NodeSpec{fromPanel, NodeSpecFromStandalone(&config.Config{Standalone: sc})} {
		if a := spec.CustomRouteRules[0].Action; a.Type != "route" || a.Target != "MyTag" {
			t.Fatalf("action %+v", a)
		}
	}
}

func TestPolicyCanonicalDefaultVector(t *testing.T) {
	p := DeviceLimitPolicy{TriggerMode: "plan_grace", FixedThreshold: 5}
	if got := p.CanonicalHash(); got != "9297ab69ac07c617" {
		t.Fatalf("default policy hash %s", got)
	}
	p.PolicyHash = "ignored"
	if got := p.CanonicalHash(); got != "9297ab69ac07c617" {
		t.Fatalf("policy_hash should not hash itself: %s", got)
	}
}

func TestNodeSpecCloneIsolation(t *testing.T) {
	spec := &NodeSpec{
		DeviceLimitPolicy: &DeviceLimitPolicy{Enforce: true},
		NetworkSettings:   map[string]any{"extra": map[string]any{"empty": []any{}, "nested": []any{map[string]any{"k": "v"}}}},
		TLSSettings:       map[string]any{"list": []string{"old"}},
		Routes:            []RouteRule{{Match: []string{"direct"}}},
		CustomRoutes:      []map[string]any{{"items": []any{true}}},
		CustomRouteRules:  []CustomRouteRule{{Match: RouteMatch{Domains: []string{"old"}, IPCIDRs: []string{}}}},
		CustomOutbounds:   []OutboundConfig{{Settings: map[string]any{"server": map[string]any{"host": "old"}}}},
		CertConfig:        &config.CertConfig{DNSEnv: map[string]string{"name": "old"}},
		Multiplex:         &MultiplexConfig{Brutal: &BrutalConfig{UpMbps: 1}},
	}
	c := spec.Clone()
	if !reflect.DeepEqual(c, spec) {
		t.Fatalf("clone changed shapes: %+v", c)
	}
	c.TLS = 1
	c.DeviceLimitPolicy.Enforce = false
	extra := c.NetworkSettings["extra"].(map[string]any)
	delete(extra, "empty")
	extra["nested"].([]any)[0].(map[string]any)["k"] = "new"
	c.TLSSettings["list"].([]string)[0] = "new"
	c.Routes[0].Match[0] = "new"
	c.CustomRoutes[0]["items"].([]any)[0] = false
	c.CustomRouteRules[0].Match.Domains[0] = "new"
	c.CustomOutbounds[0].Settings["server"].(map[string]any)["host"] = "new"
	c.CertConfig.DNSEnv["name"] = "new"
	c.Multiplex.Brutal.UpMbps = 2
	original := spec.NetworkSettings["extra"].(map[string]any)
	if spec.TLS != 0 || !spec.DeviceLimitPolicy.Enforce || original["empty"] == nil ||
		original["nested"].([]any)[0].(map[string]any)["k"] != "v" ||
		spec.TLSSettings["list"].([]string)[0] != "old" || spec.Routes[0].Match[0] != "direct" ||
		spec.CustomRoutes[0]["items"].([]any)[0] != true || spec.CustomRouteRules[0].Match.Domains[0] != "old" ||
		spec.CustomOutbounds[0].Settings["server"].(map[string]any)["host"] != "old" ||
		spec.CertConfig.DNSEnv["name"] != "old" || spec.Multiplex.Brutal.UpMbps != 1 {
		t.Fatal("renderer was able to mutate original config")
	}
}
