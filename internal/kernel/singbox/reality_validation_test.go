package singbox

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
)

func TestSingBoxRealityShortIDValidation(t *testing.T) {
	const oversized = "0123456789abcdef01"
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, tc := range []struct {
		name, field string
		value       any
		want        string
	}{
		{"too-long", "short_id", oversized, "short_id[0]"},
		{"case-alias", "SHORT_ID", oversized, "short_id[0]"},
		{"array-too-long", "short_id", []string{"", oversized}, "short_id[1]"},
		{"array-bad-hex", "short_id", []any{"ab", "not-hex!"}, "short_id[1]"},
		{"odd", "short_id", "abc", "short_id[0]"},
		{"numeric", "short_id", []any{"ab", 12}, "short_id[1]"},
		{"null-array-entry", "short_id", []any{"ab", nil}, "short_id[1]"},
		{"boolean-port", "server_port", true, "server_port"},
		{"empty-port", "server_port", "", "server_port"},
		{"zero", "server_port", 0, "server_port"},
		{"negative", "server_port", -1, "server_port"},
		{"overflow", "server_port", 65536, "server_port"},
		{"float", "server_port", 443.5, "server_port"},
		{"string", "server_port", "65536", "server_port"},
		{"malformed", "server_port", "secret-port", "server_port"},
		{"embedded", "dest", "cover.test:65536", "server_port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := M{"private_key": key, "short_id": "1234", "server_name": "cover.test"}
			settings[tc.field] = tc.value
			for _, spec := range []*model.NodeSpec{
				model.NodeSpecFromPanel(&panel.NodeConfig{NodeID: 9, Protocol: "vless", TLS: 2, ListenIP: "127.0.0.1", ServerPort: 443, TLSSettings: settings}),
				model.NodeSpecFromStandalone(&config.Config{Standalone: &config.StandaloneConfig{Node: config.StandaloneNodeConfig{Protocol: "trojan", TLS: 2, ListenIP: "127.0.0.1", ServerPort: 443, TLSSettings: settings}}}),
			} {
				s := New(config.KernelConfig{Type: "singbox"})
				before, _ := json.Marshal(spec)
				check := func(err error) {
					t.Helper()
					if err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("expected safe %s error; got %v", tc.want, err)
					}
					for _, secret := range []string{key, oversized, "not-hex!", "secret-port", "65536", "443.5"} {
						if strings.Contains(err.Error(), secret) {
							t.Fatal("unsafe validation error")
						}
					}
				}
				_, err := s.renderConfig(spec, kernel.TLSCert{})
				check(err)
				_, err = s.inboundOptions(include.Context(t.Context()), spec, testUsers, kernel.TLSCert{})
				check(err)
				after, _ := json.Marshal(spec)
				if !bytes.Equal(before, after) {
					t.Fatal("changed candidate input")
				}
			}
		})
	}
}

func TestSingBoxRealityShortIDValidBoundaries(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, tc := range []struct {
		ids, port any
		want      int
	}{
		{"", nil, 443},
		{"0123456789ABCDEF", float64(65535), 65535},
		{[]any{"", "AB", "0123456789abcdef"}, "1", 1},
		{[]string{"12", ""}, 8443, 8443},
	} {
		settings := M{"private_key": key, "short_id": tc.ids, "server_name": "cover.test"}
		if tc.port != nil {
			settings["server_port"] = tc.port
		}
		spec := &model.NodeSpec{NodeID: 7, Protocol: "vless", TLS: 2, ListenIP: "127.0.0.1", ServerPort: 443, TLSSettings: settings}
		s := New(config.KernelConfig{Type: "singbox"})
		if _, err := s.renderConfig(spec, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.inboundOptions(include.Context(t.Context()), spec, testUsers, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		tls := buildInbound(spec, testUsers, kernel.TLSCert{})["tls"].(M)
		reality := tls["reality"].(M)
		if got := reality["handshake"].(M)["server_port"]; got != tc.want {
			t.Fatalf("handshake port=%v want %d", got, tc.want)
		}
		if tc.ids == "" && reality["short_id"].([]string)[0] != "" {
			t.Fatal("explicit empty ID lost")
		}
	}
}

func TestSingBoxRealityShortIDReloadKeepsListener(t *testing.T) {
	s, port, user := startAnyTLSTestUser(t)
	echo := newAnyTLSEchoServer(t)
	old := anyTLSInbound(t, s)
	candidate := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port, NodeID: 9, TLS: 2,
		TLSSettings: M{"server_name": "cover.test", "private_key": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "short_id": "0123456789abcdef01"}}
	for _, apply := range []func(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error{s.Reload, s.Start} {
		err := apply(candidate, []model.UserSpec{user}, kernel.TLSCert{})
		if err == nil || !strings.Contains(err.Error(), "short_id[0]") || anyTLSInbound(t, s) != old {
			t.Fatalf("invalid replacement failed to preserve the original listener: %v", err)
		}
		c := newAnyTLSRemovalClient(t, port, user.UUID).open(t, echo)
		if err := anyTLSEcho(c, "still-serving"); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func TestSingBoxRealityPHPNullableDefaults(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	kcfg := config.KernelConfig{Type: "singbox"}
	for _, proto := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			name     string
			port, id any
			wantPort uint16
		}{
			{"both-null", nil, nil, 443},
			{"null-port", nil, "abcd", 443},
			{"null-id", 8443, nil, 8443},
			{"empty-id", nil, "", 443},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				// PHP fills unconfigured inner keys with JSON null. The
				// outer server_port remains the listener's port.
				data, err := json.Marshal(M{
					"node_id": 7, "protocol": proto, "tls": 2, "listen_ip": "127.0.0.1", "server_port": 10443,
					"tls_settings": M{"private_key": key, "server_name": "cover.test", "server_port": tc.port, "short_id": tc.id},
				})
				if err != nil {
					t.Fatal(err)
				}
				var cfg panel.NodeConfig
				if err := json.Unmarshal(data, &cfg); err != nil {
					t.Fatal(err)
				}
				spec, err := model.NodeSpecFromPanelValidated(&cfg, kcfg)
				if err != nil {
					t.Fatal(err)
				}
				// Check both the normalized model and the raw PHP map. Either
				// layer may omit a null key, so exercising only the former
				// could hide a regression in the kernel's own input check.
				raw := *spec
				raw.TLSSettings = cfg.TLSSettings
				for _, spec := range []*model.NodeSpec{spec, &raw} {
					before, _ := json.Marshal(spec)
					s := New(kcfg)
					if _, err = s.renderConfig(spec, kernel.TLSCert{}); err != nil {
						t.Fatal(err)
					}
					inbound, err := s.inboundOptions(include.Context(t.Context()), spec, testUsers, kernel.TLSCert{})
					if err != nil {
						t.Fatal(err)
					}
					tls := inbound.Options.(option.InboundTLSOptionsWrapper).TakeInboundTLSOptions()
					if tls == nil || tls.Reality == nil || !tls.Reality.Enabled {
						t.Fatal("missing REALITY options")
					}
					r := tls.Reality
					if spec.ServerPort != 10443 || r.Handshake.ServerPort != tc.wantPort {
						t.Fatalf("listen=%d handshake=%d", spec.ServerPort, r.Handshake.ServerPort)
					}
					if tc.id == nil {
						if len(r.ShortID) != 0 {
							t.Fatal("null short ID must be omitted")
						}
					} else if len(r.ShortID) != 1 || r.ShortID[0] != tc.id {
						t.Fatal("explicit short ID not preserved")
					}
					after, _ := json.Marshal(spec)
					if !bytes.Equal(before, after) {
						t.Fatal("mutated candidate")
					}
				}
			})
		}
	}
}
