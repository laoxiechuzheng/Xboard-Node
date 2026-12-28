package service

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
)

func realityValidationSpec() *model.NodeSpec {
	return &model.NodeSpec{Protocol: "vless", ServerPort: 8443, ListenIP: "127.0.0.1", TLS: 2,
		TLSSettings: map[string]any{
			"private_key": base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32))),
			"server_name": "test.invalid",
			"short_id":    "0123456789abcdef",
		}}
}

func TestManagedRealityShortIDBounds(t *testing.T) {
	for _, protocol := range []string{"vless", "trojan"} {
		for _, c := range []struct {
			name  string
			ids   any
			valid bool
		}{
			{"empty", "", true}, {"empty-list", []any{}, true}, {"hex-string", "0011AACCeE", true},
			{"maximum", []string{"", "0123456789abcdef"}, true},
			{"oversize", "0123456789abcdefff", false}, {"odd", "01234", false}, {"non-hex", "abZZ", false},
			{"oversize-array", []any{"ff", "0123456789abcdefff"}, false},
			{"non-string", []any{"ff", 42}, false}, {"null", nil, false},
		} {
			t.Run(protocol+"/"+c.name, func(t *testing.T) {
				spec := realityValidationSpec()
				spec.Protocol = protocol
				spec.TLSSettings["short_id"] = c.ids
				err := validateStaticNode(spec, "singbox", []string{protocol}, false)
				if (err == nil) != c.valid {
					t.Fatalf("valid=%v err=%v", c.valid, err)
				}
				if err != nil && (!strings.Contains(err.Error(), "short_id[") || strings.Contains(err.Error(), "0123456789abcdefff") || strings.Contains(err.Error(), "abZZ")) {
					t.Fatal("error leaked value or omitted field index")
				}
			})
		}
	}
	spec := realityValidationSpec()
	spec.TLSSettings["SHORT_ID"] = "0123456789abcdefff"
	if err := validateStaticNode(spec, "singbox", []string{"vless"}, false); err == nil {
		t.Fatal("case variant bypassed the width check")
	}
	delete(spec.TLSSettings, "SHORT_ID")
	delete(spec.TLSSettings, "short_id")
	if err := validateStaticNode(spec, "singbox", []string{"vless"}, false); err != nil {
		t.Fatalf("legacy omitted ID: %v", err)
	}
}

func TestManagedRealityBadIDPreservesListener(t *testing.T) {
	for _, source := range []string{"REST", "WS", "machine"} {
		t.Run(source, func(t *testing.T) {
			s, k, _ := newGateService(t)
			s.cfg.Kernel.Type = "singbox"
			current, hash := s.appliedState.Config, s.lastConfigHash
			candidate := realityValidationSpec()
			candidate.TLSSettings["short_id"] = []any{"aa", "0123456789abcdefff"}
			ctx := t.Context()
			e := controlplane.Event{Type: controlplane.EventSyncConfig, Config: candidate}
			switch source {
			case "REST":
				s.applyPullResult(ctx, pullResult{config: candidate, configHash: computeConfigHash(candidate)})
			case "WS":
				s.handleWSEvent(ctx, e)
			case "machine":
				s.machineMailbox = controlplane.NewNodeMailbox()
				s.machineMailbox.MarkReady()
				s.machineMailbox.Apply(e)
				s.drainMachineMailbox(ctx)
			}
			if k.startCalls+k.reloadCalls+k.stops != 0 || !k.running || s.appliedState.Config != current || s.lastConfig != current || s.lastConfigHash != hash {
				t.Fatal("invalid managed short ID reached kernel or replaced running state")
			}
		})
	}
}

func TestStandaloneRealityTargetAndPort(t *testing.T) {
	for _, tc := range []struct {
		core, key string
		value     any
		ok        bool
	}{
		{"singbox", "server_port", 1, true}, {"singbox", "server_port", "65535", true},
		{"singbox", "server_port", 0, false}, {"singbox", "server_port", 65536, false},
		{"singbox", "SERVER_PORT", -1, false}, {"singbox", "server_port", 42.1, false},
		{"singbox", "dest", "test.invalid:65536", false},
		{"singbox", "short_id", "", true}, {"singbox", "short_id", nil, false}, {"singbox", "server_port", nil, false},
		{"xray", "server_name", "example.test:443", false}, {"xray", "server_name", "example.test", true},
		{"xray", "dest", "test.invalid", false}, {"xray", "dest", ":443", false},
		{"xray", "dest", "test.invalid:0", false}, {"xray", "dest", "test.invalid:65536", false},
		{"xray", "dest", "test.invalid:443", true}, {"xray", "dest", "[::1]:443", true},
	} {
		spec := realityValidationSpec()
		spec.TLSSettings[tc.key] = tc.value
		if err := ValidateStandaloneRuntime(spec, tc.core); (err == nil) != tc.ok {
			t.Fatalf("core=%s key=%s value=%v err=%v", tc.core, tc.key, tc.value, err)
		}
	}
}

func TestStandaloneAuthenticationKeys(t *testing.T) {
	a := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	alias := model.UserSpec{ID: 2, UUID: "11111111-1111-4999-8111-111111111111"}
	bad := model.UserSpec{ID: 3, UUID: "j1111111-1111-4111-8111-111111111111"}
	cfg := config.KernelConfig{Type: "xray"}
	spec := realityValidationSpec()
	if err := ValidateStandaloneCandidate(spec, cfg, []model.UserSpec{bad}); err == nil || strings.Contains(err.Error(), bad.UUID) {
		t.Fatal("all-invalid users accepted or leaked")
	}
	if err := ValidateStandaloneCandidate(spec, cfg, []model.UserSpec{bad, a, alias}); err != nil {
		t.Fatalf("cold VLESS subset rejected: %v", err)
	}
	if limitCredentialKey(spec, a) != limitCredentialKey(spec, alias) {
		t.Fatal("VLESS auth aliases differ")
	}
	spec.Protocol = "vmess"
	if limitCredentialKey(spec, a) == limitCredentialKey(spec, alias) {
		t.Fatal("VMess route bytes discarded")
	}
	if err := ValidateStandaloneCandidate(spec, cfg, []model.UserSpec{a, bad}); err == nil {
		t.Fatal("VMess partial list accepted")
	}
	cfg.Type = "singbox"
	spec = &model.NodeSpec{Protocol: "tuic"}
	if err := ValidateStandaloneCandidate(spec, cfg, []model.UserSpec{bad}); err == nil || strings.Contains(err.Error(), bad.UUID) {
		t.Fatal("invalid TUIC user accepted or leaked")
	}
}
