package service

import (
	"io"
	"net/http"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func r5Enable(s *Service, valid bool) *model.NodeSpec {
	n := s.lastConfig.Clone()
	n.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 4}
	if !valid {
		n.TLS = 2
		n.TLSSettings = map[string]any{"server_name": "example.test", "short_id": "abcd"}
	}
	return n
}

func TestMachineEnableRetainsValidatedDisable(t *testing.T) {
	for _, kind := range []string{"disable", "rollback", "reset"} {
		for _, mode := range []string{"batch", "split", "core retired", "delayed translation", "later unrelated core", "valid enable", "new REST policy"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				s, k, _ := newGateService(t)
				s.source = noopSource{}
				ctx := t.Context()
				mb := controlplane.NewNodeMailbox()
				s.machineMailbox = mb
				mb.MarkReady()
				s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 2})
				var off *model.DeviceLimitPolicy
				first := controlplane.Event{Type: controlplane.EventSyncConfig, Config: s.lastConfig.Clone()}
				switch kind {
				case "reset":
					first.Config = nil
					first.Reset = &controlplane.PolicyReset{}
				case "disable":
					off = &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 3}
					first.Config.DeviceLimitPolicy = off
				}
				mb.Apply(first)
				if mode == "split" {
					s.drainMachineMailbox(ctx)
				}
				enable := controlplane.Event{Type: controlplane.EventSyncConfig, Config: r5Enable(s, mode == "valid enable"), Received: mb.Reserve(controlplane.EventSyncConfig)}
				if mode != "delayed translation" {
					mb.Apply(enable)
				}
				switch mode {
				case "core retired", "delayed translation":
					invalid := s.lastConfig.Clone()
					invalid.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
					s.applyPullResult(ctx, pullResult{config: invalid, configReceived: 2, configHash: computeConfigHash(invalid)})
					if mode == "delayed translation" {
						mb.Apply(enable)
					}
				case "later unrelated core":
					next := s.lastConfig.Clone()
					next.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
				case "new REST policy":
					fresh := r5Enable(s, true)
					fresh.DeviceLimitPolicy.FixedThreshold = 6
					s.applyPullResult(ctx, pullResult{config: fresh, configReceived: 1, configHash: computeConfigHash(fresh)})
				}
				s.drainMachineMailbox(ctx)
				got := s.devicePolicy.Load()
				switch mode {
				case "valid enable":
					if got == nil || !got.Enforce || got.FixedThreshold != 4 {
						t.Fatal("valid enable rejected")
					}
				case "new REST policy":
					if got == nil || !got.Enforce || got.FixedThreshold != 6 {
						t.Fatal("retired disable replayed")
					}
				default:
					if !samePolicy(got, off) || s.wsPolicyApplied != 1 {
						t.Fatal("rejected enable replaced a valid disable")
					}
				}
				if k.startCalls+k.reloadCalls+k.stops != 0 || !k.IsRunning() {
					t.Fatal("policy changed the listener")
				}
			})
		}
	}
}

func TestStaticEnableChecksItsOwnCore(t *testing.T) {
	for _, order := range []string{"REST first", "WS first"} {
		for _, valid := range []bool{false, true} {
			t.Run(order+map[bool]string{false: " invalid", true: " valid"}[valid], func(t *testing.T) {
				s, k, _ := newGateService(t)
				s.source = noopSource{}
				ctx := t.Context()
				off := &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 3}
				s.applyDeviceLimitPolicy(off)
				n := s.lastConfig.Clone()
				n.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
				rest := func() {
					s.applyPullResult(ctx, pullResult{config: n, configHash: computeConfigHash(n), configReceived: 1})
				}
				ws := func() {
					s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Received: 1, Config: r5Enable(s, valid)})
				}
				if order == "REST first" {
					rest()
					ws()
				} else {
					ws()
					rest()
				}
				if p := s.devicePolicy.Load(); p == nil || p.Enforce != valid || !valid && (!samePolicy(p, off) || s.wsPolicyApplied != 0) {
					t.Fatal("policy depended on order of consumption")
				}
				if k.startCalls+k.reloadCalls+k.stops != 0 || !k.IsRunning() {
					t.Fatal("policy changed the listener")
				}
			})
		}
	}
}

// Initial may fold the bad enable into an unrelated later core before the
// first listener is built. Validate its own source even in that case.
func TestMachineBootstrapChecksEnableSource(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "rejected", true: "accepted"}[valid], func(t *testing.T) {
			s, k, _ := newGateService(t)
			k.running = false
			mb := controlplane.NewNodeMailbox()
			enable := r5Enable(s, valid)
			latest := s.lastConfig.Clone()
			latest.ServerPort = 9443
			latest.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					io.WriteString(w, "{}")
				case "/api/v2/server/config":
					io.WriteString(w, `{"node_id":9,"protocol":"vless","server_port":8443}`)
				case "/api/v2/server/user":
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", DeviceLimitPolicy: &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 3}}})
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: enable})
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: latest})
					io.WriteString(w, `{"users":[{"id":1,"uuid":"one"}]}`)
				default:
					http.NotFound(w, r)
				}
			})
			client := panel.NewClient(config.PanelConfig{URL: base, MachineID: 2, NodeID: 9})
			s.source = controlplane.NewMachinePanelControlPlane(client, config.KernelConfig{Type: "xray"}, &fakePushClient{}, func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return mb })
			if err := s.initialSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if p := s.devicePolicy.Load(); p == nil || p.Enforce != valid || !valid && p.FixedThreshold != 3 || s.lastConfig.ServerPort != 9443 || k.startCalls != 1 {
				t.Fatal("bootstrap lost source or fallback")
			}
		})
	}
}
