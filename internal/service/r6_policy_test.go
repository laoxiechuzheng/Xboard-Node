package service

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// During GET user, a later valid WS core supersedes the REST core, but
// carries a malformed policy. Runtime validation must still check the exact
// original source of the policy before the first kernel Start.
func TestMachineBootstrapChecksRESTEnableSource(t *testing.T) {
	off := &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 2}
	rest := &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 4, Enforce: true}
	rest.PolicyHash = rest.CanonicalHash()
	later := &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 6}
	for _, tc := range []struct {
		name                                  string
		validREST, reset, wsEnable, wsDisable bool
		want                                  *model.DeviceLimitPolicy
	}{
		{"invalid REST keeps disable", false, false, false, false, off},
		{"invalid REST keeps reset", false, true, false, false, nil},
		{"valid REST wins", true, false, false, false, rest},
		{"newer invalid enable falls back to checked REST", true, false, true, false, rest},
		{"two bad enables keep disable", false, false, true, false, off},
		{"newer disable wins", true, false, false, true, later},
		{"newer disable survives invalid enable", true, false, true, true, later},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, k, _ := newGateService(t)
			k.running = false
			mb := controlplane.NewNodeMailbox()
			prior := controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", ServerPort: 7443, DeviceLimitPolicy: off}}
			if tc.reset {
				prior.Config = nil
				prior.Reset = &controlplane.PolicyReset{}
			}
			mb.Apply(prior)
			source := realityValidationSpec()
			source.NodeID = 9
			source.DeviceLimitPolicy = rest
			if !tc.validREST {
				delete(source.TLSSettings, "private_key")
			}
			kcfg := config.KernelConfig{Type: "xray"}
			push, err := controlplane.TranslateWSEvent(panel.WSEvent{
				Type: panel.WSEventSyncConfig, NodeID: 9,
				Config: &panel.NodeConfig{NodeID: 9, Protocol: "vless", ServerPort: 9443, ListenIP: "127.0.0.1", DeviceLimitPolicy: &panel.DeviceLimitPolicy{Invalid: true}},
			}, kcfg)
			if err != nil {
				t.Fatal(err)
			}
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					io.WriteString(w, "{}")
				case "/api/v2/server/config":
					json.NewEncoder(w).Encode(source.ToPanel())
				case "/api/v2/server/user":
					if tc.wsDisable {
						mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", DeviceLimitPolicy: later}})
					}
					if tc.wsEnable {
						bad := source.Clone()
						delete(bad.TLSSettings, "private_key")
						bad.DeviceLimitPolicy.FixedThreshold = 9
						bad.DeviceLimitPolicy.PolicyHash = bad.DeviceLimitPolicy.CanonicalHash()
						mb.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: bad})
					}
					mb.Apply(push)
					io.WriteString(w, `{"users":[{"id":1,"uuid":"one"}]}`)
				default:
					http.NotFound(w, r)
				}
			})
			client := panel.NewClient(config.PanelConfig{URL: base, MachineID: 2, NodeID: 9})
			s.source = controlplane.NewMachinePanelControlPlane(client, kcfg, &fakePushClient{}, func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return mb })
			k.onStartUsers = func([]model.UserSpec) {
				if !samePolicy(s.devicePolicy.Load(), tc.want) {
					t.Error("wrong policy at first admission")
				}
			}
			if err := s.initialSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !samePolicy(s.devicePolicy.Load(), tc.want) || !samePolicy(s.lastConfig.DeviceLimitPolicy, tc.want) || s.lastConfig.ServerPort != 9443 || s.lastConfig.TLS != 0 || k.startCalls != 1 || k.reloadCalls != 0 {
				t.Fatal("merged config did not respect policy provenance")
			}
		})
	}
}
