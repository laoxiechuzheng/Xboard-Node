package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/gorilla/websocket"
)

// Hold the service loop until the WS client observes EOF. Both state
// changes are already in its buffered queue when the session is retired.
func TestAcceptedWSChangesSurviveEOF(t *testing.T) {
	for _, tc := range []struct {
		name      string
		supersede bool
	}{
		{"consume after EOF", false}, {"newer REST baseline", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			s, k, _ := newGateService(t)
			enabled := model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
			enabled.PolicyHash = enabled.CanonicalHash()
			s.applyDeviceLimitPolicy(&enabled)
			s.lastConfig = model.NodeSpecFromPanel(&panel.NodeConfig{NodeID: 1, Protocol: "vless", ServerPort: 8443})
			s.recordAppliedConfig(s.lastConfig, s.lastUsers)
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws"}}`, r.Host)
				case "/ws":
					conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					for _, frame := range []string{
						`{"event":"auth.success"}`,
						`{"event":"sync.config","data":{"node_id":1,"config":{"protocol":"vless","server_port":8443,"device_limit_policy":{"enforce":false,"trigger_mode":"plan_grace","grace":0,"min_trigger":0,"fixed_threshold":5,"apply_to_unlimited":false,"policy_hash":"9297ab69ac07c617"}}}}`,
						`{"event":"sync.user.delta","data":{"node_id":1,"action":"remove","users":[{"id":1}]}}`,
					} {
						if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
							t.Error(err)
							return
						}
					}
					_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
				case "/api/v1/server/UniProxy/config":
					fmt.Fprintf(w, `{"protocol":"vless","server_port":8443,"device_limit_policy":{"enforce":true,"trigger_mode":"fixed","grace":0,"min_trigger":0,"fixed_threshold":3,"apply_to_unlimited":false,"policy_hash":"%s"}}`, enabled.PolicyHash)
				case "/api/v1/server/UniProxy/user":
					fmt.Fprint(w, `{"users":[{"id":1,"uuid":"one","device_limit":2},{"id":2,"uuid":"two"}]}`)
				default:
					http.NotFound(w, r)
				}
			})
			cp := controlplane.NewPanelControlPlane(config.PanelConfig{URL: base, NodeID: 1}, config.WSConfig{BackoffInitial: 60, BackoffMax: 60}, config.KernelConfig{Type: "xray"})
			s.source = cp
			events := make(chan controlplane.Event, 8)
			statuses := make(chan controlplane.StatusChange, 8)
			boot, err := cp.Initial(ctx, nil, events, statuses)
			if err != nil || boot.Push == nil {
				t.Fatalf("push bootstrap: %v", err)
			}
			done := make(chan struct{})
			go func() { defer close(done); boot.Push.Run(ctx) }()
			for _, connected := range []bool{true, false} {
				select {
				case state := <-statuses:
					if state.Connected != connected || state.NeedsResync {
						t.Fatalf("unexpected status %+v", state)
					}
				case <-ctx.Done():
					t.Fatal("WS session did not close")
				}
			}
			if len(events) != 2 {
				t.Fatalf("unexpected queue length %d", len(events))
			}
			if tc.supersede {
				s.pullViaAPIAsync(ctx)
				result := receivePullResult(t, s)
				waitPullIdle(t, s)
				if result.configReceived != 1 || result.usersReceived != 1 {
					t.Fatal("REST did not record both received streams")
				}
				s.applyPullResult(ctx, result)
			}
			for range 2 {
				evt := <-events
				if evt.IsCurrent == nil || evt.IsCurrent() || evt.Received != 1 {
					t.Fatalf("unexpected event %s (%d)", evt.Type, evt.Received)
				}
				s.handleWSEvent(ctx, evt)
			}
			if tc.supersede {
				if !s.devicePolicy.Load().Enforce || len(s.lastUsers) != 2 || k.removeCalls != 0 {
					t.Fatal("superseded changes replaced the REST baseline")
				}
			} else {
				if p := s.devicePolicy.Load(); p == nil || p.Enforce {
					t.Fatal("queued disable was lost after EOF")
				}
				if len(s.lastUsers) != 1 || s.lastUsers[0].ID != 2 || k.removeCalls != 1 {
					t.Fatal("queued revoke was lost after EOF")
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("WS retry did not stop")
			}
		})
	}
}

// The server handlers are barriers: pushes in /config are newer than the
// config baseline but older than the users baseline. Pushes in /user must
// be replayed before the initial listener is allowed to accept traffic.
func TestMachineInitialUsesPerRequestBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		old, afterConfig, afterUsers bool
	}{
		{"old snapshots superseded", true, false, false},
		{"separate request boundaries", true, true, false},
		{"replay removal", true, true, true},
		{"removal without prior full list", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mb := controlplane.NewNodeMailbox()
			configEvent := func(port int, enforce bool) controlplane.Event {
				return controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{NodeID: 9, Protocol: "vless", ServerPort: port,
					DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: enforce, TriggerMode: "fixed", FixedThreshold: 5}}}
			}
			if tc.old {
				mb.Apply(configEvent(1001, true))
				mb.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 7, UUID: "old"}}})
			}
			mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: "first"})
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprint(w, "{}")
				case "/api/v2/server/config":
					if tc.afterConfig {
						mb.Apply(configEvent(9443, false))
						mb.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 8, UUID: "superseded"}}})
					}
					fmt.Fprint(w, `{"node_id":9,"protocol":"vless","server_port":8443}`)
				case "/api/v2/server/user":
					if tc.afterUsers {
						mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 1}}})
					}
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: "second"})
					fmt.Fprint(w, `{"users":[{"id":1,"uuid":"one"},{"id":2,"uuid":"two"}]}`)
				default:
					http.NotFound(w, r)
				}
			})
			s, k, _ := newGateService(t)
			k.running = false
			client := panel.NewClient(config.PanelConfig{URL: base, MachineID: 2, NodeID: 9})
			s.source = controlplane.NewMachinePanelControlPlane(client, config.KernelConfig{Type: "xray"}, &fakePushClient{}, func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return mb })
			var started []model.UserSpec
			k.onStartUsers = func(users []model.UserSpec) { started = slices.Clone(users) }
			if err := s.initialSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if s.kickReport != nil {
				defer s.kickReport.Stop()
			}
			want := []model.UserSpec{{ID: 1, UUID: "one"}, {ID: 2, UUID: "two"}}
			if tc.afterUsers {
				want = want[1:]
			}
			port := 8443
			if tc.afterConfig {
				port = 9443
			}
			if !slices.Equal(started, want) || !slices.Equal(s.lastUsers, want) || k.startCalls != 1 || k.reloadCalls != 0 || s.lastConfig.ServerPort != port {
				t.Fatalf("stale bootstrap: started=%v current=%v port=%d", started, s.lastUsers, s.lastConfig.ServerPort)
			}
			if policy := s.devicePolicy.Load(); policy != nil && policy.Enforce {
				t.Fatal("stale enabled policy restored")
			}
			if !slices.Equal(k.kicked, []string{"first", "second"}) {
				t.Fatalf("kicks %v", k.kicked)
			}
		})
	}
}
