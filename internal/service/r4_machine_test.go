package service

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// The service loop may be busy until both the poll result and the mailbox
// are readable. Exercise both select orders without relying on scheduler luck.
func TestMachinePollUsesRequestReceipts(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		usersFail, fresh, drainFirst bool
	}{
		{"REST before stale dirty config", false, false, false},
		{"REST policy only", true, false, false},
		{"preserve newer mailbox updates", false, true, false},
		{"drain across user boundary", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			mb := controlplane.NewNodeMailbox()
			var cfgCalls, userCalls atomic.Int32
			configEvent := func(port int) controlplane.Event {
				return controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{NodeID: 9, Protocol: "vless", ServerPort: port, DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}}}
			}
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprint(w, "{}")
				case "/api/v2/server/config":
					if cfgCalls.Add(1) == 2 {
						// Received after the config GET but before the users GET.
						mb.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 7, UUID: "stale"}}})
					}
					fmt.Fprint(w, `{"node_id":9,"protocol":"vless","server_port":8443}`)
				case "/api/v2/server/user":
					if userCalls.Add(1) == 2 {
						if tc.usersFail {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						if tc.fresh {
							mb.Apply(configEvent(8444))
							mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 1}}})
						}
					}
					fmt.Fprint(w, `{"users":[{"id":1,"uuid":"one"},{"id":2,"uuid":"two"}]}`)
				default:
					http.NotFound(w, r)
				}
			})
			s, k, _ := newGateService(t)
			k.running = false
			cp := controlplane.NewMachinePanelControlPlane(panel.NewClient(config.PanelConfig{URL: base, MachineID: 2, NodeID: 9}), config.KernelConfig{Type: "xray"}, &fakePushClient{}, func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return mb })
			s.source = cp
			if err := s.initialSetup(ctx); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if s.kickReport != nil {
					s.kickReport.Stop()
				}
			}()
			mb.Apply(configEvent(9443))
			mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: "first"})
			s.pullViaAPIAsync(ctx)
			result := receivePullResult(t, s)
			waitPullIdle(t, s)
			if result.configReceived != 1 || result.usersReceived != 1 || result.failed != tc.usersFail {
				t.Fatalf("incorrect request boundaries: config %d users %d failed=%t", result.configReceived, result.usersReceived, result.failed)
			}
			if tc.drainFirst {
				s.drainMachineMailbox(ctx)
			}
			s.applyPullResult(ctx, result)
			s.drainMachineMailbox(ctx)
			if !slices.Equal(k.kicked, []string{"first"}) {
				t.Fatalf("lost or repeated kick: %v", k.kicked)
			}
			port := 8443
			want := []model.UserSpec{{ID: 1, UUID: "one"}, {ID: 2, UUID: "two"}}
			if tc.usersFail {
				// Only the independent rollback was accepted, so the core and users
				// must still be delivered.
				port = 9443
				want = []model.UserSpec{{ID: 7, UUID: "stale"}}
			} else if tc.fresh {
				port = 8444
				want = want[1:]
			}
			if p := s.devicePolicy.Load(); (p != nil && p.Enforce) != tc.fresh || s.lastConfig.ServerPort != port || !slices.Equal(s.lastUsers, want) {
				t.Fatalf("wrong merged state: policy=%+v port=%d users=%v", p, s.lastConfig.ServerPort, s.lastUsers)
			}
		})
	}
}
