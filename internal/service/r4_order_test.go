package service

import (
	"context"
	"fmt"
	"io"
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

// A real push connection and two independently blocked GETs allow the service
// to consume pushes on either side of the users request without sleeps.
func TestStaticPullReceiptOrdering(t *testing.T) {
	for _, tc := range []struct {
		name, before, during   string
		failUsers, wantEnforce bool
	}{
		{"full", `{"event":"sync.users","data":{"node_id":1,"users":[{"id":3,"uuid":"a"}]}}`, "", false, false},
		{"add", `{"event":"sync.user.delta","data":{"node_id":1,"action":"add","users":[{"id":3,"uuid":"a"}]}}`, "", false, false},
		{"invalid policy", "", "invalid", true, false},
		{"same valid policy", "", "same", true, true},
		{"new valid policy", "", "new", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			s, _, _ := newGateService(t)
			enabled := model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
			enabled.PolicyHash = enabled.CanonicalHash()
			s.applyDeviceLimitPolicy(&enabled)
			s.lastConfig = model.NodeSpecFromPanel(&panel.NodeConfig{NodeID: 1, Protocol: "vless", ServerPort: 8443})
			s.recordAppliedConfig(s.lastConfig, s.lastUsers)
			configStarted, usersStarted := make(chan struct{}), make(chan struct{})
			configRelease, usersRelease := make(chan struct{}), make(chan struct{})
			send := make(chan string)
			wait := func(ch <-chan struct{}) {
				t.Helper()
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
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
					if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"auth.success"}`)); err != nil {
						t.Error(err)
						return
					}
					for {
						select {
						case <-ctx.Done():
							return
						case frame := <-send:
							if err := conn.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
								t.Error(err)
								return
							}
						}
					}
				case "/api/v1/server/UniProxy/config":
					close(configStarted)
					select {
					case <-ctx.Done():
						return
					case <-configRelease:
					}
					io.WriteString(w, `{"protocol":"vless","server_port":8443,"device_limit_policy":{"enforce":false,"trigger_mode":"plan_grace","grace":0,"min_trigger":0,"fixed_threshold":5,"apply_to_unlimited":false,"policy_hash":"9297ab69ac07c617"}}`)
				case "/api/v1/server/UniProxy/user":
					close(usersStarted)
					select {
					case <-ctx.Done():
						return
					case <-usersRelease:
					}
					if tc.failUsers {
						w.WriteHeader(500)
						return
					}
					io.WriteString(w, `{"users":[]}`)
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
				t.Fatalf("bootstrap: %v", err)
			}
			done := make(chan struct{})
			go func() { defer close(done); boot.Push.Run(ctx) }()
			defer func() {
				cancel()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("push did not stop")
				}
			}()
			select {
			case status := <-statuses:
				if !status.Connected {
					t.Fatal("not connected")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			push := func(frame string) controlplane.Event {
				t.Helper()
				select {
				case send <- frame:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				select {
				case event := <-events:
					s.handleWSEvent(ctx, event)
					return event
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return controlplane.Event{}
			}
			s.pullViaAPIAsync(ctx)
			wait(configStarted)
			if tc.before != "" {
				push(tc.before)
				if !slices.ContainsFunc(s.lastUsers, func(u model.UserSpec) bool { return u.ID == 3 }) {
					t.Fatal("A not applied")
				}
			}
			close(configRelease)
			wait(usersStarted)
			if tc.during == "" {
				push(`{"event":"sync.user.delta","data":{"node_id":1,"action":"add","users":[{"id":4,"uuid":"b"}]}}`)
			} else {
				p := enabled
				if tc.during == "new" {
					p.FixedThreshold++
					p.PolicyHash = p.CanonicalHash()
				}
				if tc.during == "invalid" {
					p.PolicyHash = "0000000000000000"
				}
				event := push(fmt.Sprintf(`{"event":"sync.config","data":{"node_id":1,"config":{"protocol":"vless","server_port":8443,"device_limit_policy":{"enforce":true,"trigger_mode":"fixed","grace":0,"min_trigger":0,"fixed_threshold":%d,"apply_to_unlimited":false,"policy_hash":"%s"}}}}`, p.FixedThreshold, p.PolicyHash))
				if event.Config == nil || computeConfigHash(event.Config) != s.lastConfigHash || event.Config.DeviceLimitPolicy.Invalid != (tc.during == "invalid") {
					t.Fatal("bad policy fixture")
				}
			}
			close(usersRelease)
			result := receivePullResult(t, s)
			waitPullIdle(t, s)
			s.source = noopSource{}
			if tc.failUsers && (result.reset == nil || !result.failed) {
				t.Fatal("independent reset missing")
			}
			s.applyPullResult(ctx, result)
			if !tc.failUsers && (result.usersReceived != 1 || len(s.lastUsers) != 1 || s.lastUsers[0].ID != 4) {
				t.Fatal("stale A survived first REST 200 or B lost")
			}
			if p := s.devicePolicy.Load(); p == nil || p.Enforce != tc.wantEnforce || tc.during == "new" && p.FixedThreshold != 4 {
				t.Fatal("wrong effective policy after REST")
			}
		})
	}
}

func TestOverflowHonorsUserRequestReceipt(t *testing.T) {
	s, _, _ := newGateService(t)
	s.noteUserReceipt(nil, true, 1)
	for i := range maxUserEventMarks {
		s.noteUserReceipt([]int{2}, false, uint64(i+2))
	}
	// The evicted full snapshot was older than GET user. Only user 2
	// was touched after that cut, so user 1 must be revoked immediately.
	pulled := []model.UserSpec{}
	merged, conflict := s.mergePulledUsers(pulled, 0, 1)
	if !conflict || len(merged) != 1 || merged[0].ID != 2 {
		t.Fatal("pre-request overflow hid a REST revocation")
	}
	if merged, conflict = s.mergePulledUsers(pulled, 0, 0); merged != nil || !conflict {
		t.Fatal("post-request overflow lost its full snapshot")
	}
}

func TestStaticCoreAndPolicyCommitIndependently(t *testing.T) {
	s, k, _ := newGateService(t)
	s.source = noopSource{}
	ctx := t.Context()
	push := s.lastConfig.Clone()
	push.ServerPort++
	push.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
	invalid := s.lastConfig.Clone()
	invalid.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
	s.applyPullResult(ctx, pullResult{config: invalid, configHash: computeConfigHash(invalid), configReceived: 1})
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: push, Received: 1})
	if s.devicePolicy.Load() == nil || !s.devicePolicy.Load().Enforce || k.reloadCalls != 0 || s.lastConfig.ServerPort == push.ServerPort {
		t.Fatal("invalid REST policy retired a valid queued policy or allowed its stale core")
	}
	// A reset extracted from a failed pull supersedes only policy; the
	// still-pending core must be applied without re-enabling enforcement.
	s.applyPullResult(ctx, pullResult{failed: true, reset: &controlplane.PolicyReset{}, configReceived: 2, configEventSeq: s.configEventSeq.Load()})
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: push, Received: 2})
	if s.devicePolicy.Load() != nil || s.lastConfig.ServerPort != push.ServerPort || k.reloadCalls != 1 {
		t.Fatal("policy-only reset retired an unapplied core or revived enforcement")
	}
}
