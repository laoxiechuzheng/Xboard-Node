package controlplane

import (
	"context"
	"errors"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestMailboxSnapshotShapeAndKickQueue(t *testing.T) {
	mb := NewNodeMailbox()
	spec := model.NodeSpecFromPanel(&panel.NodeConfig{Protocol: "vless", DeviceLimitPolicy: &panel.DeviceLimitPolicy{FixedThreshold: 5}})
	mb.Apply(Event{Type: EventSyncConfig, Config: spec})
	for _, uuid := range []string{"a", "b", "a"} {
		kick, err := TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncUserKick, UUID: uuid, UserID: 1}, config.KernelConfig{})
		if err != nil || kick.KickUserID != 1 {
			t.Fatalf("kick translation %v: %v", kick, err)
		}
		mb.Apply(kick)
		mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{}})
	}
	if state := mb.DrainIfReady(); len(state.Kicks) != 0 {
		t.Fatal("drained before ready")
	}
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !reflect.DeepEqual(spec, state.Config) || state.Config.DeviceLimitPolicy == spec.DeviceLimitPolicy || state.Users == nil {
		t.Fatalf("clone changed shape or aliased policy: %+v", state)
	}
	if !slices.Equal(state.Kicks, []string{"a", "b"}) || len(mb.DrainIfReady().Kicks) != 0 {
		t.Fatalf("unexpected kicks: %v", state.Kicks)
	}
}

func TestMailboxDeltaOverflowPreservesRevocations(t *testing.T) {
	mb := NewNodeMailbox()
	u := model.UserSpec{ID: 7, UUID: "old"}
	mb.SeedBaseline([]model.UserSpec{u}, nil)
	for i := 0; i < 4097; i++ {
		mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{u}})
	}
	if len(mb.pendingDeltas) != 0 || !mb.ReplaceBaseline([]model.UserSpec{u}, 0) {
		t.Fatal("overflow retained log or admitted stale pull")
	}
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.NeedsReconcile || !state.HasUsers || state.Users == nil || len(state.Users) != 0 {
		t.Fatalf("lost clear: %+v", state)
	}
}

func TestConfigDecodeFailureStillPollsUsers(t *testing.T) {
	for name, machine := range etagTestModes() {
		t.Run(name, func(t *testing.T) {
			p := &etagPanel{configBody: "{}"}
			src := newETagTestSource(t, machine, p)
			snap, err := src.Poll(t.Context())
			if err != nil || snap.Config != nil || snap.ConfigErr == nil || len(snap.Users) != 1 {
				t.Fatalf("snapshot %+v, err %v", snap, err)
			}
			p.set(func() { p.configBody = validETagTestConfig })
			snap, err = src.Poll(t.Context())
			if inm, _ := p.lastINM(); err != nil || inm != "" || snap.Config == nil {
				t.Fatalf("bad ETag %q or recovery %+v: %v", inm, snap, err)
			}
		})
	}
}

func TestKickWaitsForQueueSpaceAndReleasesOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events := make(chan Event, 1)
	events <- Event{Type: EventSyncUsers}
	kick := Event{Type: EventSyncUserKick, KickUUID: "one"}
	done := make(chan struct{})
	go func() { deliverOrdered(ctx, events, kick); close(done) }()
	if (<-events).Type != EventSyncUsers {
		t.Fatal("kick overwrote pending users")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("kick did not enqueue")
	}
	cancel()
	deliverOrdered(ctx, events, Event{Type: EventSyncUserKick, KickUUID: "two"})
	if (<-events).KickUUID != "one" {
		t.Fatal("lost queued kick")
	}
}

func TestIndependentPolicyResetOnPollFailure(t *testing.T) {
	const off = `{"protocol":"vless","device_limit_policy":{"enforce":false,"trigger_mode":"plan_grace","grace":0,"min_trigger":0,"fixed_threshold":5,"apply_to_unlimited":false,"policy_hash":"9297ab69ac07c617"}}`
	for _, tc := range []struct {
		name, body            string
		configCode, usersCode int
		users                 string
		wantReset, rollback   bool
	}{
		{"rollback", validETagTestConfig, 200, 500, "", true, true},
		{"bad port rollback", brokenCoreConfig(""), 200, 200, "{\"users\":[]}", true, true},
		{"bad port explicit off", brokenCoreConfig(offPolicy), 200, 200, "{\"users\":[]}", true, false},
		{"bad port and failed users", brokenCoreConfig(offPolicy), 200, 500, "", true, false},
		{"bad port bad policy", brokenCoreConfig("null"), 200, 500, "", false, false},
		{"bad port enabled", brokenCoreConfig(enabledPolicy()), 200, 500, "", false, false},
		{"bad port wrong node", strings.Replace(brokenCoreConfig(""), "node_id\":1", "node_id\":2", 1), 200, 500, "", false, false},
		{"explicit off", off, 200, 500, "", true, false},
		{"users null", off, 200, 200, `{"users":null}`, true, false},
		{"route", strings.Replace(off, "vless", `vless","network":"xhttp`, 1), 200, 200, `{"users":[]}`, true, false},
		{"not modified", "", 304, 500, "", false, false},
		{"empty", "", 200, 500, "", false, false},
		{"bad json", "{", 200, 500, "", false, false},
		{"wrong node", `{"node_id":4,"protocol":"vless"}`, 200, 500, "", false, false},
		{"bad policy", `{"protocol":"vless","device_limit_policy":null}`, 200, 500, "", false, false},
		{"incomplete", `{}`, 200, 500, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/config") {
					w.Header().Set("ETag", "candidate")
					w.WriteHeader(tc.configCode)
					_, _ = w.Write([]byte(tc.body))
					return
				}
				w.WriteHeader(tc.usersCode)
				_, _ = w.Write([]byte(tc.users))
			})}
			go srv.Serve(ln)
			defer srv.Close()
			src := NewPanelControlPlane(config.PanelConfig{URL: "http://" + ln.Addr().String(), NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
			snap, err := src.Poll(t.Context())
			if err == nil && snap.ConfigErr == nil {
				t.Fatalf("bad batch accepted: %+v", snap)
			}
			if snap.Config != nil || (snap.Reset != nil) != tc.wantReset {
				t.Fatalf("unexpected reset: %+v", snap)
			}
			if snap.Reset != nil && (snap.Reset.Policy == nil) != tc.rollback {
				t.Fatalf("incorrect reset %+v", snap.Reset)
			}
		})
	}
}

func TestRejectedWSConfigKeepsOnlyReset(t *testing.T) {
	cfg := &panel.NodeConfig{NodeID: 7, Protocol: "vless", Network: "xhttp"}
	for _, tc := range []struct {
		name   string
		policy *panel.DeviceLimitPolicy
		node   int
		want   bool
	}{
		{"off", &panel.DeviceLimitPolicy{}, 7, true},
		{"rollback", nil, 7, true},
		{"enabled", &panel.DeviceLimitPolicy{Enforce: true}, 7, false},
		{"invalid", &panel.DeviceLimitPolicy{Invalid: true}, 7, false},
		{"mismatch", nil, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.DeviceLimitPolicy = tc.policy
			evt, err := TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: tc.node, Config: cfg}, config.KernelConfig{Type: "singbox"})
			if err == nil || evt.Config != nil || (evt.Reset != nil) != tc.want {
				t.Fatalf("bad result: %+v, %v", evt, err)
			}
		})
	}
}

func TestMailboxPreservesNewestPolicyOnFailedBatch(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()
	enabled := Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true}}}
	reset := Event{Type: EventSyncConfig, Reset: &PolicyReset{}}
	mb.Apply(enabled)
	mb.Apply(reset)
	state := mb.DrainIfReady()
	if !state.HasConfig || !state.NeedsReconcile || state.Reset == nil || state.Config.DeviceLimitPolicy != nil {
		t.Fatalf("older config resurrected policy %+v", state)
	}
	mb.Apply(reset)
	mb.Apply(enabled)
	state = mb.DrainIfReady()
	if state.Reset != nil || !state.Config.DeviceLimitPolicy.Enforce {
		t.Fatalf("newer config superseded by stale reset %+v", state)
	}
	mb.Apply(reset)
	mb.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", DeviceLimitPolicy: &model.DeviceLimitPolicy{Invalid: true}}})
	state = mb.DrainIfReady()
	if state.Reset == nil || state.Config.DeviceLimitPolicy != nil {
		t.Fatalf("malformed policy superseded reset %+v", state)
	}
}

func TestUserTimeoutKeepsDecodedRollback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/config") {
			_, _ = w.Write([]byte(validETagTestConfig))
			return
		}
		<-r.Context().Done()
	})}
	go srv.Serve(ln)
	defer srv.Close()
	src := NewPanelControlPlane(config.PanelConfig{URL: "http://" + ln.Addr().String(), NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	snap, err := src.Poll(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || snap.Reset == nil || snap.Reset.Policy != nil || snap.Config != nil || snap.Users != nil {
		t.Fatalf("bad timeout result: %+v %v", snap, err)
	}
}
