package controlplane

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/gorilla/websocket"
)

const offPolicy = `{"enforce":false,"trigger_mode":"plan_grace","grace":0,"min_trigger":0,"fixed_threshold":5,"apply_to_unlimited":false,"policy_hash":"9297ab69ac07c617"}`

func enabledPolicy() string {
	p := panel.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
	p.PolicyHash = p.CanonicalHash()
	data, _ := json.Marshal(p)
	return string(data)
}

func brokenCoreConfig(policy string) string {
	body := `{"node_id":1,"protocol":"vless","server_port":443,"cert_config":{"http_port":"bad"}`
	if policy != "" {
		body += `,"device_limit_policy":` + policy
	}
	return body + "}"
}

func sessionServer(t *testing.T, write func(*websocket.Conn, int32)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	server := &http.Server{ReadHeaderTimeout: 3 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var upgrader websocket.Upgrader
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if conn.WriteJSON(map[string]string{"event": "auth.success"}) != nil {
			return
		}
		write(conn, count.Add(1))
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })
	return "ws://" + ln.Addr().String()
}

func writeSync(conn *websocket.Conn, payload string) {
	_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"sync.config","data":{"node_id":1,"config":`+payload+"}}"))
}

func TestWSWeakConversionOnlyDeliversValidatedResets(t *testing.T) {
	url := sessionServer(t, func(conn *websocket.Conn, _ int32) {
		// A sentinel final event makes this a positive ordering assertion even
		// for the wrong-node and malformed frames that must not reach the queue.
		writeSync(conn, `{"node_id":2,"protocol":"vless","cert_config":{"http_port":"bad"}}`)
		writeSync(conn, `{"node_id":1,"cert_config":{"http_port":"bad"}}`)
		writeSync(conn, brokenCoreConfig("null"))
		writeSync(conn, brokenCoreConfig(enabledPolicy()))
		writeSync(conn, brokenCoreConfig(offPolicy))
		writeSync(conn, brokenCoreConfig(""))
		writeSync(conn, `{"protocol":"vless","server_port":9443}`)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p := NewPanelControlPlane(config.PanelConfig{NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "xray"})
	events := make(chan Event, 10)
	statuses := make(chan StatusChange, 10)
	push := p.newPushClient(ctx, nil, events, statuses, url)
	go push.Run(ctx)
	for i := range 3 {
		select {
		case e := <-events:
			if e.IsCurrent == nil || !e.IsCurrent() || e.Type != EventSyncConfig {
				t.Fatalf("bad config session at %d", i)
			}
			switch i {
			case 0:
				if e.Config != nil || e.Reset == nil || e.Reset.Policy == nil || e.Reset.Policy.Enforce || e.Reset.Policy.PolicyHash != "9297ab69ac07c617" {
					t.Fatal("explicit disable lost")
				}
			case 1:
				if e.Config != nil || e.Reset == nil || e.Reset.Policy != nil {
					t.Fatal("rollback lost")
				}
			case 2:
				if e.Config == nil || e.Config.ServerPort != 9443 || e.Reset != nil {
					t.Fatal("unexpected event before sentinel")
				}
			}
		case <-ctx.Done():
			t.Fatalf("missing event %d", i)
		}
	}
}

func TestWSWriterFailureFencesLateTranslation(t *testing.T) {
	url := sessionServer(t, func(conn *websocket.Conn, n int32) {
		policy := offPolicy
		if n == 1 {
			policy = enabledPolicy()
		}
		writeSync(conn, `{"protocol":"vless","server_port":443,"device_limit_policy":`+policy+"}")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	p := NewPanelControlPlane(config.PanelConfig{NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "xray"})
	events := make(chan Event, 4)
	translated := make(chan struct{})
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	finished := make(chan struct{})
	handler := p.wsEventHandler(ctx, events, func() { t.Error("unexpected resync") })
	ws := panel.NewWSClient(url, "", 1, panel.WSClientConfig{BackoffInitial: time.Millisecond, BackoffMax: time.Millisecond}, func(e panel.WSEvent) {
		if e.Config != nil && e.Config.DeviceLimitPolicy != nil && e.Config.DeviceLimitPolicy.Enforce {
			defer close(finished)
			current := e.IsCurrent
			e.IsCurrent = func() bool {
				// Block exactly after translation, before publishing to the service.
				close(translated)
				<-resume
				return current()
			}
		}
		handler(e)
	}, nil, nil)
	done := make(chan struct{})
	go func() { defer close(done); ws.Run(ctx) }()
	select {
	case <-translated:
	case <-ctx.Done():
		t.Fatal("old reader did not reach translation barrier")
	}
	// Invalid RawMessage deterministically fails the writer's WriteJSON while
	// the old reader is still blocked, without relying on TCP reset timing.
	ws.SendRaw("write.failure", json.RawMessage("{"))
	var replacement Event
	select {
	case replacement = <-events:
		if replacement.Config == nil || replacement.Config.DeviceLimitPolicy == nil || replacement.Config.DeviceLimitPolicy.Enforce || !replacement.IsCurrent() {
			t.Fatal("replacement disable missing")
		}
	case <-ctx.Done():
		t.Fatal("writer failure did not reconnect")
	}
	release()
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("old callback stalled")
	}
	if len(events) != 0 {
		t.Fatal("old enable arrived after new disable")
	}
	cancel()
	if replacement.IsCurrent() {
		t.Fatal("canceled client retained snapshot ownership")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("WS client did not stop")
	}
}

func TestQueuedSnapshotsRetainFenceButKicksSurvive(t *testing.T) {
	var live atomic.Bool
	live.Store(true)
	old := panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: 1, Config: &panel.NodeConfig{NodeID: 1, Protocol: "vless", DeviceLimitPolicy: &panel.DeviceLimitPolicy{Enforce: true}}, IsCurrent: live.Load}
	p := NewPanelControlPlane(config.PanelConfig{NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "xray"})
	events := make(chan Event, 1)
	handler := p.wsEventHandler(t.Context(), events, func() { t.Error("unexpected resync") })
	events <- Event{Type: EventSyncUsers}
	checked := make(chan struct{})
	old.IsCurrent = func() bool {
		active := live.Load()
		if active {
			close(checked)
		}
		return active
	}
	go handler(old)
	select {
	case <-checked:
	case <-time.After(2 * time.Second):
		t.Fatal("callback did not complete translation")
	}
	live.Store(false)
	if (<-events).Type != EventSyncUsers {
		t.Fatal("overwrote pending event")
	}
	var stale Event
	select {
	case stale = <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked callback lost its queued snapshot")
	}
	if stale.IsCurrent == nil || stale.IsCurrent() {
		t.Fatal("queued event lost ownership guard")
	}
	mb := NewNodeMailbox()
	mb.MarkReady()
	mb.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless"}})
	mb.Apply(stale)
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 9}}, IsCurrent: live.Load})
	handler(panel.WSEvent{Type: panel.WSEventSyncUserKick, NodeID: 1, UUID: "test-kick", IsCurrent: live.Load})
	select {
	case kick := <-events:
		mb.Apply(kick)
	case <-time.After(2 * time.Second):
		t.Fatal("discarded manual command during reconnect")
	}
	state := mb.DrainIfReady()
	if !state.HasConfig || state.Config.DeviceLimitPolicy != nil || state.HasUsers || len(state.Kicks) != 1 || state.Kicks[0] != "test-kick" {
		t.Fatal("stale snapshot published or kick lost")
	}
}

func TestMachineInitialReplayIsAtomicAndKeepsFreshestState(t *testing.T) {
	for _, reset := range []bool{false, true} {
		m := NewNodeMailbox()
		m.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true}}})
		cfgSeq := m.initialConfigGeneration()
		m.Apply(Event{Type: EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", ServerPort: 9443, DeviceLimitPolicy: &model.DeviceLimitPolicy{Invalid: true}}})
		m.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "one"}}})
		userSeq := m.beginInitialUsers()
		if reset {
			m.Apply(Event{Type: EventSyncConfig, Reset: &PolicyReset{}})
		}
		m.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 3, UUID: "three"}}})
		m.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 3}}})
		b := Bootstrap{Config: &model.NodeSpec{Protocol: "vless", ServerPort: 8443, DeviceLimitPolicy: &model.DeviceLimitPolicy{}}, Users: []model.UserSpec{{ID: 2, UUID: "two"}}}
		cfgChanged, usersChanged, err := m.seedInitial(&b, cfgSeq, userSeq)
		if err != nil || !cfgChanged || !usersChanged || b.Users == nil || len(b.Users) != 0 || b.Config.ServerPort != 9443 {
			t.Fatalf("incorrect initial merge: %+v err=%v", b, err)
		}
		if p := b.Config.DeviceLimitPolicy; (p == nil) != reset || p != nil && p.Enforce {
			t.Fatal("invalid newer policy revived an older enable")
		}
		// A later WS update between bootstrap and MarkReady must not be erased.
		m.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{{ID: 4, UUID: "four"}}})
		m.SeedBaseline(b.Users, b.Config)
		m.MarkReady()
		state := m.DrainIfReady()
		if len(state.Users) != 1 || state.Users[0].ID != 4 || state.HasConfig || state.Reset != nil {
			t.Fatalf("wrong post-bootstrap state: %+v", state)
		}
	}
}

func TestInitialReplayOverflowDoesNotActivateStaleUsers(t *testing.T) {
	m := NewNodeMailbox()
	start := m.beginInitialUsers()
	for range 4097 {
		m.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 1}}})
	}
	b := Bootstrap{Config: &model.NodeSpec{}, Users: []model.UserSpec{{ID: 1, UUID: "one"}}}
	if _, _, err := m.seedInitial(&b, 0, start); err == nil {
		t.Fatal("incomplete replay was accepted as a full snapshot")
	}
}
