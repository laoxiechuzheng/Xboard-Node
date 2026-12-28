package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/gorilla/websocket"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func responseClient(status int, body string) *Client {
	c := NewClient(config.PanelConfig{URL: "https://example.invalid", Token: "do-not-log", NodeID: 19})
	c.httpClient.Transport = testTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Etag": {`"etag"`}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return c
}

func TestStrictPolicyAcrossRESTAndWS(t *testing.T) {
	const valid = `{"enforce":true,"trigger_mode":"fixed","grace":1,"min_trigger":2,"fixed_threshold":8,"apply_to_unlimited":false,"policy_hash":"672c182d3158ae31"}`
	for _, tc := range []struct{ name, policy string }{
		{"legacy", ""}, {"valid", valid}, {"null", "null"}, {"string", `"true"`},
		{"empty", "{}"}, {"weak bool", strings.Replace(valid, "true", `"true"`, 1)},
		{"weak int", strings.Replace(valid, `:8,`, `:"8",`, 1)},
		{"weak unlimited", strings.Replace(valid, "false", "0", 1)},
		{"fraction", strings.Replace(valid, `:8,`, `:8.1,`, 1)},
		{"zero threshold", strings.Replace(valid, `:8,`, `:0,`, 1)},
		{"invalid mode", strings.Replace(valid, "fixed", "unknown", 1)},
		{"large grace", strings.Replace(valid, `:1,`, `:101,`, 1)},
		{"negative minimum", strings.Replace(valid, `:2,`, `:-1,`, 1)},
		{"invalid hash", strings.Replace(valid, "672c182d3158ae31", "abc", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"protocol":"vless","server_port":"443"`
			if tc.policy != "" {
				body += `,"device_limit_policy":` + tc.policy
			}
			body += "}"
			rest, err := responseClient(200, body).GetConfig()
			if err != nil {
				t.Fatal(err)
			}
			var ws *NodeConfig
			w := NewWSClient("", "", 19, WSClientConfig{}, func(e WSEvent) { ws = e.Config }, nil, nil)
			w.handleMessage(wsMessage{Event: WSEventSyncConfig, Data: json.RawMessage(`{"config":` + body + "}")})
			for src, cfg := range map[string]*NodeConfig{"rest": rest, "ws": ws} {
				if cfg == nil || cfg.ServerPort != 443 {
					t.Fatalf("%s lost legacy config", src)
				}
				p := cfg.DeviceLimitPolicy
				switch tc.name {
				case "legacy":
					if p != nil {
						t.Fatalf("%s did not fail open on missing policy", src)
					}
				case "valid":
					if p == nil || p.Invalid || !p.Enforce || p.FixedThreshold != 8 || p.Grace != 1 || p.MinTrigger != 2 || p.TriggerMode != "fixed" || p.ApplyToUnlimited || p.PolicyHash != "672c182d3158ae31" {
						t.Fatalf("%s policy = %+v", src, p)
					}
				default:
					if p == nil || !p.Invalid || p.Enforce {
						t.Fatalf("%s accepted invalid policy: %+v", src, p)
					}
				}
			}
		})
	}
}

func TestPanelListsRequireExplicitArrays(t *testing.T) {
	for _, body := range []string{`{}`, `{"users":null,"nodes":null}`, `{"users":{},"nodes":{}}`, `{"users":[],"nodes":[]}{}`} {
		c := responseClient(200, body)
		if users, err := c.GetUsers(); err == nil || users != nil || c.userETag != "" {
			t.Fatalf("users: accepted %s or stored ETag", body)
		}
		if nodes, err := c.GetMachineNodes(); err == nil || nodes != nil {
			t.Fatalf("nodes: accepted %s", body)
		}
	}
	c := responseClient(200, `{"users":[],"nodes":[]}`)
	if users, err := c.GetUsers(); err != nil || users == nil || len(users) > 0 || c.userETag == "" {
		t.Fatalf("empty users: %v, %v", users, err)
	}
	if nodes, err := c.GetMachineNodes(); err != nil || nodes.Nodes == nil || len(nodes.Nodes) > 0 {
		t.Fatalf("empty nodes: %v, %v", nodes, err)
	}
	c = responseClient(200, `{"nodes":[{"id":0},{"id":-5},{"id":1},{"id":1},{"id":2}]}`)
	if nodes, err := c.GetMachineNodes(); err == nil || nodes != nil {
		t.Fatal("partially accepted invalid discovery")
	}
	c = responseClient(200, `{"nodes":[{"id":1},{"id":1},{"id":2}]}`)
	if nodes, err := c.GetMachineNodes(); err != nil || len(nodes.Nodes) != 2 || nodes.Nodes[0].ID != 1 || nodes.Nodes[1].ID != 2 {
		t.Fatalf("node filtering: %v, %v", nodes, err)
	}
}

func TestPanelConfigErrorsAndSizeLimit(t *testing.T) {
	for _, body := range []string{`{}`, `{"protocol":`, `{"protocol":"vless","server_port":"not-a-port"}`, `{"protocol":"vless"}` + strings.Repeat(" ", 8<<20)} {
		c := responseClient(200, body)
		if cfg, err := c.GetConfig(); cfg != nil || !errors.Is(err, ErrInvalidConfig) || c.configETag != "" {
			t.Fatalf("unexpected local config result: %v, %v", cfg, err)
		}
	}
	if _, err := responseClient(401, `{}`).GetConfig(); err == nil || errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("auth failure treated as local: %v", err)
	}
	for _, tc := range []struct {
		body  string
		limit int64
		ok    bool
	}{{"{}", 2, true}, {"{} ", 2, false}, {"{}{}", 4, false}, {"{", 2, false}} {
		var dst map[string]any
		if err := readBoundedJSON(strings.NewReader(tc.body), tc.limit, &dst); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestPanelCancellationAndSafeErrors(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		err := sanitizeHTTPError(&url.Error{Op: "Get", URL: "https://x:pw@example.invalid/a?token=do-not-log&node_id=19", Err: fmt.Errorf("do-not-log: %w", cause)})
		if !errors.Is(err, cause) || strings.Contains(err.Error(), "do-not-log") || strings.Contains(err.Error(), "token=") || strings.Contains(err.Error(), "pw") {
			t.Errorf("error: %v", err)
		}
		var ue *url.Error
		if !errors.As(err, &ue) || !strings.Contains(ue.URL, "node_id=19") || ue.Timeout() != (cause == context.DeadlineExceeded) {
			t.Errorf("lost request identity or timeout semantics: %v", err)
		}
	}
	c := responseClient(200, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.httpClient.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		if r.Context().Err() == nil {
			t.Error("request did not inherit cancellation")
		}
		return nil, r.Context().Err()
	})
	_, err := c.GetUsersContext(ctx)
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "do-not-log") || strings.Contains(err.Error(), "token=") {
		t.Fatalf("get users: %v", err)
	}
	err = c.ReportContext(ctx, nil, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("report: %v", err)
	}
	for _, body := range []string{"do-not-log", "key=private", "X\r\n\x00" + strings.Repeat("a", 300)} {
		_, err = responseClient(500, body).GetUsers()
		if err == nil || strings.Contains(err.Error(), "do-not-log") || strings.Contains(err.Error(), "private") || strings.ContainsAny(err.Error(), "\r\n\x00") || len(err.Error()) > 256+len("status 500: ") {
			t.Errorf("unsanitized non-200: %v", err)
		}
	}
}

func TestReportExplicitEmptyAndSharedTransport(t *testing.T) {
	c := NewClient(config.PanelConfig{NodeID: 1, URL: "https://example.invalid"})
	c2 := NewClient(config.PanelConfig{NodeID: 2, URL: "https://example.invalid"})
	if c.httpClient.Transport != c2.httpClient.Transport || c.httpClient == c2.httpClient {
		t.Fatal("transport must be shared, clients independent")
	}
	c.httpClient.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		var payload map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || string(payload["alive"]) != "{}" {
			t.Fatalf("missing empty alive: %v, %v", payload, err)
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	if err := c.Report(nil, map[int][]string{}, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, nil); err != nil {
		t.Fatal(err)
	}
	if c.SnapshotMetrics().Success != 1 || c2.SnapshotMetrics().Success != 0 {
		t.Fatal("unexpected POST count or counter sharing")
	}
}

func TestWSKickIdentityValidation(t *testing.T) {
	for _, tc := range []struct {
		payload         string
		machine, single bool
	}{
		{`{"uuid":"a","user_id":7}`, false, true},
		{`{"uuid":"a","user_id":7,"node_id":19}`, true, true},
		{`{"uuid":"a","user_id":7,"node_id":28}`, true, false},
		{`{"uuid":" ","user_id":7,"node_id":19}`, false, false},
		{`{"uuid":123,"user_id":7,"node_id":19}`, false, false},
		{`{"uuid":"a","user_id":"7","node_id":19}`, false, false},
		{`{"uuid":"a","user_id":7,"node_id":"19"}`, false, false},
		{`{"uuid":"a","user_id":7,"node_id":null}`, false, false},
		{`{"uuid":"a","node_id":19}`, false, false},
	} {
		for machineID, want := range map[int]bool{0: tc.single, 1: tc.machine} {
			var events []WSEvent
			w := NewWSClient("", "", 19, WSClientConfig{MachineID: machineID}, func(e WSEvent) { events = append(events, e) }, nil, nil)
			w.handleMessage(wsMessage{Event: WSEventSyncUserKick, Data: json.RawMessage(tc.payload)})
			if (len(events) == 1) != want || (want && (events[0].UUID != "a" || events[0].UserID != 7 || events[0].NodeID <= 0)) {
				t.Errorf("kick %s machine %d: %+v", tc.payload, machineID, events)
			}
		}
	}
}

func TestWSRedactionAndInvalidIntervals(t *testing.T) {
	got := redactURLString("wss://user:private@example.invalid/ws?token=a&token=b&Secret=c&key=d&password=e&node_id=3")
	u, err := url.Parse(got)
	if err != nil || u.User != nil || u.Query().Get("node_id") != "3" {
		t.Fatal(got)
	}
	for _, k := range []string{"token", "Secret", "key", "password"} {
		if q := u.Query()[k]; len(q) != 1 || q[0] != "[REDACTED]" {
			t.Errorf("unsanitized %s", got)
		}
	}
	w := NewWSClient("", "", 0, WSClientConfig{StatusInterval: -1, ReadTimeout: -1, HandshakeTimeout: -1, BackoffInitial: -1, BackoffMax: -1}, nil, nil, nil)
	if w.cfg.StatusInterval < time.Second || w.cfg.ReadTimeout <= 0 || w.cfg.HandshakeTimeout <= 0 || w.cfg.BackoffInitial <= 0 || w.cfg.BackoffMax <= 0 {
		t.Fatalf("non-positive defaults: %+v", w.cfg)
	}
}

type lockedLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

func TestWSReadySessionIdentityAndSilentClose(t *testing.T) {
	var logs lockedLog
	nlog.Init(&logs, slog.LevelDebug, false)
	defer nlog.Init(os.Stdout, slog.LevelInfo, true)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	received := make(chan string, 3)
	server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for key, want := range map[string]string{"token": "private-token", "node_id": "19", "instance_id": "inst_a", "hostname": strings.Repeat("z", 64), "ver": "v2", "core": "xray", "core_ver": "26"} {
			if q.Get(key) != want {
				t.Errorf("bad %s in query", key)
			}
		}
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(rw, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err = conn.WriteJSON(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"key":"private-auth"}`)}); err != nil {
			t.Error(err)
			return
		}
		for range 3 {
			var msg wsMessage
			if err = conn.ReadJSON(&msg); err != nil {
				t.Error(err)
				return
			}
			received <- msg.Event
		}
		// Deliberately ignore the close frame.
		<-release
	})}
	go server.Serve(listener)
	defer server.Close()
	defer close(release)
	var ws *WSClient
	stats := map[string]any{"field": "private-status"}
	ws = NewWSClient("ws://"+listener.Addr().String()+"/?password=private-password", "private-token", 19, WSClientConfig{StatusInterval: time.Hour}, nil, func(status WSStatusChange) {
		if status.Connected {
			ws.SendNodeStatus(19, stats)
			ws.SendRaw("raw", json.RawMessage(`"private-raw"`))
			if !ws.TrySendDeviceReport(map[int][]string{}) {
				t.Error("queue not ready")
			}
		}
	}, nil)
	ws.SetIdentity("inst_a", strings.Repeat("z", 72), "v2", "xray", "26")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); ws.Run(ctx) }()
	seen := map[string]bool{}
	for range 3 {
		select {
		case event := <-received:
			seen[event] = true
		case <-time.After(3 * time.Second):
			t.Fatal("connection callback lost message")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("blocked by silent peer")
	}
	if ws.IsConnected() || ws.TrySendDeviceReport(map[int][]string{}) {
		t.Fatal("session still published")
	}
	if !seen["raw"] || !seen["node.status"] || !seen[WSEventReportDevices] || stats["node_id"] != nil {
		t.Fatalf("events: %v", seen)
	}
	if got := logs.String(); strings.Contains(got, "private-") || !strings.Contains(got, "bytes=") {
		t.Fatalf("unsafe or incomplete logs: %s", got)
	}
}

func TestWSConcurrentSessionPublication(t *testing.T) {
	ws := &WSClient{}
	stats := map[string]any{"sample": 1}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				ws.SendNodeStatus(1, stats)
				ws.SendRaw("event", json.RawMessage(`{}`))
			}
		}()
	}
	for range 100 {
		ws.session.Store(&wsSession{writeCh: make(chan wsMessage, 800)})
		ws.session.Store(nil)
	}
	wg.Wait()
	if len(stats) != 1 {
		t.Fatal("modified shared status map")
	}
}

func TestPolicyCanonicalHashAndMismatch(t *testing.T) {
	p := DeviceLimitPolicy{TriggerMode: "plan_grace", FixedThreshold: 5}
	if got := p.CanonicalHash(); got != "9297ab69ac07c617" {
		t.Fatalf("PHP default hash = %q", got)
	}
	p.PolicyHash = p.CanonicalHash()
	p.Enforce = true
	p.FixedThreshold = 8
	for _, enabled := range []bool{true, false} {
		p.Enforce = enabled
		raw, err := json.Marshal(NodeConfig{Protocol: "vless", DeviceLimitPolicy: &p})
		if err != nil {
			t.Fatal(err)
		}
		c := responseClient(http.StatusOK, string(raw))
		cfg, err := c.GetConfig()
		if err != nil {
			t.Fatal(err)
		}
		var wsConfig *NodeConfig
		w := NewWSClient("", "", 19, WSClientConfig{}, func(event WSEvent) { wsConfig = event.Config }, nil, nil)
		w.handleMessage(wsMessage{Event: WSEventSyncConfig, Data: json.RawMessage(fmt.Sprintf("%s%s}", `{"config":`, raw))})
		for _, got := range []*NodeConfig{cfg, wsConfig} {
			if got == nil || got.DeviceLimitPolicy == nil || got.DeviceLimitPolicy.Invalid != enabled || got.DeviceLimitPolicy.Enforce || got.DeviceLimitPolicy.PolicyHash != "" {
				t.Fatalf("mismatched policy accepted or disable lost: %+v", got)
			}
		}
	}
}

func TestRejectMisdirectedOrIncompleteConfig(t *testing.T) {
	for _, body := range []string{`{"node_id":7,"protocol":"vless"}`, `{"node_id":19.1,"protocol":"vless"}`, `{"node_id":true,"protocol":"vless"}`, `{"protocol":true}`, `{}`, `null`} {
		c := responseClient(http.StatusOK, body)
		if cfg, err := c.GetConfig(); cfg != nil || !errors.Is(err, ErrInvalidConfig) || c.configETag != "" {
			t.Fatal("untrusted REST config accepted")
		}
		w := NewWSClient("", "", 19, WSClientConfig{}, func(event WSEvent) { t.Fatal("untrusted WS config accepted") }, nil, nil)
		w.handleMessage(wsMessage{Event: WSEventSyncConfig, Data: json.RawMessage(`{"config":` + body + `}`)})
	}
}

func TestRejectDamagedFullRowsAndRequestResync(t *testing.T) {
	for _, tc := range []struct{ field, event, rows string }{
		{"users", WSEventSyncUsers, `[{}]`},
		{"users", WSEventSyncUsers, `[null]`},
		{"users", WSEventSyncUsers, `[{"id":7,"uuid":"ok"},{"id":8,"uuid":"  "}]`},
		{"users", WSEventSyncUsers, `[{"id":7,"uuid":"a"},{"id":7,"uuid":"b"}]`},
		{"users", WSEventSyncUsers, `[{"id":0,"uuid":"ok"}]`},
		{"users", WSEventSyncUsers, `[{"id":2,"uuid":7}]`},
		{"users", WSEventSyncUsers, `[{"id":true,"uuid":"ok"}]`},
		{"users", WSEventSyncUsers, `[{"id":1.7,"uuid":"ok"}]`},
		{"nodes", WSEventSyncNodes, `[{}]`},
		{"nodes", WSEventSyncNodes, `[null]`},
		{"nodes", WSEventSyncNodes, `[{"id":1},{"id":-2}]`},
		{"nodes", WSEventSyncNodes, `[{"id":3,"type":"a"},{"id":3,"type":"b"}]`},
	} {
		body := fmt.Sprintf(`{"node_id":19,"%s":%s}`, tc.field, tc.rows)
		c := responseClient(200, body)
		if tc.field == "users" {
			if got, err := c.GetUsers(); err == nil || got != nil || c.userETag != "" {
				t.Fatalf("bad REST users accepted: %s", body)
			}
		} else if got, err := c.GetMachineNodes(); err == nil || got != nil {
			t.Fatalf("bad node list accepted: %s", body)
		}
		var statuses []WSStatusChange
		w := NewWSClient("", "", 0, WSClientConfig{MachineID: 9}, func(WSEvent) { t.Fatalf("bad push delivered: %s", body) }, func(status WSStatusChange) { statuses = append(statuses, status) }, nil)
		w.handleMessage(wsMessage{Event: tc.event, Data: json.RawMessage(body)})
		if len(statuses) != 1 || !statuses[0].NeedsResync || statuses[0].NeedsRediscovery != (tc.field == "nodes") || tc.field == "users" && statuses[0].NodeID != 19 {
			t.Fatalf("missing resync for %s: %+v", body, statuses)
		}
	}
	const valid = `{"users":[{"id":1,"uuid":" u "},{"id":1,"uuid":"u"}]}`
	if users, err := responseClient(200, valid).GetUsers(); err != nil || len(users) != 1 || users[0].UUID != "u" {
		t.Fatalf("duplicate handling: %+v, %v", users, err)
	}
	var events []WSEvent
	w := NewWSClient("", "", 19, WSClientConfig{}, func(event WSEvent) { events = append(events, event) }, nil, nil)
	w.handleMessage(wsMessage{Event: WSEventSyncUsers, Data: json.RawMessage(valid)})
	w.handleMessage(wsMessage{Event: WSEventSyncUserDelta, Data: json.RawMessage(`{"action":"remove","users":[{"id":1}]}`)})
	if len(events) != 2 || len(events[0].Users) != 1 || events[0].Users[0].UUID != "u" || len(events[1].DeltaUsers) != 1 || events[1].DeltaUsers[0].ID != 1 {
		t.Fatalf("legitimate message lost: %+v", events)
	}
}

func TestRESTIdentityAndBareErrorSuppression(t *testing.T) {
	const raw = "f48bc713-58d8-11eb-ae93-0242ac130002"
	c := responseClient(http.StatusBadRequest, raw)
	if _, err := c.GetConfig(); err == nil || strings.Contains(err.Error(), raw) {
		t.Fatal("bare UUID leaked")
	}
	c.httpClient.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		var payload struct {
			ID      string            `json:"instance_id"`
			Metrics map[string]string `json:"metrics"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.ID != "inst_a" || payload.Metrics["instance_id"] != payload.ID {
			t.Fatal("missing top-level or metrics instance ID")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	if err := c.Report(nil, nil, nil, 0, [2]uint64{}, [2]uint64{}, [2]uint64{}, map[string]any{"instance_id": "inst_a"}); err != nil {
		t.Fatal(err)
	}
}

func TestWSStatusAckOnlyAfterSuccessfulWrite(t *testing.T) {
	w := &WSClient{}
	var commits []uint64
	w.SetStatusAck(func(total uint64) { commits = append(commits, total) })
	stats := map[string]any{"policy_rejected_total": uint64(5), "policy_rejected_delta": uint64(3)}
	if err := w.writeStatus(stats, func(any) error { return io.ErrClosedPipe }); err == nil || len(commits) != 0 {
		t.Fatal("failed delivery advanced cursor")
	}
	if err := w.writeStatus(stats, func(msg any) error {
		if msg.(wsMessage).Event != "node.status" || len(commits) != 0 {
			t.Fatal("cursor advanced before write")
		}
		return nil
	}); err != nil || len(commits) != 1 || commits[0] != 5 {
		t.Fatalf("status acknowledgment: %v, %v", commits, err)
	}
}

func TestWSCancelDuringUpgradeAndStatusSample(t *testing.T) {
	for _, stage := range []string{"upgrade", "status"} {
		t.Run(stage, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			reached := make(chan struct{})
			release := make(chan struct{})
			server := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if stage == "upgrade" {
					close(reached)
					<-release
					return
				}
				upgrader := websocket.Upgrader{}
				conn, err := upgrader.Upgrade(rw, r, nil)
				if err != nil {
					return
				}
				defer conn.Close()
				if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
					return
				}
				for {
					if _, _, err := conn.ReadMessage(); err != nil {
						return
					}
				}
			})}
			go server.Serve(listener)
			defer server.Close()
			defer close(release)
			ws := NewWSClient("ws://"+listener.Addr().String(), "", 19, WSClientConfig{StatusInterval: time.Second, HandshakeTimeout: time.Minute}, nil, nil, func() map[string]any {
				close(reached)
				<-release
				return map[string]any{}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); ws.Run(ctx) }()
			select {
			case <-reached:
			case <-time.After(5 * time.Second):
				t.Fatal("server did not reach barrier")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(2500 * time.Millisecond):
				t.Fatalf("cancellation blocked at %s", stage)
			}
		})
	}
}

func TestVMessExternalTLSRequiresAbsentCertificateField(t *testing.T) {
	for _, field := range []string{"cert_config", "CERT_CONFIG", "Cert_Config"} {
		raw := map[string]any{"protocol": "vmess", "tls": 1, field: nil, "device_limit_policy": map[string]any{"enforce": false}}
		cfg, err := decodeNodeConfig(raw, 1, 1)
		var decodeErr *ConfigDecodeError
		if cfg != nil || !errors.As(err, &decodeErr) || decodeErr.Policy == nil || decodeErr.Policy.Enforce || decodeErr.NodeID != 1 {
			t.Fatalf("explicit null %s was accepted as omission or swallowed the reset", field)
		}
	}
	cfg, err := decodeNodeConfig(map[string]any{"protocol": "vmess", "tls": 1}, 1, 1)
	if err != nil || cfg == nil || cfg.CertConfig != nil {
		t.Fatalf("omitted certificate field rejected: %v", err)
	}
}
