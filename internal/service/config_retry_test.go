package service

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/audit"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
)

func configRetryService() (*Service, *fakeKernel, *blockingPollSource) {
	k := &fakeKernel{running: true, reloadErr: errors.New("restart required"), startErr: errors.New("port busy")}
	src := newBlockingPollSource()
	s := newPollingTestService(k, src)
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}})
	s.appliedState.Config = s.lastConfig
	s.appliedState.Users = s.lastUsers
	return s, k, src
}

func TestWSConfigRetryAfterRestartFailure(t *testing.T) {
	s, k, src := configRetryService()
	old := s.lastConfig
	next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
	event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: next}
	ctx := t.Context()

	// The pull began before a newer desired config arrived. A failed
	// restart must not give this older snapshot priority over that push.
	s.pullViaAPIAsync(ctx)
	src.waitPoll(t)
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 1 || k.startCalls != 1 || s.appliedState.Config != old || s.lastConfig != next {
		t.Fatal("restart failure should keep the old applied and the new desired config")
	}
	if s.lastConfigHash == computeConfigHash(next) {
		t.Error("failed WS config is already marked applied")
	}
	stale := &model.NodeSpec{Protocol: "vless", ServerPort: 9555}
	src.reply(t, pollReply{snapshot: controlplane.Snapshot{Config: stale}})
	result := receivePullResult(t, s)
	waitPullIdle(t, s)
	s.applyPullResult(ctx, result)
	if k.reloadCalls != 1 || k.startCalls != 1 || s.lastConfig != next || s.stalePullDiscards != 1 {
		t.Fatal("stale pull replaced a failed but newer WS config")
	}
	src.waitPoll(t)

	k.startErr = nil
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.appliedState.Config != next || s.lastConfigHash != computeConfigHash(next) {
		t.Fatalf("identical WS config was not retried: reloads=%d starts=%d", k.reloadCalls, k.startCalls)
	}
	s.handleWSEvent(ctx, event)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.configEventSeq.Load() != 3 {
		t.Fatal("successful WS config was not deduplicated or its generation did not advance")
	}
	src.reply(t, pollReply{snapshot: controlplane.Snapshot{Config: next}})
	s.applyPullResult(ctx, receivePullResult(t, s))
	waitPullIdle(t, s)
	if k.reloadCalls != 2 || k.startCalls != 2 || s.stalePullDiscards != 0 {
		t.Fatal("matching reconciliation pull reapplied the successful config")
	}
}

func TestRESTConfigRetryAfterRestartFailure(t *testing.T) {
	s, k, _ := configRetryService()
	old := s.lastConfig
	headers := make(chan string, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
		tag := r.Header.Get("If-None-Match")
		headers <- tag
		if tag == `"candidate"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"candidate"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"protocol":"vless","server_port":9443}`))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	s.source = controlplane.NewPanelControlPlane(config.PanelConfig{URL: server.URL, NodeID: 1}, config.WSConfig{}, s.cfg.Kernel)
	ctx := t.Context()
	poll := func(wantTag string) pullResult {
		t.Helper()
		s.pullViaAPIAsync(ctx)
		result := receivePullResult(t, s)
		waitPullIdle(t, s)
		if got := <-headers; got != wantTag {
			t.Fatalf("If-None-Match = %q, want %q", got, wantTag)
		}
		s.applyPullResult(ctx, result)
		return result
	}

	first := poll("")
	if first.config == nil || first.config.ServerPort != 9443 || k.reloadCalls != 1 || k.startCalls != 1 || s.appliedState.Config != old {
		t.Fatal("failed REST candidate must not replace the running configuration")
	}
	if s.lastConfigHash == first.configHash {
		t.Error("failed REST config is already marked applied")
	}
	k.reloadErr, k.startErr = nil, nil
	second := poll("")
	if second.configHash != first.configHash || k.reloadCalls != 2 || k.startCalls != 1 || s.appliedState.Config != second.config || s.lastConfigHash != first.configHash {
		t.Fatal("unchanged REST config did not apply on retry")
	}
	if result := poll(`"candidate"`); result.config != nil {
		t.Fatal("expected a 304 after successful retry")
	}
	s.invalidateConfigCache()
	if result := poll(""); result.configHash != first.configHash || k.reloadCalls != 2 || k.startCalls != 1 {
		t.Fatal("304 or a 200 with an applied hash triggered another kernel change")
	}
}

func TestConfigRetryAfterFailedCertReload(t *testing.T) {
	s, k, src := configRetryService()
	old := s.lastConfig
	appliedHash := s.lastConfigHash
	pendingCertRenewal(s)
	s.applyPullResult(t.Context(), pullResult{})
	if s.appliedState.Config != old || src.configInvalidations.Load() == 0 || s.lastConfigHash == appliedHash {
		t.Fatal("failed certificate reload must invalidate both config deduplication keys")
	}
	k.reloadErr = nil
	s.applyPullResult(t.Context(), pullResult{config: old, configHash: appliedHash})
	if k.reloadCalls != 2 || k.startCalls != 1 || s.lastConfigHash != appliedHash {
		t.Fatal("failed certificate reload was not retried with the unchanged node config")
	}
}

func TestBatchedConfigRetryRotatedCredentials(t *testing.T) {
	s, k, _ := configRetryService()
	ctx := t.Context()
	next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
	old := s.lastUsers[0]
	rotated := model.UserSpec{ID: old.ID, UUID: "22222222-2222-2222-2222-222222222222"}
	users := []model.UserSpec{rotated}
	var applied []model.UserSpec
	k.onUpdateUsers = func(users []model.UserSpec) { applied = users }
	s.applyPullResult(ctx, pullResult{config: next, configHash: computeConfigHash(next), users: users, userHash: computeUserHash(users)})
	if len(applied) != 0 || applied == nil || len(s.appliedState.Users) != 0 || len(s.deferredUsers) != 1 {
		t.Fatalf("rotation must revoke the previous credential and withhold the replacement: applied=%v deferred=%v", applied, s.deferredUsers)
	}
	rotated.DeviceLimit = 3
	delta := func(action string, u model.UserSpec) {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: action, DeltaUsers: []model.UserSpec{u}})
	}
	delta("add", rotated)
	if len(applied) != 0 || k.addCalls != 0 || len(s.deferredUsers) != 1 {
		t.Fatal("changing limits must not grant the staged credential")
	}
	// A later independent reset on the same account is a distinct grant.
	reissued := model.UserSpec{ID: old.ID, UUID: "33333333-3333-3333-3333-333333333333"}
	delta("add", reissued)
	if len(applied) != 1 || applied[0].UUID != reissued.UUID || len(s.deferredUsers) != 0 {
		t.Fatal("a new independent credential was suppressed")
	}
	k.startErr = nil
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
	if s.appliedState.Config != next || len(s.appliedState.Users) != 1 || s.appliedState.Users[0].UUID != reissued.UUID {
		t.Fatal("config retry restored a superseded credential")
	}
}

type retryProbe struct {
	target   string
	received atomic.Int64
	mu       sync.Mutex
	events   []audit.Event
}

func (a *retryProbe) Record(e audit.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
}

func (a *retryProbe) snapshot() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Event(nil), a.events...)
}

func retryListen(t *testing.T, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

const retryPayload = "probe"

func newRetryProbe(t *testing.T) *retryProbe {
	t.Helper()
	target := retryListen(t, "127.0.0.1:0")
	capture := &retryProbe{target: target.Addr().String()}
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var buf [len(retryPayload)]byte
				n, _ := io.ReadFull(conn, buf[:])
				capture.received.Add(int64(n))
				conn.Write(buf[:n])
			}()
		}
	}()
	return capture
}

func (capture *retryProbe) check(t *testing.T, s *Service, port int, u model.UserSpec, allow bool) {
	t.Helper()
	oldAudit, oldBytes := len(capture.snapshot()), capture.received.Load()
	oldTraffic, _, _, err := s.kernel.GetUserTraffic(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(u.UUID + ":" + u.UUID))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", capture.target, capture.target, auth); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		if _, err := io.WriteString(conn, retryPayload); err != nil {
			t.Fatal(err)
		}
		var buf [len(retryPayload)]byte
		if _, err := io.ReadFull(rd, buf[:]); err != nil || string(buf[:]) != retryPayload {
			t.Fatalf("echo %q: %v", buf, err)
		}
	} else if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unexpected response %s", resp.Status)
	}
	wantStatus, wantAudit, wantBytes := http.StatusProxyAuthRequired, 0, int64(0)
	if allow {
		wantStatus, wantAudit, wantBytes = http.StatusOK, 1, int64(len(retryPayload))
	}
	events := capture.snapshot()[oldAudit:]
	if resp.StatusCode != wantStatus || len(events) != wantAudit || capture.received.Load()-oldBytes != wantBytes {
		t.Fatalf("port %d user %d allowed=%v: got HTTP %d, audit=%v, target bytes=%d", port, u.ID, allow, resp.StatusCode, events, capture.received.Load()-oldBytes)
	}
	if allow && (events[0].UserID != u.ID || events[0].UUID != u.UUID || events[0].Target != capture.target) {
		t.Fatalf("wrong audit identity: %+v", events)
	}
	want := oldTraffic[u.ID]
	want[0] += wantBytes
	want[1] += wantBytes
	deadline := time.Now().Add(time.Second)
	for {
		traffic, _, _, err := s.kernel.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if traffic[u.ID] == want {
			t.Logf("port=%d user=%d HTTP=%d echo_bytes=%d audits=%d up=%d down=%d", port, u.ID, resp.StatusCode,
				capture.received.Load()-oldBytes, len(events), traffic[u.ID][0]-oldTraffic[u.ID][0], traffic[u.ID][1]-oldTraffic[u.ID][1])
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("port %d user %d traffic=%v want %v", port, u.ID, traffic[u.ID], want)
		}
		time.Sleep(time.Millisecond)
	}
}

// Drive a real sing-box HTTP inbound. A blocked credential must not reach
// the target, produce an audit entry, or advance either traffic counter.
func TestBatchedConfigRetryKeepsNewUsersOffOldListener(t *testing.T) {
	for _, source := range []string{"mailbox", "REST"} {
		t.Run(source, func(t *testing.T) {
			capture := newRetryProbe(t)
			busy := retryListen(t, "127.0.0.1:0")
			q := busy.Addr().(*net.TCPAddr).Port
			pick := retryListen(t, "127.0.0.1:0")
			p := pick.Addr().(*net.TCPAddr).Port
			pick.Close()
			a := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}
			b := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000002"}
			c := model.UserSpec{ID: 3, UUID: "00000000-0000-4000-8000-000000000003"}
			d := model.UserSpec{ID: 4, UUID: "00000000-0000-4000-8000-000000000004"}
			before := &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", NodeID: 9, ServerPort: p}
			next := &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", NodeID: 9, ServerPort: q}
			cfg := &config.Config{Kernel: config.KernelConfig{
				Type: "singbox", LogLevel: "none", AuditSink: capture,
				CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}}
			s := New(cfg)
			s.wireKernelCallbacks()
			s.lastConfig = before
			s.updateUserState([]model.UserSpec{a, d})
			if !s.startKernel(before, s.lastUsers) {
				t.Fatal("start old listener")
			}
			t.Cleanup(s.kernel.Stop)
			ctx := t.Context()
			probe := func(port int, u model.UserSpec, allow bool) {
				t.Helper()
				capture.check(t, s, port, u, allow)
			}
			probe(p, d, true)
			if source == "mailbox" {
				m := controlplane.NewNodeMailbox()
				s.machineMailbox = m
				s.markMailboxReadyAndDrain(ctx)
				m.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
				m.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{a, b}})
				s.drainMachineMailbox(ctx)
			} else {
				mux := http.NewServeMux()
				mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
					fmt.Fprintf(w, "{\"node_id\":9,\"listen_ip\":\"127.0.0.1\",\"protocol\":\"http\",\"server_port\":%d}", q)
				})
				mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
					fmt.Fprintf(w, "{\"users\":[{\"id\":1,\"uuid\":%q},{\"id\":2,\"uuid\":%q}]}", a.UUID, b.UUID)
				})
				panel := httptest.NewServer(mux)
				defer panel.Close()
				s.source = controlplane.NewPanelControlPlane(config.PanelConfig{URL: panel.URL, NodeID: 9}, config.WSConfig{}, cfg.Kernel)
				s.pullViaAPIAsync(ctx)
				result := receivePullResult(t, s)
				waitPullIdle(t, s)
				s.applyPullResult(ctx, result)
				next = result.config
			}
			if next == nil || s.lastConfig.ServerPort != q || s.appliedState.Config != before || s.lastConfigHash != "" ||
				!mapsEqual(usersByID(s.lastUsers), usersByID([]model.UserSpec{a, b})) {
				t.Fatal("expected a failed candidate with the full desired user list")
			}
			probe(p, a, true)
			probe(p, b, false)
			probe(p, d, false)
			if len(s.appliedState.Users) != 1 || s.appliedState.Users[0].ID != a.ID {
				t.Fatal("only the retained credential should be effective on P")
			}
			if source == "REST" {
				// Changing limits or adding a genuinely independent user must
				// not smuggle B into the old listener via full sync or delta.
				b.SpeedLimit = 42
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{a, b, c}})
				probe(p, b, false)
				probe(p, c, true)
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{c}})
				probe(p, c, false)
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{b, c}})
				probe(p, b, false)
				probe(p, c, true)
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{c}})
				probe(p, c, false)
			}
			busy.Close()
			if source == "mailbox" {
				s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
				s.drainMachineMailbox(ctx)
			} else {
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
			}
			if s.appliedState.Config.ServerPort != q || s.lastConfigHash != computeConfigHash(next) ||
				computeUserHash(s.appliedState.Users) != computeUserHash([]model.UserSpec{a, b}) || len(s.deferredUsers) != 0 {
				t.Fatal("retry did not publish the latest users on Q")
			}
			probe(q, a, true)
			probe(q, b, true)
			probe(q, c, false)
			probe(q, d, false)
		})
	}
}

// Even a second failure while the config is pending must not put a
// subsequently revoked identity back into the retry snapshot.
func TestBatchedConfigRetryFailedRevocation(t *testing.T) {
	for _, failFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("failOnInitialBatch=%v", failFirst), func(t *testing.T) {
			s, k, _ := configRetryService()
			ctx := t.Context()
			old := s.lastUsers[0]
			held := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}
			next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
			users := []model.UserSpec{held}
			if failFirst {
				k.updateErr = errors.New("cannot revoke")
			} else {
				users = append(users, old)
			}
			s.applyPullResult(ctx, pullResult{config: next, configHash: computeConfigHash(next), users: users, userHash: computeUserHash(users)})
			if !failFirst {
				k.updateErr = errors.New("cannot revoke")
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta,
					DeltaAction: "remove", DeltaUsers: []model.UserSpec{old}})
			}
			if k.running || len(s.appliedState.Users) != 0 || len(s.lastUsers) != 1 || s.lastUsers[0] != held {
				t.Fatalf("failed revocation: running=%v applied=%v desired=%v", k.running, s.appliedState.Users, s.lastUsers)
			}
			held.SpeedLimit = 7
			s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{held}})
			k.startErr, k.updateErr = nil, nil
			s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
			if !k.running || s.appliedState.Config != next || len(s.appliedState.Users) != 1 || s.appliedState.Users[0] != held || len(s.deferredUsers) != 0 {
				t.Fatalf("recovered with stale users: applied=%v desired=%v", s.appliedState.Users, s.lastUsers)
			}
		})
	}
}

// A failed config can be pending even when there was no old listener and
// therefore no credential to withhold from it. A config-only retry must use
// the revocation received while the new port was still busy.
func TestStoppedConfigRetryMailboxRevocation(t *testing.T) {
	for _, update := range []string{"full", "delta"} {
		t.Run(update, func(t *testing.T) {
			ctx := t.Context()
			capture := newRetryProbe(t)
			s := New(&config.Config{Kernel: config.KernelConfig{
				Type: "singbox", LogLevel: "none", AuditSink: capture,
				CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}})
			s.wireKernelCallbacks()
			t.Cleanup(s.kernel.Stop)
			busy := retryListen(t, "127.0.0.1:0")
			q := busy.Addr().(*net.TCPAddr).Port
			next := &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", NodeID: 9, ServerPort: q}
			a := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000001", SpeedLimit: 8}
			b := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000002", SpeedLimit: 4}
			m := controlplane.NewNodeMailbox()
			s.machineMailbox = m
			s.lastConfig = &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", NodeID: 9, ServerPort: 8080}
			s.lastConfigHash = computeConfigHash(s.lastConfig)
			s.updateUserState([]model.UserSpec{})
			s.markMailboxReadyAndDrain(ctx)
			configEvent := controlplane.Event{Type: controlplane.EventSyncConfig, Config: next}
			m.Apply(configEvent)
			m.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{a, b}})
			s.drainMachineMailbox(ctx)
			if !s.configRetryPending || s.kernel.IsRunning() || s.lastConfig.ServerPort != q || s.lastConfigHash != "" || len(s.deferredUsers) != 0 ||
				len(s.lastUsers) != 2 || s.speedTracker.HasLimits() || len(s.appliedState.Users) != 0 {
				t.Fatal("expected the initial batch to be pending without an old listener")
			}
			want := []model.UserSpec{a}
			if update == "full" {
				m.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: want})
			} else {
				m.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{b}})
			}
			s.drainMachineMailbox(ctx)
			if !s.configRetryPending || s.kernel.IsRunning() || !slices.Equal(s.lastUsers, want) || s.lastUserHash != computeUserHash(want) ||
				s.speedTracker.GetLimiter(a.UUID) != nil || s.speedTracker.GetLimiter(b.UUID) != nil {
				t.Errorf("failed retry lost the revocation: desired=%v hash=%s", s.lastUsers, s.lastUserHash)
			}
			busy.Close()
			m.Apply(configEvent)
			s.drainMachineMailbox(ctx)
			if s.configRetryPending || !s.kernel.IsRunning() || s.lastConfigHash != computeConfigHash(next) || !slices.Equal(s.appliedState.Users, want) || s.speedTracker.GetLimiter(a.UUID) == nil || s.speedTracker.GetLimiter(b.UUID) != nil {
				t.Errorf("config-only retry applied stale users: %v", s.appliedState.Users)
			}
			capture.check(t, s, q, a, true)
			capture.check(t, s, q, b, false)
		})
	}
}

type failedRevocationKernel struct{ *fakeKernel }

func (k failedRevocationKernel) RemoveUsers([]model.UserSpec) (int, error) {
	return 0, k.updateErr
}

func TestConfigRetryFailedRevocationWithoutDeferredUsers(t *testing.T) {
	for _, source := range []string{"batch", "delta"} {
		t.Run(source, func(t *testing.T) {
			ctx := t.Context()
			s, k, _ := configRetryService()
			s.kernel = failedRevocationKernel{k}
			a := s.lastUsers[0]
			a.SpeedLimit = 8
			b := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222", SpeedLimit: 4}
			s.updateUserState([]model.UserSpec{a, b})
			s.appliedState.Users = s.lastUsers
			k.updateErr = errors.New("cannot revoke")
			next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
			event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: next}
			if source == "batch" {
				users := []model.UserSpec{a}
				s.applyPullResult(ctx, pullResult{config: next, configHash: computeConfigHash(next), users: users, userHash: computeUserHash(users)})
			} else {
				s.handleWSEvent(ctx, event)
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{b}})
			}
			if !s.configRetryPending || k.running || len(s.deferredUsers) != 0 || len(s.appliedState.Users) != 0 || !slices.Equal(s.lastUsers, []model.UserSpec{a}) {
				t.Fatalf("failed revocation: running=%v applied=%v desired=%v", k.running, s.appliedState.Users, s.lastUsers)
			}
			reset := model.UserSpec{ID: a.ID, UUID: "33333333-3333-3333-3333-333333333333", SpeedLimit: 16}
			want := []model.UserSpec{reset}
			s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: want})
			if !slices.Equal(s.lastUsers, want) || s.lastUserHash != computeUserHash(want) || s.speedTracker.GetLimiter(reset.UUID) != nil ||
				s.speedTracker.GetLimiter(a.UUID) != nil || s.speedTracker.GetLimiter(b.UUID) != nil {
				t.Errorf("failed restart rolled back the reset: %v", s.lastUsers)
			}
			k.startErr, k.updateErr = nil, nil
			s.handleWSEvent(ctx, event)
			if s.configRetryPending || !k.running || s.appliedState.Config != next || !slices.Equal(s.appliedState.Users, want) || s.speedTracker.GetLimiter(reset.UUID) == nil {
				t.Fatalf("recovered with stale credentials: %v", s.appliedState.Users)
			}
		})
	}
}

func TestConfigRetryClearedOnEmptyTarget(t *testing.T) {
	s, k, _ := configRetryService()
	ctx := t.Context()
	next := &model.NodeSpec{Protocol: "vless", ServerPort: 9443}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
	if !s.configRetryPending || s.lastConfigHash != "" || !k.running || len(s.deferredUsers) != 0 {
		t.Fatal("config-only failure should leave the old listener running without deferred users")
	}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{}})
	if s.configRetryPending || k.running || s.lastConfigHash != computeConfigHash(next) || len(s.appliedState.Users) > 0 {
		t.Fatal("zero users should reconcile the stopped target")
	}
	// A failed start keeps the grant as a retry target only, never as applied.
	event := controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "user", SpeedLimit: 8}}}
	for range 2 {
		s.handleWSEvent(ctx, event)
		if s.configRetryPending || !s.usersRetryPending || !slices.Equal(s.lastUsers, event.Users) || s.lastUserHash != computeUserHash(event.Users) || len(s.appliedState.Users) > 0 || s.speedTracker.GetLimiter("user") != nil {
			t.Fatal("ordinary failed startup retained uncommitted users")
		}
	}
}
