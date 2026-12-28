package service

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/uuid"
	"golang.org/x/time/rate"
)

var (
	r3A = model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	r3X = model.UserSpec{ID: 2, UUID: "j1111111-1111-4111-8111-111111111111"}
	r3D = model.UserSpec{ID: 3, UUID: "33333333-3333-4333-8333-333333333333"}
)

func r3LocalXray(t *testing.T) (*config.Config, *model.NodeSpec, *net.TCPAddr) {
	t.Helper()
	echo := retryListen(t, "127.0.0.1:0")
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				io.Copy(conn, conn)
			}()
		}
	}()
	ln := retryListen(t, "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	cfg := &config.Config{
		Panel: config.PanelConfig{NodeID: 7, NodeType: "vless"},
		Kernel: config.KernelConfig{Type: "xray", LogLevel: "none", ConfigDir: t.TempDir(),
			CustomRoute:    []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "echo"}},
			CustomOutbound: []map[string]any{{"tag": "echo", "protocol": "freedom", "settings": map[string]any{"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
		},
	}
	return cfg, &model.NodeSpec{Protocol: "vless", NodeID: 7, ListenIP: "127.0.0.1", ServerPort: port}, echo.Addr().(*net.TCPAddr)
}

// Keep this authenticated stream open while the control plane retries.
func r3VLESS(t *testing.T, port int, id string, target *net.TCPAddr) func() {
	t.Helper()
	parsed, err := uuid.ParseString(id)
	if err != nil {
		t.Fatal("bad test identity")
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	first := true
	probe := func() {
		t.Helper()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		data := []byte("echo")
		want := data
		if first {
			header := append([]byte{0}, parsed.Bytes()...)
			header = binary.BigEndian.AppendUint16(append(header, 0, 1), uint16(target.Port))
			header = append(append(header, 1), target.IP.To4()...)
			data = append(header, data...)
			want = append([]byte{0, 0}, want...)
			first = false
		}
		if _, err := conn.Write(data); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(want))
		if _, err := io.ReadFull(conn, reply); err != nil || !slices.Equal(reply, want) {
			t.Fatalf("VLESS echo failed: %v", err)
		}
	}
	probe()
	return probe
}

func TestUserRetryKeepsConfigAcrossRepeatedREST200(t *testing.T) {
	cfg, spec, target := r3LocalXray(t)
	var responses atomic.Int32
	cfg.Panel.URL = serveReview(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/handshake"):
			io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/config"):
			json.NewEncoder(w).Encode(spec.ToPanel())
		case strings.HasSuffix(r.URL.Path, "/user"):
			users := []model.UserSpec{r3A, r3X}
			if responses.Add(1) >= 3 {
				users = append(users, r3D)
			}
			json.NewEncoder(w).Encode(map[string]any{"users": model.UserSpecsToPanel(users)})
		default:
			http.NotFound(w, r)
		}
	})
	ctx := t.Context()
	s := New(cfg)
	t.Cleanup(s.stopKernel)
	if err := s.initialSetup(ctx); err != nil {
		t.Fatal(err)
	}
	hash := s.lastConfigHash
	probe := r3VLESS(t, spec.ServerPort, r3A.UUID, target)
	// Drive the exact two HTTP pulls ourselves; disable background jitter.
	source := s.source
	s.source = noopSource{}
	for i := range 2 {
		snap, err := source.Poll(ctx)
		if err != nil || snap.Config == nil || len(snap.Users) != 2+i {
			t.Fatalf("pull %d: %v", i, err)
		}
		s.applyPullResult(ctx, pullResult{config: snap.Config, configHash: computeConfigHash(snap.Config), users: snap.Users, userHash: computeUserHash(snap.Users)})
		if s.lastConfigHash == "" || s.lastConfigHash != hash || s.configRetryPending || !s.usersRetryPending || len(s.deferredUsers) > 0 {
			t.Fatalf("pull %d entered config retry", i)
		}
		applied := s.kernel.(appliedUsersProvider).AppliedUsers()
		if len(applied) != 1+i || !slices.Contains(applied, r3A) || slices.Contains(applied, r3X) {
			t.Fatal("incorrect applied users")
		}
		probe()
	}
	r3VLESS(t, spec.ServerPort, r3D.UUID, target)
	probe()
}

type observedRefresh struct {
	*xray.Xray
	onRefresh func()
}

func (k *observedRefresh) RefreshUserLimiters() {
	k.onRefresh()
	k.Xray.RefreshUserLimiters()
}

func TestServiceRejectsConflictingLimiterOwner(t *testing.T) {
	for _, mode := range []string{"cold", "delta", "full", "config-retry"} {
		t.Run(mode, func(t *testing.T) {
			cfg, n, target := r3LocalXray(t)
			s := New(cfg)
			s.wireKernelCallbacks()
			t.Cleanup(s.stopKernel)
			s.lastConfig = n
			n.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "plan_grace", MinTrigger: 1}
			s.applyDeviceLimitPolicy(n.DeviceLimitPolicy)
			b := model.UserSpec{ID: 2, UUID: r3A.UUID, DeviceLimit: 1, SpeedLimit: 1}
			desired := []model.UserSpec{r3A}
			if mode == "cold" {
				desired = append(desired, b)
			}
			// Xray bypasses lookup for unlimited users. Observe the actual
			// refresh boundary and assert the unlimited fast path as well.
			var callbacks atomic.Int32
			s.kernel = &observedRefresh{s.kernel.(*xray.Xray), func() {
				if s.speedTracker.GetLimiter(r3A.UUID) != nil || s.deviceLimit(r3A.UUID) != 0 {
					t.Error("rejected user's limiter reached live owner")
				}
				callbacks.Add(1)
			}}
			s.kernel.SetSpeedLimitFunc(func(id string) *rate.Limiter {
				if id == r3A.UUID {
					t.Error("unlimited owner unexpectedly requested a bucket")
				}
				return s.speedTracker.GetLimiter(id)
			})
			s.updateUserState(desired)
			if !s.startKernel(n, desired) {
				t.Fatal("cold start failed")
			}
			probe := r3VLESS(t, n.ServerPort, r3A.UUID, target)
			if mode != "cold" {
				callbacks.Store(0)
			}
			switch mode {
			case "delta":
				s.applyUserDelta(t.Context(), "add", []model.UserSpec{b})
			case "full":
				s.applyPushedUsers(t.Context(), []model.UserSpec{b, r3A})
			case "config-retry":
				next := n.Clone()
				next.KernelLogLevel = "warn"
				users := []model.UserSpec{b, r3A}
				s.applyPullResult(t.Context(), pullResult{config: next, configHash: computeConfigHash(next), users: users, userHash: computeUserHash(users)})
				if !s.configRetryPending {
					t.Fatal("failed candidate not held")
				}
			}
			applied := s.kernel.(appliedUsersProvider).AppliedUsers()
			if !slices.Equal(applied, []model.UserSpec{r3A}) || !s.usersRetryPending || callbacks.Load() == 0 || s.speedTracker.GetLimiter(r3A.UUID) != nil {
				t.Fatal("incumbent was not rebound to its own limits")
			}
			if n, hard, _ := s.deviceGateFunc(r3A.UUID); n != 0 || !hard {
				t.Fatal("unlimited incumbent was capped")
			}
			probe()
			r3VLESS(t, n.ServerPort, r3A.UUID, target)
		})
	}
}

func TestRESTReceiptSupersedesOnlyCommittedStreams(t *testing.T) {
	s, k, _ := newGateService(t)
	ctx := context.Background()
	old := s.lastConfig.Clone()
	old.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
	event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: old, Received: 3, IsCurrent: func() bool { return false }}
	s.applyPullResult(ctx, pullResult{config: s.lastConfig, configHash: s.lastConfigHash, configReceived: 3, usersReceived: 5})
	s.handleWSEvent(ctx, event)
	if s.devicePolicy.Load() != nil {
		t.Fatal("stale enable superseded newer REST config")
	}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 1}}, Received: 5, IsCurrent: event.IsCurrent})
	if len(s.lastUsers) != 1 || k.removeCalls != 1 {
		t.Fatal("304 incorrectly superseded queued removal")
	}
	s.applyPullResult(ctx, pullResult{users: s.lastUsers, userHash: s.lastUserHash, userEventSeq: s.userEventSeq.Load(), usersReceived: 6})
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "one"}}, Received: 6})
	if len(s.lastUsers) != 1 || s.lastUsers[0].ID != 2 {
		t.Fatal("stale grant superseded newer REST baseline")
	}
}

func TestAcceptedRESTRevocationSurvivesPartialRetryAndOlderWS(t *testing.T) {
	s, k, _ := newGateService(t)
	s.source = noopSource{}
	old := slices.Clone(s.lastUsers)
	desired := []model.UserSpec{old[1], {ID: 3, UUID: "bad"}}
	p := &partialKernel{fakeKernel: k.fakeKernel, fail: true}
	p.startErr = fmt.Errorf("failed candidate")
	s.kernel = p
	s.applyPullResult(t.Context(), pullResult{users: desired, userHash: computeUserHash(desired), usersReceived: 4})
	if !s.usersRetryPending || !slices.Equal(s.appliedState.Users, desired[:1]) {
		t.Fatal("partial revocation did not commit")
	}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUsers, Users: old, Received: 4})
	if !slices.Equal(s.lastUsers, desired) || !slices.Equal(p.AppliedUsers(), desired[:1]) {
		t.Fatal("older queued grant restored a revoked account")
	}
}

func TestLimitOwnerPrefersAppliedCredentialAcrossAliases(t *testing.T) {
	s, _, _ := newGateService(t)
	alias := model.UserSpec{ID: 2, UUID: "11111111-1111-4999-8111-111111111111", DeviceLimit: 1, SpeedLimit: 1}
	s.appliedState.Users = []model.UserSpec{r3A}
	for _, u := range [][]model.UserSpec{{alias, r3A}, {r3A, alias}, {alias}} {
		s.publishUserLimits(u)
		if s.speedTracker.HasLimits() || s.deviceLimit(alias.UUID) != 0 || s.deviceLimit(r3A.UUID) != 0 {
			t.Fatal("credential ownership leaked before transfer")
		}
	}
	s.noteAppliedUsers([]model.UserSpec{alias})
	if s.speedTracker.GetLimiter(alias.UUID) == nil || s.deviceLimit(alias.UUID) != 1 {
		t.Fatal("approved new owner did not receive its own limits")
	}
}
