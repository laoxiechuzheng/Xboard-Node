package service

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/uuid"
	"golang.org/x/time/rate"
)

func TestRejectedCipherKeepsAppliedLimits(t *testing.T) {
	cfg, n, _ := r3LocalXray(t)
	cfg.Panel.NodeType = "shadowsocks"
	n.Protocol = "shadowsocks"
	n.Cipher = "2022-blake3-aes-256-gcm"
	n.ServerKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	n.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "plan_grace", MinTrigger: 1}
	users := []model.UserSpec{
		{ID: 1, UUID: "0123456789abcdef1111111111111111", SpeedLimit: 2, DeviceLimit: 2},
		{ID: 2, UUID: "0123456789abcdef2222222222222222", SpeedLimit: 3, DeviceLimit: 3},
	}
	s := New(cfg)
	t.Cleanup(s.stopKernel)
	s.wireKernelCallbacks()
	s.lastConfig = n
	s.applyDeviceLimitPolicy(n.DeviceLimitPolicy)
	s.updateUserState(users)
	bound := map[string]*rate.Limiter{}
	s.kernel.SetSpeedLimitFunc(func(id string) *rate.Limiter {
		bound[id] = s.speedTracker.GetLimiter(id)
		return bound[id]
	})
	if !s.startKernel(n, users) {
		t.Fatal("failed to start AES-256")
	}
	a, k := s.speedTracker.GetLimiter(users[0].UUID), s.speedTracker.GetLimiter(users[1].UUID)
	if a == nil || k == nil || a == k {
		t.Fatal("missing initial buckets")
	}
	candidate := n.Clone()
	candidate.Cipher = "2022-blake3-aes-128-gcm"
	candidate.ServerKey = base64.StdEncoding.EncodeToString(make([]byte, 16))
	for range 2 {
		clear(bound)
		s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: candidate})
		applied := s.kernel.(appliedUsersProvider).AppliedUsers()
		if !s.configRetryPending || !s.kernel.IsRunning() || len(applied) != 2 || s.appliedState.Config.Cipher != n.Cipher {
			t.Fatal("failed switch lost incumbent")
		}
		for i, u := range users {
			bucket := []*rate.Limiter{a, k}[i]
			limit, hard, _ := s.deviceGateFunc(u.UUID)
			if !slices.Contains(applied, u) || !hard || limit != u.DeviceLimit || s.speedTracker.GetLimiter(u.UUID) != bucket || bound[u.UUID] != bucket || bucket.Limit() != rate.Limit(125000*u.SpeedLimit) {
				t.Fatalf("lost applied limits for UID %d", u.ID)
			}
		}
	}
}

// Pause the service between Xray publishing the new grant and noteAppliedUsers.
// No service snapshot refresh is possible until the first connection finishes.
type pausedHandover struct {
	*xray.Xray
	updated, release chan struct{}
	admission        chan int
	staged           *rate.Limiter
	pause            sync.Once
}

func (k *pausedHandover) SetSpeedBucketFuncs(stage func(int, string, int64) *rate.Limiter, discard func(int, string)) {
	k.Xray.SetSpeedBucketFuncs(func(uid int, uuid string, speed int64) *rate.Limiter {
		bucket := stage(uid, uuid, speed)
		if uid == 2 {
			k.staged = bucket
		}
		return bucket
	}, discard)
}

func (k *pausedHandover) UpdateUsers(users []model.UserSpec) (int, int, error) {
	a, r, err := k.Xray.UpdateUsers(users)
	k.pause.Do(func() { close(k.updated); <-k.release })
	return a, r, err
}

func (k *pausedHandover) SetDevicePlanGateFunc(fn func(string, int) (int, bool, func())) {
	k.Xray.SetDevicePlanGateFunc(func(id string, plan int) (int, bool, func()) {
		n, hard, reject := fn(id, plan)
		if hard && reject != nil && id != r3A.UUID {
			select {
			case k.admission <- n:
			default:
			}
		}
		return n, hard, reject
	})
}

func TestFirstAdmissionDuringServiceHandover(t *testing.T) {
	cfg, n, target := r3LocalXray(t)
	s := New(cfg)
	k := &pausedHandover{Xray: s.kernel.(*xray.Xray), updated: make(chan struct{}), release: make(chan struct{}), admission: make(chan int, 1)}
	s.kernel = k
	t.Cleanup(s.stopKernel)
	s.wireKernelCallbacks()
	s.lastConfig = n
	s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "plan_grace", Grace: 1, MinTrigger: 1})
	s.updateUserState([]model.UserSpec{r3A})
	if !s.startKernel(n, s.lastUsers) {
		t.Fatal("start failed")
	}
	b := model.UserSpec{ID: 2, UUID: "11111111-1111-4999-8111-111111111111", SpeedLimit: 1, DeviceLimit: 2}
	done := make(chan struct{})
	go func() { defer close(done); s.applyPushedUsers(t.Context(), []model.UserSpec{b}) }()
	resume := sync.OnceFunc(func() {
		close(k.release)
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("update stuck")
		}
	})
	defer resume()
	select {
	case <-k.updated:
	case <-time.After(4 * time.Second):
		t.Fatal("missing handover")
	}
	if s.speedTracker.GetLimiter(b.UUID) != nil || !slices.Equal(k.AppliedUsers(), []model.UserSpec{b}) {
		t.Fatal("handover barrier not in effect")
	}
	id, err := uuid.ParseString(b.UUID)
	if err != nil {
		t.Fatal("invalid identity fixture")
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", n.ServerPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	header := append([]byte{0}, id.Bytes()...)
	header = binary.BigEndian.AppendUint16(append(header, 0, 1), uint16(target.Port))
	header = append(append(header, 1), target.IP.To4()...)
	// 192 KiB exceeds a 1 Mbps token bucket's initial 125000 byte burst.
	const size = 192 << 10
	start := time.Now()
	if _, err = conn.Write(append(header, make([]byte, size)...)); err != nil {
		t.Fatal(err)
	}
	if _, err = io.CopyN(io.Discard, conn, size+2); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("first stream escaped bandwidth limit (%v)", elapsed)
	}
	select {
	case got := <-k.admission:
		if got != b.DeviceLimit+1 {
			t.Fatalf("wrong plan on first admission: %d", got)
		}
	default:
		t.Fatal("first admission missed plan-aware gate")
	}
	first := k.staged
	resume()
	if first == nil || first != s.speedTracker.GetLimiter(b.UUID) {
		t.Fatal("first stream did not retain the published bucket")
	}
	probe := r3VLESS(t, n.ServerPort, b.UUID, target)
	b.SpeedLimit = 3
	s.applyPushedUsers(t.Context(), []model.UserSpec{b})
	if first != s.speedTracker.GetLimiter(b.UUID) || first.Limit() != 375000 {
		t.Fatal("first stream did not receive the new speed")
	}
	probe()
	if _, err := conn.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 42 {
		t.Fatal("first stream lost after rate change")
	}
}
