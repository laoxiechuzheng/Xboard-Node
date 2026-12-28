package xray

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/bandwidth"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"golang.org/x/time/rate"
)

type handoverPlanGate interface {
	SetDevicePlanGateFunc(func(string, int) (int, bool, func()))
}

func TestHandoverBeforeServiceRefresh(t *testing.T) {
	for _, mode := range []string{"update", "add", "stale", "unlimited"} {
		t.Run(mode, func(t *testing.T) {
			x := newRemovalTestXray(t)
			node := vlessNode(freeTCPPort(t))
			target := startTCPEcho(t)
			a := model.UserSpec{ID: 1, UUID: removalUUID1}
			b := model.UserSpec{ID: 2, UUID: aliasUUID, SpeedLimit: 1, DeviceLimit: 1}
			if mode == "unlimited" {
				a.SpeedLimit = 3
				b.SpeedLimit = 0
			}
			users := limiter.New()
			st := limiter.NewSpeedTracker(users)
			x.SetSpeedBucketFuncs(st.StageBucket, st.DiscardStagedBucket)
			users.UpdateUsers([]model.UserSpec{a})
			st.UpdateBuckets()
			stale := rate.NewLimiter(3000000, 3000000)
			published := false
			x.SetSpeedLimitFunc(func(id string) *rate.Limiter {
				if !published && (mode == "stale" || mode == "unlimited") && id == b.UUID {
					return stale
				}
				return st.GetLimiter(id)
			})
			x.SetDeviceGateFunc(func(string) (int, bool, func()) { return 0, true, nil })
			gate, ok := any(x).(handoverPlanGate)
			if !ok {
				t.Fatal("missing plan-aware admission")
			}
			seen := make(chan int, 1)
			gate.SetDevicePlanGateFunc(func(id string, plan int) (int, bool, func()) {
				if id == b.UUID {
					select {
					case seen <- plan:
					default:
					}
				}
				return plan, true, nil
			})
			if err := x.Start(node, []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			bm := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
			if a.SpeedLimit == 0 && bm.GetUserLimiter(userEmail(a.ID)) != nil {
				t.Fatal("unexpected incumbent bucket")
			}
			if mode == "add" {
				if n, err := x.AddUsers([]model.UserSpec{{ID: a.ID, UUID: removalUUID3}, b}); err != nil || n != 2 {
					t.Fatalf("add=%d err=%v", n, err)
				}
			} else if n, r, err := x.UpdateUsers([]model.UserSpec{b}); err != nil || n != 1 || r != 1 {
				t.Fatalf("update=%d,%d err=%v", n, r, err)
			}
			if st.GetLimiter(b.UUID) != nil {
				t.Fatal("service fixture published successor early")
			}
			// Freeze the service snapshot through the first real login.
			bucket := bm.GetUserLimiter(userEmail(b.ID))
			if b.SpeedLimit == 0 {
				if bucket != nil {
					t.Fatal("unlimited successor inherited a bucket")
				}
			} else if bucket == nil || bucket == stale || bucket.Limit() != 125000 || bucket.Burst() != 125000 {
				t.Fatal("successor missing its own 1 Mbps bucket before service refresh")
			}
			if bm.GetUserLimiter(userEmail(a.ID)) != nil {
				t.Fatal("removed account still limited")
			}
			conn := vlessDial(t, node.ServerPort, b.UUID, target)
			defer conn.Close()
			if err := conn.echo("first-login"); err != nil {
				t.Fatal(err)
			}
			select {
			case plan := <-seen:
				if plan != b.DeviceLimit {
					t.Fatalf("first admission used plan %d", plan)
				}
			case <-time.After(time.Second):
				t.Fatal("initial admission skipped plan gate")
			}
			// The old snapshot says unlimited. The first connection must
			// already consume B's only device slot, before the final refresh.
			if release := x.limitDispatcher.testReserve(userEmail(b.ID), "192.0.2.2"); release != nil {
				release()
				t.Fatal("second source admitted using the old owner's quota")
			}
			gate.SetDevicePlanGateFunc(nil)
			release := x.limitDispatcher.testReserve(userEmail(b.ID), "192.0.2.2")
			if release == nil {
				t.Fatal("legacy gate not restored")
			}
			release()
			users.UpdateUsers(x.AppliedUsers())
			st.UpdateBuckets()
			published = true
			x.RefreshUserLimiters()
			if bm.GetUserLimiter(userEmail(b.ID)) != st.GetLimiter(b.UUID) || bucket != st.GetLimiter(b.UUID) {
				t.Fatal("shared bucket not restored")
			}
			if err := conn.echo("survived-refresh"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type handoverUserManager struct {
	xrayProxy.UserManager
	before func(*protocol.MemoryUser) error
}

func (um handoverUserManager) AddUser(ctx context.Context, u *protocol.MemoryUser) error {
	if err := um.before(u); err != nil {
		return err
	}
	return um.UserManager.AddUser(ctx, u)
}

func TestHandoverBindsBeforeAddAndRollsBackFailure(t *testing.T) {
	x := newRemovalTestXray(t)
	a := model.UserSpec{ID: 1, UUID: removalUUID1}
	b := model.UserSpec{ID: 2, UUID: removalUUID2, SpeedLimit: 1}
	users := limiter.New()
	st := limiter.NewSpeedTracker(users)
	x.SetSpeedBucketFuncs(st.StageBucket, st.DiscardStagedBucket)
	x.SetSpeedLimitFunc(st.GetLimiter)
	if err := x.Start(vlessNode(freeTCPPort(t)), []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	um, err := x.getUserManager()
	if err != nil {
		t.Fatal(err)
	}
	bm := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
	attempts := 0
	var rejected *rate.Limiter
	probe := handoverUserManager{um, func(u *protocol.MemoryUser) error {
		attempts++
		if bucket := bm.GetUserLimiter(u.Email); bucket == nil || bucket.Limit() != 125000 {
			t.Error("validator received account before limiter binding")
		}
		if attempts == 1 {
			rejected = bm.GetUserLimiter(u.Email)
			return errors.New("injected registration failure")
		}
		return nil
	}}
	desired := []model.UserSpec{a, b}
	if n, _, err := x.applyUserChanges(probe, desired, desired[1:], nil); n != 0 || err == nil || bm.GetUserLimiter(userEmail(b.ID)) != nil {
		t.Fatal("failed add retained bucket")
	}
	if n, _, err := x.applyUserChanges(probe, desired, desired[1:], nil); n != 1 || err != nil || bm.GetUserLimiter(userEmail(b.ID)) == nil || attempts != 2 {
		t.Fatal("retry failed to publish a limited user")
	}
	accepted := bm.GetUserLimiter(userEmail(b.ID))
	if rejected == nil || accepted == rejected {
		t.Fatal("rejected prebinding was not discarded")
	}
	users.UpdateUsers(x.AppliedUsers())
	st.UpdateBuckets()
	if st.GetLimiter(b.UUID) != accepted {
		t.Fatal("retry bucket was not promoted")
	}
}

func TestHandoverFailedStartDiscardsCandidate(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	x := newRemovalTestXray(t)
	users := limiter.New()
	st := limiter.NewSpeedTracker(users)
	a := model.UserSpec{ID: 1, UUID: removalUUID1, SpeedLimit: 2}
	b := model.UserSpec{ID: 2, UUID: aliasUUID, SpeedLimit: 1}
	users.UpdateUsers([]model.UserSpec{a})
	st.UpdateBuckets()
	x.SetSpeedLimitFunc(st.GetLimiter)
	var candidate *rate.Limiter
	x.SetSpeedBucketFuncs(func(uid int, id string, mbps int64) *rate.Limiter {
		candidate = st.StageBucket(uid, id, mbps)
		return candidate
	}, st.DiscardStagedBucket)
	if err := x.Start(vlessNode(freeTCPPort(t)), []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	current := st.GetLimiter(a.UUID)
	if err := x.Start(vlessNode(occupied.Addr().(*net.TCPAddr).Port), []model.UserSpec{b}, kernel.TLSCert{}); err == nil || candidate == nil {
		t.Fatal("failed replacement did not exercise staged binding")
	}
	manager := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
	if current == nil || manager.GetUserLimiter(userEmail(a.ID)) != current || st.GetLimiter(a.UUID) != current || st.GetLimiter(b.UUID) != nil || current.Limit() != 250000 {
		t.Fatal("failed replacement touched incumbent limits")
	}
	if bucket := st.StageBucket(b.ID, b.UUID, int64(b.SpeedLimit)); bucket == candidate {
		t.Fatal("failed replacement left a private bucket behind")
	}
	st.DiscardStagedBucket(b.ID, b.UUID)
}

func TestHandoverAfterPreRevocation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		uid, speed int
	}{
		{"different-owner", 3, 1},
		{"same-rate-different-owner", 3, 8},
		{"same-owner-different-rate", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newRemovalTestXray(t)
			users := limiter.New()
			st := limiter.NewSpeedTracker(users)
			x.SetSpeedLimitFunc(st.GetLimiter)
			x.SetSpeedBucketFuncs(st.StageBucket, st.DiscardStagedBucket)
			a := model.UserSpec{ID: 1, UUID: removalUUID1, SpeedLimit: 8}
			k := model.UserSpec{ID: 2, UUID: removalUUID2}
			b := model.UserSpec{ID: tc.uid, UUID: a.UUID, SpeedLimit: tc.speed}
			old := []model.UserSpec{a, k}
			users.UpdateUsers(old)
			st.UpdateBuckets()
			if err := x.Start(vlessNode(freeTCPPort(t)), old, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			active := st.GetLimiter(a.UUID)
			if active == nil || bandwidthManager(x.instance).GetUserLimiter(userEmail(a.ID)) != active {
				t.Fatal("incumbent did not use its published bucket")
			}
			// Revoke A without publishing K. The UUID still resolves to A,
			// but the kernel's previous user list no longer contains A.
			if _, removed, err := x.UpdateUsers([]model.UserSpec{k}); err != nil || removed != 1 {
				t.Fatalf("pre-revoke: %d %v", removed, err)
			}
			if err := x.Start(vlessNode(freeTCPPort(t)), []model.UserSpec{k, b}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			bm := bandwidthManager(x.instance)
			first := bm.GetUserLimiter(userEmail(b.ID))
			if first == nil || first == active || first.Limit() != rate.Limit(b.SpeedLimit*125000) || first.Burst() != b.SpeedLimit*125000 {
				t.Fatal("first writer inherited a stale owner or rate")
			}
			if st.GetLimiter(b.UUID) != active || active.Limit() != 1000000 {
				t.Fatal("candidate changed the published owner before commit")
			}
			users.UpdateUsers(x.AppliedUsers())
			st.UpdateBuckets()
			x.RefreshUserLimiters()
			if st.GetLimiter(b.UUID) != first || bm.GetUserLimiter(userEmail(b.ID)) != first {
				t.Fatal("publication split the first and subsequent writers")
			}
		})
	}
}

func TestHandoverFailedReplacementKeepsIncumbentBucket(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	x := newRemovalTestXray(t)
	users := limiter.New()
	st := limiter.NewSpeedTracker(users)
	x.SetSpeedLimitFunc(st.GetLimiter)
	x.SetSpeedBucketFuncs(st.StageBucket, st.DiscardStagedBucket)
	k := model.UserSpec{ID: 2, UUID: removalUUID2}
	old := []model.UserSpec{{ID: 1, UUID: removalUUID1}, k}
	users.UpdateUsers(old)
	st.UpdateBuckets()
	node := vlessNode(freeTCPPort(t))
	if err := x.Start(node, old, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	k.SpeedLimit = 1
	if _, removed, err := x.UpdateUsers([]model.UserSpec{k}); err != nil || removed != 1 {
		t.Fatalf("pre-revoke: %d %v", removed, err)
	}
	bm := bandwidthManager(x.instance)
	first := bm.GetUserLimiter(userEmail(k.ID))
	if first == nil || first.Limit() != 125000 || st.GetLimiter(k.UUID) != nil {
		t.Fatal("expected a private 1 Mbps bucket on the old listener")
	}
	conn := vlessDial(t, node.ServerPort, k.UUID, startTCPEcho(t))
	defer conn.Close()
	if err := conn.echo("before-replacement"); err != nil {
		t.Fatal(err)
	}
	busy := vlessNode(occupied.Addr().(*net.TCPAddr).Port)
	if err := x.Start(busy, []model.UserSpec{k}, kernel.TLSCert{}); err == nil {
		t.Fatal("replacement started on an occupied port")
	}
	users.UpdateUsers(x.AppliedUsers())
	st.UpdateBuckets()
	x.RefreshUserLimiters()
	if st.GetLimiter(k.UUID) != first || bm.GetUserLimiter(userEmail(k.ID)) != first {
		t.Fatal("failed replacement split the incumbent's live and new writers")
	}
	if err := conn.echo("after-rollback"); err != nil {
		t.Fatal(err)
	}
}
