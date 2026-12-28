package xray

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/protocol"
	xrayProxy "github.com/xtls/xray-core/proxy"
)

type blockedStart struct {
	ready  chan struct{}
	closed chan struct{}
	closes atomic.Int32
}

func (s *blockedStart) Start() error { <-s.ready; return nil }
func (s *blockedStart) Close() error {
	if s.closes.Add(1) == 1 {
		close(s.closed)
	}
	return nil
}

func TestStartTimeoutSingleOwner(t *testing.T) {
	inst := &blockedStart{ready: make(chan struct{}), closed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- startWithTimeout(inst, time.Millisecond) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) || inst.closes.Load() != 0 {
			t.Fatalf("premature close or wrong timeout: %v", err)
		}
	case <-time.After(time.Second):
		close(inst.ready)
		t.Fatal("Start timeout waited on core.Close")
	}
	close(inst.ready)
	select {
	case <-inst.closed:
		if inst.closes.Load() != 1 {
			t.Fatal("more than one timeout owner")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out core not recycled")
	}
}

func TestOrdinaryStatsReloadAndStop(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: removalUUID1}}
	x, mgr := newStatsBackedXray(t, users, newTestDispatcher())
	old := mustRegisterCounter(t, mgr, counterName(1, "uplink"))
	old.Add(100)
	x.GetUserTraffic(t.Context())
	old.Add(25)
	// Exercise Start with a real loopback-only replacement instance.
	if err := x.Start(vlessNode(freeTCPPort(t)), users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Stop)
	x.mu.Lock()
	var retired *sharedRealityGeneration
	for _, g := range x.drainingLDs {
		retired = g
	}
	x.mu.Unlock()
	if retired != nil {
		x.finishSharedRealityGeneration(retired)
	}
	traffic, _, _, err := x.GetUserTraffic(t.Context())
	if err != nil || traffic[1] != [2]int64{125, 0} {
		t.Fatalf("after swap: %v, %v", traffic, err)
	}
	x.Stop()
	traffic, _, _, err = x.GetUserTraffic(t.Context())
	if err != nil || traffic[1] != [2]int64{125, 0} {
		t.Fatalf("after stop: %v, %v", traffic, err)
	}
}

func TestOrdinaryAndSharedStopHarvestFinalCounters(t *testing.T) {
	for _, shared := range []bool{false, true} {
		x, mgr := newStatsBackedXray(t, []model.UserSpec{{ID: 7}}, newTestDispatcher())
		x.sharedLedger.Store(shared)
		mustRegisterCounter(t, mgr, counterName(7, "downlink")).Add(103)
		if shared {
			x.sharedRuntime = &sharedRealityRuntime{tasks: 1}
			x.mu.Lock()
			g := x.detachGenerationLocked()
			g.deadline = time.Now().Add(time.Millisecond)
			x.mu.Unlock()
		}
		x.Stop()
		x.Stop()
		for range 2 {
			traffic, _, _, err := x.GetUserTraffic(t.Context())
			if err != nil || traffic[7] != [2]int64{0, 103} || len(x.drainingLDs)+len(x.sharedRetired) != 0 {
				t.Fatalf("shared=%v, stop tail %v, err=%v", shared, traffic, err)
			}
		}
	}
}

func TestPartialAddAndUpdateRevokeBeforeRetry(t *testing.T) {
	for _, mode := range []string{"add", "update"} {
		t.Run(mode, func(t *testing.T) {
			x := newRemovalTestXray(t)
			original := model.UserSpec{ID: 1, UUID: removalUUID1}
			kept := model.UserSpec{ID: 2, UUID: removalUUID2}
			if err := x.Start(vlessNode(freeTCPPort(t)), []model.UserSpec{original, kept}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			bad := model.UserSpec{ID: 1, UUID: strings.Repeat("!", 40)}
			added := model.UserSpec{ID: 3, UUID: removalUUID3}
			var n int
			var err error
			if mode == "add" {
				n, err = x.AddUsers([]model.UserSpec{bad, added})
			} else {
				n, _, err = x.UpdateUsers([]model.UserSpec{bad, kept, added})
			}
			if n != 1 || err == nil || strings.Contains(err.Error(), bad.UUID) {
				t.Fatalf("partial add: %d %v", n, err)
			}
			if len(x.users) != 2 || x.users[0] != kept || x.users[1] != added {
				t.Fatal("bookkeeping contains failed account")
			}
			if _, err = x.limitDispatcher.Dispatch(vlessUserContext(t, 1, removalUUID1), removalDest); err == nil {
				t.Fatal("rotated old account admitted")
			}
			um, err := x.getUserManager()
			if err != nil || um.GetUser(t.Context(), userEmail(1)) != nil || um.GetUser(t.Context(), userEmail(3)) == nil {
				t.Fatalf("incorrect inbound users: %v", err)
			}
			good := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111114"}
			n, removed, err := x.UpdateUsers([]model.UserSpec{good, kept, added})
			if err != nil || n != 1 || removed != 0 || len(x.users) != 3 {
				t.Fatalf("retry: %d %d %v", n, removed, err)
			}
		})
	}
}

type failAddManager struct{ xrayProxy.UserManager }

func (failAddManager) AddUser(context.Context, *protocol.MemoryUser) error {
	return errors.New("injected failure")
}

func TestUserManagerAddErrorNotPublished(t *testing.T) {
	ld := newTestDispatcher()
	x, _ := newStatsBackedXray(t, nil, ld)
	x.protocol = "vless"
	x.nodeConfig = vlessNode(1)
	users := []model.UserSpec{{ID: 1, UUID: removalUUID1}, {ID: 2, UUID: removalUUID2}}
	n, _, err := x.applyUserChanges(failAddManager{}, users, users, nil)
	if n != 0 || err == nil || !strings.Contains(err.Error(), "user 1") || !strings.Contains(err.Error(), "user 2") || len(x.users) != 0 || len(ld.emailToUID) != 0 {
		t.Fatalf("unexpected partial result: n=%d err=%v", n, err)
	}
}
