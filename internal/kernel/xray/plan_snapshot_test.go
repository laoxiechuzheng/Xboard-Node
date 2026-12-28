package xray

import (
	"sync/atomic"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestLedgerPlanUpgradeBeforeEnforcement(t *testing.T) {
	x := New(config.KernelConfig{})
	ld, _ := newRemovalTestDispatcher()
	user := model.UserSpec{ID: 1, UUID: removalUUID1, DeviceLimit: 1}
	x.configureDispatcher(ld, nil, []model.UserSpec{user})
	defer ld.ResetConns()
	var enabled atomic.Bool
	var rejected atomic.Int32
	x.SetDevicePlanGateFunc(func(_ string, plan int) (int, bool, func()) {
		if !enabled.Load() {
			return 0, true, nil
		}
		return plan, true, func() { rejected.Add(1) }
	})
	if _, err := ld.Dispatch(ledgerContext(t, "192.0.2.1"), removalDest); err != nil {
		t.Fatal(err)
	}

	// Hold the user's lock until the second dispatcher call has already
	// copied its identity. The pending root is reserved under d.mu.RLock.
	refs := x.ledger.lockUser(user.ID)
	locked := true
	defer func() {
		if locked {
			refs.mu.Unlock()
		}
	}()
	result := make(chan error, 1)
	ctx := ledgerContext(t, "192.0.2.2")
	go func() { _, err := ld.Dispatch(ctx, removalDest); result <- err }()
	waitFor(t, "identity copied before acquiring ledger lock", func() bool { return ld.pending.Load() == 1 })
	user.DeviceLimit = 0
	x.configureDispatcher(ld, nil, []model.UserSpec{user})
	enabled.Store(true)
	refs.mu.Unlock()
	locked = false
	if err := <-result; err != nil || rejected.Load() != 0 {
		t.Fatalf("upgraded user rejected: %v, callbacks=%d", err, rejected.Load())
	}
	if ips, n := ld.GetConnectionState(); n != 2 || len(ips[1]) != 2 {
		t.Fatalf("missing admitted source: %v %d", ips, n)
	}
}

func TestLedgerPlanRecheckAroundPolicy(t *testing.T) {
	for _, scenario := range []string{"upgrade", "aba", "revoked", "rotated", "readded", "churn", "churn-revocation", "stable-reject", "unrelated"} {
		t.Run(scenario, func(t *testing.T) {
			x := New(config.KernelConfig{})
			ld, inner := newRemovalTestDispatcher()
			user := model.UserSpec{ID: 1, UUID: removalUUID1, DeviceLimit: 1}
			publish := func(plan int) {
				user.DeviceLimit = plan
				x.configureDispatcher(ld, nil, []model.UserSpec{user})
			}
			publish(1)
			defer ld.ResetConns()
			// A bare reservation keeps the first IP present without
			// involving a link close in the revocation barrier.
			release := ld.testReserve(userEmail(1), "192.0.2.1")
			defer release()
			var calls, rejects int
			x.SetDevicePlanGateFunc(func(_ string, plan int) (int, bool, func()) {
				calls++
				switch scenario {
				case "upgrade":
					if calls == 1 {
						publish(0)
					}
				case "aba":
					if calls == 1 {
						publish(0)
						publish(1)
					} else {
						return 0, true, nil
					}
				case "revoked":
					x.configureDispatcher(ld, nil, nil)
				case "readded":
					x.configureDispatcher(ld, nil, nil)
					publish(1)
				case "rotated":
					user.UUID = removalUUID2
					publish(0)
				case "churn", "churn-revocation":
					if calls > 3 {
						return 0, true, nil
					}
					if calls == 3 && scenario == "churn-revocation" {
						x.configureDispatcher(ld, nil, nil)
					} else {
						publish(1 - plan)
					}
				case "unrelated":
					x.configureDispatcher(ld, nil, []model.UserSpec{user, {ID: 2, UUID: removalUUID2, DeviceLimit: calls}})
				case "stable-reject":
					if calls == 1 {
						publish(0)
						publish(1)
					}
				}
				return plan, true, func() { ld.GetConnectionState(); rejects++ }
			})
			_, err := ld.Dispatch(ledgerContext(t, "192.0.2.2"), removalDest)
			wantRevoked := scenario == "revoked" || scenario == "rotated" || scenario == "readded" || scenario == "churn-revocation"
			wantRejects := 0
			if scenario == "stable-reject" || scenario == "unrelated" {
				wantRejects = 1
			}
			if (err != nil) != (wantRevoked || wantRejects == 1) || rejects != wantRejects {
				t.Fatalf("err=%v calls=%d rejection callbacks=%d", err, calls, rejects)
			}
			if wantRevoked && inner.dispatched.Load() != 0 {
				t.Fatal("stale identity reached the inner dispatcher")
			}
			wantCalls := 1
			switch scenario {
			case "upgrade", "aba", "stable-reject":
				wantCalls = 2
			case "churn", "churn-revocation":
				wantCalls = 3
			}
			if calls != wantCalls {
				t.Fatalf("policy calls=%d want=%d", calls, wantCalls)
			}
		})
	}
}
