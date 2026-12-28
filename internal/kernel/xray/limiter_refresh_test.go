package xray

import (
	"errors"
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/features/bandwidth"
	"golang.org/x/time/rate"
)

func TestRefreshUserLimitersCollision(t *testing.T) {
	for _, mode := range []string{"cold", "add", "update"} {
		t.Run(mode, func(t *testing.T) {
			x := newRemovalTestXray(t)
			target := startTCPEcho(t)
			node := vlessNode(freeTCPPort(t))
			a := model.UserSpec{ID: 1, UUID: removalUUID1}
			b := model.UserSpec{ID: 2, UUID: a.UUID, SpeedLimit: 1, DeviceLimit: 1}
			desired := []model.UserSpec{a, b}
			limits := limiter.New()
			speed := limiter.NewSpeedTracker(limits)
			publish := func(users []model.UserSpec) {
				limits.UpdateUsers(users)
				speed.UpdateBuckets()
			}
			calls := 0
			x.SetSpeedLimitFunc(func(id string) *rate.Limiter {
				calls++
				return speed.GetLimiter(id)
			})
			if mode != "cold" {
				publish([]model.UserSpec{a})
				if err := x.Start(node, []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
					t.Fatal(err)
				}
			}
			// The control plane's speculative snapshot contains B's bucket.
			publish(desired)
			if speed.GetLimiter(a.UUID) == nil {
				t.Fatal("fixture did not expose the conflicting speed bucket")
			}
			calls = 0
			var err error
			switch mode {
			case "cold":
				err = x.Start(node, desired, kernel.TLSCert{})
				var partial interface{ PartialStart() bool }
				if !errors.As(err, &partial) || !partial.PartialStart() {
					t.Fatalf("expected partial cold start: %v", err)
				}
			case "add":
				_, err = x.AddUsers([]model.UserSpec{b})
			case "update":
				_, _, err = x.UpdateUsers([]model.UserSpec{b, a})
			}
			if err == nil || !slices.Equal(x.AppliedUsers(), []model.UserSpec{a}) {
				t.Fatalf("incorrect collision result: %v", err)
			}
			bm := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
			if bm.GetUserLimiter(userEmail(a.ID)) != nil || bm.GetUserLimiter(userEmail(b.ID)) != nil || calls != 0 {
				t.Fatalf("temporary UUID snapshot polluted the bandwidth manager, lookups=%d", calls)
			}
			// Confirm the validator's actual authentication path, not just
			// the email lookup table, still resolves the credential to A.
			conn := vlessDial(t, node.ServerPort, a.UUID, target)
			defer conn.Close()
			if err := conn.echo("owner"); err != nil {
				t.Fatal(err)
			}
			if linkStateOf(x.limitDispatcher, a.ID).indexed != 1 || linkStateOf(x.limitDispatcher, b.ID).indexed != 0 {
				t.Fatal("wrong validator owner")
			}
			publish(x.AppliedUsers())
			// Reproduce a preexisting stale manager entry. Reconciliation
			// must explicitly remove it, even when the limit is now zero.
			bm.SetUserLimiter(userEmail(a.ID), rate.NewLimiter(125000, 125000))
			x.RefreshUserLimiters()
			if bm.GetUserLimiter(userEmail(a.ID)) != nil || bm.GetUserLimiter(userEmail(b.ID)) != nil {
				t.Fatal("stale bucket after reconciliation")
			}
			if err := conn.echo("still-live"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRefreshUserLimitersAppliedChangesOnly(t *testing.T) {
	x := newRemovalTestXray(t)
	node := vlessNode(freeTCPPort(t))
	a := model.UserSpec{ID: 1, UUID: removalUUID1}
	k := model.UserSpec{ID: 2, UUID: removalUUID2, SpeedLimit: 3}
	d := model.UserSpec{ID: 3, UUID: removalUUID3, SpeedLimit: 4}
	rejected := model.UserSpec{ID: 4, UUID: a.UUID, SpeedLimit: 1}
	var lookups []string
	buckets := map[string]*rate.Limiter{
		k.UUID: rate.NewLimiter(375000, 375000),
		d.UUID: rate.NewLimiter(500000, 500000),
	}
	x.SetSpeedLimitFunc(func(id string) *rate.Limiter {
		lookups = append(lookups, id)
		return buckets[id]
	})
	if err := x.Start(node, []model.UserSpec{a, k}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	bm := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
	for _, mode := range []string{"add", "update"} {
		lookups = nil
		buckets[a.UUID] = rate.NewLimiter(125000, 125000) // belongs to the rejected row
		a.SpeedLimit += 2
		if mode == "add" {
			if added, err := x.AddUsers([]model.UserSpec{rejected, a, d}); err == nil || added != 1 {
				t.Fatalf("partial add: %d %v", added, err)
			}
			if !slices.Equal(lookups, []string{d.UUID}) {
				t.Fatal("add consulted a retained or ambiguous UUID")
			}
		} else {
			if added, removed, err := x.UpdateUsers([]model.UserSpec{rejected, k, d, a}); err == nil || added != 0 || removed != 0 {
				t.Fatalf("partial update: %d %d %v", added, removed, err)
			}
			if len(lookups) != 0 {
				t.Fatal("update consulted a retained or ambiguous UUID")
			}
		}
		own := bm.GetUserLimiter(userEmail(a.ID))
		if own == nil || own == buckets[a.UUID] || own.Limit() != rate.Limit(a.SpeedLimit*125000) || bm.GetUserLimiter(userEmail(k.ID)) != buckets[k.UUID] || bm.GetUserLimiter(userEmail(d.ID)) != buckets[d.UUID] || bm.GetUserLimiter(userEmail(rejected.ID)) != nil {
			t.Fatalf("incorrect %s limiter ownership", mode)
		}
		buckets[a.UUID] = rate.NewLimiter(own.Limit(), own.Burst())
		x.RefreshUserLimiters()
		if bm.GetUserLimiter(userEmail(a.ID)) != buckets[a.UUID] {
			t.Fatal("reconciliation did not restore shared bucket")
		}
	}
	// A legitimate transfer also must not borrow the old owner's bucket.
	successor := model.UserSpec{ID: 5, UUID: a.UUID}
	if added, removed, err := x.UpdateUsers([]model.UserSpec{k, d, successor}); err != nil || added != 1 || removed != 1 {
		t.Fatalf("transfer: %d %d %v", added, removed, err)
	}
	if bm.GetUserLimiter(userEmail(successor.ID)) != nil || bm.GetUserLimiter(userEmail(a.ID)) != nil {
		t.Fatal("transfer retained the previous UID's limiter")
	}
}
