package limiter

import (
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

func TestSpeedTracker_UpdateBuckets(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},  // 3 Mbps
		{ID: 2, UUID: "u2", SpeedLimit: 0, DeviceLimit: 0},  // unlimited
		{ID: 3, UUID: "u3", SpeedLimit: 10, DeviceLimit: 2}, // 10 Mbps
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	// User 1: 3 Mbps = 375000 bytes/sec
	b1 := st.GetLimiter("u1")
	if b1 == nil {
		t.Fatal("expected bucket for user 1")
	}
	expectedRate := float64(3 * 1000000 / 8)
	if float64(b1.Limit()) != expectedRate {
		t.Errorf("user 1 rate: got %v, want %v", float64(b1.Limit()), expectedRate)
	}
	// Burst should be max(bytesPerSec, 64KB) = max(375000, 65536) = 375000
	expectedBurst := 3 * 1000000 / 8
	if b1.Burst() != expectedBurst {
		t.Errorf("user 1 burst: got %v, want %v", b1.Burst(), expectedBurst)
	}

	// User 2: no speed limit, no bucket
	b2 := st.GetLimiter("u2")
	if b2 != nil {
		t.Fatal("expected no bucket for user 2")
	}

	// User 3: 10 Mbps = 1250000 bytes/sec
	b3 := st.GetLimiter("u3")
	if b3 == nil {
		t.Fatal("expected bucket for user 3")
	}
	expectedRate3 := float64(10 * 1000000 / 8)
	if float64(b3.Limit()) != expectedRate3 {
		t.Errorf("user 3 rate: got %v, want %v", float64(b3.Limit()), expectedRate3)
	}
	// Burst should be max(1250000, 64KB) = 1250000
	expectedBurst3 := 10 * 1000000 / 8
	if b3.Burst() != expectedBurst3 {
		t.Errorf("user 3 burst: got %v, want %v", b3.Burst(), expectedBurst3)
	}
}

func TestSpeedTracker_UpdateBuckets_PreservesExisting(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	b1 := st.GetLimiter("u1")
	if b1 == nil {
		t.Fatal("expected bucket for user 1")
	}

	// Update same user with different speed — should reuse same *rate.Limiter pointer
	users2 := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 5, DeviceLimit: 0},
	}
	l.UpdateUsers(users2)
	st.UpdateBuckets()

	b1After := st.GetLimiter("u1")
	if b1After == nil {
		t.Fatal("expected bucket for user 1 after update")
	}
	if b1 != b1After {
		t.Error("expected same rate.Limiter instance to be reused")
	}

	// Rate should be updated
	expectedRate := float64(5 * 1000000 / 8)
	if float64(b1After.Limit()) != expectedRate {
		t.Errorf("user 1 updated rate: got %v, want %v", float64(b1After.Limit()), expectedRate)
	}
}

func TestSpeedTracker_UpdateBuckets_RemovesUsers(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
		{ID: 2, UUID: "u2", SpeedLimit: 5, DeviceLimit: 0},
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	if st.GetLimiter("u1") == nil || st.GetLimiter("u2") == nil {
		t.Fatal("expected buckets for both users")
	}

	// Remove user 2
	users2 := []model.UserSpec{
		{ID: 1, UUID: "u1", SpeedLimit: 3, DeviceLimit: 0},
	}
	l.UpdateUsers(users2)
	st.UpdateBuckets()

	if st.GetLimiter("u1") == nil {
		t.Fatal("expected bucket for user 1")
	}
	if st.GetLimiter("u2") != nil {
		t.Error("expected no bucket for removed user 2")
	}
}

// Regression: log callback must not run while UpdateBuckets holds t.mu.Lock,
// otherwise callbacks that call LimitedUserCount() self-deadlock on RWMutex.
func TestSpeedTracker_UpdateBuckets_LogCallbackMayCallLimitedUserCount(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 1}})
	st.SetLogCallback(func(msg string) {
		_ = st.LimitedUserCount()
	})

	done := make(chan struct{})
	go func() {
		st.UpdateBuckets()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock: UpdateBuckets did not finish (log callback vs RWMutex)")
	}
}

func TestSpeedTrackerPublishesOnlyLimitedUsers(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	if st.HasLimits() || st.LimitedUserCount() != 0 || st.GetLimiter("a") != nil {
		t.Fatal("unexpected initial limits")
	}
	l.UpdateUsers([]model.UserSpec{
		{ID: 1, UUID: "a", SpeedLimit: 2},
		{ID: 2, UUID: "b"},
		{ID: 3, UUID: "c", SpeedLimit: -1},
		{ID: 4, SpeedLimit: 10},
	})
	st.UpdateBuckets()
	if !st.HasLimits() || st.LimitedUserCount() != 1 {
		t.Fatal("the first snapshot must include every addressable limited user before any lookup")
	}
	if st.GetLimiter("b") != nil || st.GetLimiter("c") != nil || st.GetLimiter("") != nil {
		t.Fatal("unexpected bucket")
	}
	original := st.GetLimiter("a")
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "a2", SpeedLimit: 4}})
	st.UpdateBuckets()
	if original == nil || st.GetLimiter("a") != nil || st.GetLimiter("a2") != original || original.Burst() != 500_000 {
		t.Fatal("UUID rotation must move and update the existing user's bucket")
	}
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "a2"}})
	st.UpdateBuckets()
	if st.HasLimits() || st.LimitedUserCount() != 0 || st.GetLimiter("a2") != nil {
		t.Fatal("unexpected limits after clearing the last speed limit")
	}
	if n := testing.AllocsPerRun(100, func() { _ = st.GetLimiter("a2") }); n != 0 {
		t.Fatalf("unlimited lookup allocated %v times", n)
	}
}

func TestSpeedTrackerConcurrentRefresh(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 1000 {
				if i%10 == 0 {
					st.UpdateBuckets()
				}
				if lim := st.GetLimiter("a"); lim != nil && lim.Limit() <= 0 {
					t.Error("non-positive rate")
					return
				}
			}
		})
	}
	for i := range 100 {
		l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "a", SpeedLimit: i % 4}})
		st.UpdateBuckets()
	}
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "a", SpeedLimit: 7}})
	st.UpdateBuckets()
	wg.Wait()
	if lim := st.GetLimiter("a"); lim == nil || lim.Limit() != 875_000 || lim.Burst() != 875_000 {
		t.Fatal("stale bucket after concurrent refresh")
	}
}

func TestSpeedTrackerStagedOwnerIsolation(t *testing.T) {
	users := New()
	st := NewSpeedTracker(users)
	publish := func(u model.UserSpec) { users.UpdateUsers([]model.UserSpec{u}); st.UpdateBuckets() }
	a := model.UserSpec{ID: 1, UUID: "same", SpeedLimit: 2}
	b := model.UserSpec{ID: 2, UUID: a.UUID, SpeedLimit: 1}
	publish(a)
	active := st.GetLimiter(a.UUID)
	candidate := st.StageBucket(b.ID, b.UUID, 1)
	if candidate == nil || candidate == active || candidate != st.StageBucket(b.ID, b.UUID, 1) {
		t.Fatal("candidate was shared across owners or not reused")
	}
	stagedRotation := st.StageBucket(a.ID, "new", 3)
	if stagedRotation == active || st.GetLimiter("new") != nil || st.GetLimiter(a.UUID) != active || active.Limit() != 250000 || st.LimitedUserCount() != 1 {
		t.Fatal("uncommitted identity changed published buckets")
	}
	st.DiscardStagedBucket(b.ID, b.UUID)
	if len(st.staged) != 2 {
		t.Fatal("first discard removed a second holder's bucket")
	}
	st.DiscardStagedBucket(b.ID, b.UUID)
	st.DiscardStagedBucket(a.ID, "new")
	if len(st.staged) != 0 || st.GetLimiter(a.UUID) != active || active.Limit() != 250000 {
		t.Fatal("discard touched current snapshot")
	}
	retry := st.StageBucket(b.ID, b.UUID, 1)
	if retry == candidate || retry == active {
		t.Fatal("discarded identity reused")
	}
	// Refreshing the incumbent must not expose or consume B's staging.
	publish(a)
	if st.GetLimiter(a.UUID) != active || len(st.staged) != 1 {
		t.Fatal("wrong owner promoted")
	}
	b.SpeedLimit = 4
	publish(b)
	if st.GetLimiter(b.UUID) != retry || len(st.staged) != 0 || retry.Limit() != 500000 || retry.Burst() != 500000 || active.Limit() != 250000 {
		t.Fatal("promotion did not reuse and update only the successor")
	}
	st.DiscardStagedBucket(b.ID, b.UUID)
	if st.GetLimiter(b.UUID) != retry {
		t.Fatal("late discard removed a committed bucket")
	}
}

func TestSpeedTrackerConcurrentStageAndCommit(t *testing.T) {
	users := New()
	st := NewSpeedTracker(users)
	b := model.UserSpec{ID: 2, UUID: "next", SpeedLimit: 1}
	bucket := st.StageBucket(b.ID, b.UUID, 1)
	if bucket == nil || st.HasLimits() || st.GetLimiter(b.UUID) != nil {
		t.Fatal("staged bucket was visible")
	}
	if !bucket.AllowN(time.Now(), bucket.Burst()) {
		t.Fatal("initial burst unavailable")
	}
	users.UpdateUsers([]model.UserSpec{b})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				if got := st.StageBucket(b.ID, b.UUID, 1); got != bucket {
					t.Error("split concurrent staged bucket")
					return
				}
				st.UpdateBuckets()
			}
		})
	}
	wg.Wait()
	if st.GetLimiter(b.UUID) != bucket || len(st.staged) != 0 {
		t.Fatal("promotion left a second bucket")
	}
	for _, limit := range []int{2, 1, 8} {
		b.SpeedLimit = limit
		users.UpdateUsers([]model.UserSpec{b})
		st.UpdateBuckets()
		if got := st.GetLimiter(b.UUID); got != bucket || got.Limit() != rate.Limit(limit*125000) || got.Burst() != limit*125000 {
			t.Fatal("hot update failed to reach original writer")
		}
	}
}

func TestSpeedTrackerFailedCandidateKeepsIncumbentBucket(t *testing.T) {
	users := New()
	st := NewSpeedTracker(users)
	k := model.UserSpec{ID: 7, UUID: "kept", SpeedLimit: 1}
	first := st.StageBucket(k.ID, k.UUID, 1)
	if first == nil || st.StageBucket(k.ID, k.UUID, 2) != first || first.Limit() != 250000 || first.Burst() != 250000 {
		t.Fatal("replacement did not reuse and tune the incumbent's private bucket")
	}
	st.DiscardStagedBucket(k.ID, k.UUID)
	if len(st.staged) != 1 || st.GetLimiter(k.UUID) != nil {
		t.Fatal("failed replacement discarded or published the incumbent's bucket")
	}
	users.UpdateUsers([]model.UserSpec{k})
	st.UpdateBuckets()
	if st.GetLimiter(k.UUID) != first || len(st.staged) != 0 || first.Limit() != 125000 || first.Burst() != 125000 {
		t.Fatal("restoring the incumbent split its existing writers from the published rate")
	}
	if st.StageBucket(k.ID, k.UUID, 1) != first || len(st.staged) != 0 {
		t.Fatal("exact published match allocated a private bucket")
	}
}
