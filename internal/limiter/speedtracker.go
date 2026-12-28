package limiter

import (
	"math"
	"sync"
	"sync/atomic"

	"golang.org/x/time/rate"
)

// SpeedTrackerLogCallback is called when bucket updates occur.
type SpeedTrackerLogCallback func(msg string)

// Published maps are immutable. Only the concurrency-safe token buckets are
// shared with existing connections and subsequent snapshots.
type speedSnapshot struct {
	byID      map[int]*rate.Limiter
	byUUID    map[string]*rate.Limiter
	hasLimits bool
}

type bucketOwner struct {
	uid  int
	uuid string
}

// The serving generation and a pending replacement can both hold the
// same unpublished bucket. Each binding owns one reference until commit.
type stagedBucket struct {
	bucket *rate.Limiter
	refs   int
}

// SpeedTracker manages one shared bandwidth bucket per limited user.
type SpeedTracker struct {
	limiter  *Limiter
	mu       sync.Mutex
	snapshot atomic.Pointer[speedSnapshot]
	staged   map[bucketOwner]*stagedBucket // private until the matching snapshot commits
	logFunc  SpeedTrackerLogCallback
}

// NewSpeedTracker creates a bucket manager for per-user bandwidth throttling.
func NewSpeedTracker(l *Limiter) *SpeedTracker {
	return &SpeedTracker{limiter: l}
}

// SetLogCallback registers a callback that runs after releasing both locks.
func (t *SpeedTracker) SetLogCallback(f SpeedTrackerLogCallback) {
	t.mu.Lock()
	t.logFunc = f
	t.mu.Unlock()
}

func bucketRate(mbps int64) (rate.Limit, int) {
	const bytesPerMbps = 1_000_000 / 8
	bps := int(min(mbps, int64(math.MaxInt/bytesPerMbps))) * bytesPerMbps
	return rate.Limit(bps), max(bps, 64*1024)
}

// Reconfigure without replenishing the tokens already spent by open writers.
func configureBucket(bucket *rate.Limiter, limit rate.Limit, burst int) *rate.Limiter {
	if bucket == nil {
		return rate.NewLimiter(limit, burst)
	}
	if bucket.Limit() != limit || bucket.Burst() != burst {
		bucket.SetLimit(limit)
		bucket.SetBurst(burst)
	}
	return bucket
}

// StageBucket gives the validator a private bucket before the new identity
// can authenticate. Never mutate the current owner's bucket on a candidate.
func (t *SpeedTracker) StageBucket(uid int, uuid string, speedLimit int64) *rate.Limiter {
	if uid <= 0 || uuid == "" || speedLimit <= 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := bucketOwner{uid, uuid}
	limit, burst := bucketRate(speedLimit)
	entry := t.staged[key]
	if entry == nil {
		if snap := t.snapshot.Load(); snap != nil {
			current := snap.byID[uid]
			if current != nil && current == snap.byUUID[uuid] && current.Limit() == limit && current.Burst() == burst {
				return current
			}
		}
		if t.staged == nil {
			t.staged = make(map[bucketOwner]*stagedBucket)
		}
		entry = &stagedBucket{}
		t.staged[key] = entry
	}
	entry.bucket = configureBucket(entry.bucket, limit, burst)
	entry.refs++
	return entry.bucket
}

// DiscardStagedBucket releases only this binding. A committed bucket no
// longer has a staging entry and is unaffected by a late release.
func (t *SpeedTracker) DiscardStagedBucket(uid int, uuid string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := bucketOwner{uid, uuid}
	if entry := t.staged[key]; entry != nil {
		entry.refs--
		if entry.refs <= 0 {
			delete(t.staged, key)
		}
	}
}

// UpdateBuckets serializes the entire read/build/publish sequence so that
// concurrent refreshes can never publish an older user list over a newer one.
func (t *SpeedTracker) UpdateBuckets() {
	t.mu.Lock()
	t.limiter.mu.RLock()
	prev := t.snapshot.Load()
	next := &speedSnapshot{
		byID:   make(map[int]*rate.Limiter),
		byUUID: make(map[string]*rate.Limiter),
	}
	for id, user := range t.limiter.users {
		if user.SpeedLimit <= 0 || user.UUID == "" {
			continue
		}
		key := bucketOwner{id, user.UUID}
		var bucket *rate.Limiter
		if entry := t.staged[key]; entry != nil {
			// All pending holders now share the published bucket.
			bucket = entry.bucket
			delete(t.staged, key)
		} else if prev != nil {
			bucket = prev.byID[id]
		}
		limit, burst := bucketRate(int64(user.SpeedLimit))
		bucket = configureBucket(bucket, limit, burst)
		next.byID[id] = bucket
		next.byUUID[user.UUID] = bucket
	}
	next.hasLimits = len(next.byUUID) > 0
	t.snapshot.Store(next)
	t.limiter.mu.RUnlock()
	logFunc := t.logFunc
	t.mu.Unlock()

	if logFunc != nil {
		logFunc("buckets updated")
	}
}

// GetLimiter is the per-connection hot path. An unlimited node skips even
// the UUID lookup, and readers never write back into a newer generation.
func (t *SpeedTracker) GetLimiter(uuid string) *rate.Limiter {
	snap := t.snapshot.Load()
	if snap == nil || !snap.hasLimits {
		return nil
	}
	return snap.byUUID[uuid]
}

// HasLimits reports whether any user has a published speed limit.
func (t *SpeedTracker) HasLimits() bool {
	snap := t.snapshot.Load()
	return snap != nil && snap.hasLimits
}

// LimitedUserCount returns the number of users with active speed limits.
func (t *SpeedTracker) LimitedUserCount() int {
	if snap := t.snapshot.Load(); snap != nil {
		return len(snap.byID)
	}
	return 0
}
