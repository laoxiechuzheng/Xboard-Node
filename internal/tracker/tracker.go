package tracker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// snapshot is an immutable point-in-time view of tracker state.
// It is swapped atomically so readers never block writers.
type snapshot struct {
	aliveHash func() string           // computed at most once, shared by both channels
	aliveIPs  map[int]map[string]bool // userID → set of source IPs
	online    map[int]int             // userID → distinct IP count
	connCount int
	inSpeed   int64
	outSpeed  int64
}

// AliveChannel identifies a reporting destination with its own deduplication
// and retry state. Neither channel can acknowledge a report for the other.
type AliveChannel uint8

const (
	ChannelREST AliveChannel = iota
	ChannelWS
	aliveChannels
)

type aliveReportState struct {
	mu          sync.Mutex
	lastHash    string
	wasNonEmpty bool
	lastSentAt  time.Time
	seq         uint64
	dirty       bool
}

// Tracker computes per-user traffic deltas from cumulative counters
// provided by the kernel, and accumulates totals for panel reporting.
//
// Architecture: the kernel maintains per-user atomic counters and IP sets.
// Each tick, the service calls Process() with cumulative per-user traffic.
// Tracker computes deltas against the previous cycle's values — O(users),
// not O(connections).
//
// Process publishes immutable snapshots. Reporting and traffic accounting
// use independent locks, so serializing IPs does not delay accounting.
type Tracker struct {
	mu sync.Mutex

	// lastSeen stores the cumulative traffic from the previous Process() call.
	// Protected by mu — only written by Process.
	lastSeen map[int][2]int64 // userID → [upload, download] cumulative

	// pending accumulates deltas between flushes.
	// Protected by mu — written by Process, drained by FlushTraffic.
	pendingTraffic map[int][2]int64

	// live holds the current snapshot, swapped atomically.
	// Readers load this pointer without any lock.
	live atomic.Pointer[snapshot]

	alive        [aliveChannels]aliveReportState
	lastSampleAt time.Time
	missed       map[int]uint8
}

func New() *Tracker {
	t := &Tracker{
		lastSeen:       make(map[int][2]int64),
		pendingTraffic: make(map[int][2]int64),
		missed:         make(map[int]uint8),
	}
	// Publish initial empty snapshot.
	t.live.Store(&snapshot{
		aliveHash: func() string { return "" },
		aliveIPs:  make(map[int]map[string]bool),
		online:    make(map[int]int),
	})
	return t
}

// Process computes per-user traffic deltas from cumulative kernel counters.
// Also stores alive IPs and connection count. O(users).
//
// This is the only writer to lastSeen.
// After computing deltas, it publishes a new snapshot for lock-free reads.
func (t *Tracker) Process(
	cumTraffic map[int][2]int64,
	kernelAliveIPs map[int]map[string]bool,
	connCount int,
) {
	t.processAt(time.Now(), cumTraffic, kernelAliveIPs, connCount)
}

func (t *Tracker) processAt(now time.Time, cumTraffic map[int][2]int64, kernelAliveIPs map[int]map[string]bool, connCount int) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var cycleIn, cycleOut int64

	for uid, cum := range cumTraffic {
		prev := t.lastSeen[uid]
		deltaUp := cum[0] - prev[0]
		deltaDown := cum[1] - prev[1]

		// Guard against counter reset (kernel restart).
		if deltaUp < 0 {
			deltaUp = cum[0]
		}
		if deltaDown < 0 {
			deltaDown = cum[1]
		}

		t.lastSeen[uid] = cum

		if deltaUp > 0 || deltaDown > 0 {
			cur := t.pendingTraffic[uid]
			cur[0] += deltaUp
			cur[1] += deltaDown
			t.pendingTraffic[uid] = cur

			cycleOut += deltaUp
			cycleIn += deltaDown
		}
	}

	// Only retire a baseline after both cumulative counters and live IPs
	// have been absent. Already accrued traffic must remain reportable.
	for uid := range t.lastSeen {
		_, counted := cumTraffic[uid]
		_, live := kernelAliveIPs[uid]
		if counted || live {
			delete(t.missed, uid)
			continue
		}
		t.missed[uid]++
		if t.missed[uid] > 10 {
			delete(t.lastSeen, uid)
			delete(t.missed, uid)
		}
	}

	var inSpeed, outSpeed int64
	if elapsed := now.Sub(t.lastSampleAt).Seconds(); !t.lastSampleAt.IsZero() && elapsed >= 0.1 {
		inSpeed = int64(float64(cycleIn) / elapsed)
		outSpeed = int64(float64(cycleOut) / elapsed)
	}
	t.lastSampleAt = now

	// Compute online from alive IPs.
	online := make(map[int]int, len(kernelAliveIPs))
	for uid, ips := range kernelAliveIPs {
		online[uid] = len(ips)
	}

	// Publish new snapshot (readers will see this atomically).
	t.live.Store(&snapshot{
		aliveHash: sync.OnceValue(func() string { return calcAliveIPsHash(kernelAliveIPs) }),
		aliveIPs:  kernelAliveIPs, // kernel provides fresh copy each tick
		online:    online,
		connCount: connCount,
		inSpeed:   inSpeed,
		outSpeed:  outSpeed,
	})
}

// FlushTraffic returns accumulated per-user traffic and resets the pending buffer.
func (t *Tracker) FlushTraffic() map[int][2]int64 {
	t.mu.Lock()
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	t.mu.Unlock()
	return data
}

// RestoreTraffic adds traffic back (used when push to panel fails).
func (t *Tracker) RestoreTraffic(data map[int][2]int64) {
	t.mu.Lock()
	for uid, d := range data {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
	t.mu.Unlock()
}

// HasTraffic returns true if there is accumulated traffic to report.
func (t *Tracker) HasTraffic() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pendingTraffic) > 0
}

// FlushAliveIPs keeps the original single-channel REST API.
func (t *Tracker) FlushAliveIPs() map[int][]string {
	data, _ := t.FlushAliveIPsFor(ChannelREST)
	return data
}

// FlushAliveIPsFor returns nil only when no report is due. A non-nil empty
// map explicitly clears a previously reported set of devices.
func (t *Tracker) FlushAliveIPsFor(ch AliveChannel) (map[int][]string, uint64) {
	return t.flushAliveIPs(ch, false)
}

// ForceAliveIPsFor publishes even an unchanged or empty snapshot on reconnect.
func (t *Tracker) ForceAliveIPsFor(ch AliveChannel) (map[int][]string, uint64) {
	return t.flushAliveIPs(ch, true)
}

func (t *Tracker) flushAliveIPs(ch AliveChannel, force bool) (map[int][]string, uint64) {
	state := &t.alive[ch]
	state.mu.Lock()
	defer state.mu.Unlock()

	s := t.live.Load()
	hash := s.aliveHash()
	nonEmpty := len(s.aliveIPs) > 0
	now := time.Now()
	keepAlive := nonEmpty && now.Sub(state.lastSentAt) >= 180*time.Second
	if !force && !state.dirty && !keepAlive && nonEmpty == state.wasNonEmpty && hash == state.lastHash {
		return nil, 0
	}
	state.seq++
	state.lastHash, state.wasNonEmpty, state.lastSentAt = hash, nonEmpty, now
	state.dirty = false
	return s.copyAliveIPs(), state.seq
}

// MarkAliveRetry retries only the latest report, using live data at the next
// flush. An older failure must never restore disconnected IPs or supersede a
// newer report. Sequence zero represents a skipped report.
func (t *Tracker) MarkAliveRetry(ch AliveChannel, seq uint64) {
	state := &t.alive[ch]
	state.mu.Lock()
	if seq != 0 && seq == state.seq {
		state.dirty = true
	}
	state.mu.Unlock()
}

// SnapshotAliveIPs returns a caller-owned copy without affecting deduplication.
func (t *Tracker) SnapshotAliveIPs() map[int][]string {
	return t.live.Load().copyAliveIPs()
}

func (s *snapshot) copyAliveIPs() map[int][]string {
	out := make(map[int][]string, len(s.aliveIPs))
	for uid, ips := range s.aliveIPs {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		out[uid] = list
	}
	return out
}

// calcAliveIPsHash computes a deterministic hash for change detection.
func calcAliveIPsHash(aliveIPs map[int]map[string]bool) string {
	if len(aliveIPs) == 0 {
		return ""
	}

	h := sha256.New()

	// Sort user IDs for consistent hashing
	userIDs := make([]int, 0, len(aliveIPs))
	for uid := range aliveIPs {
		userIDs = append(userIDs, uid)
	}
	sort.Ints(userIDs)

	for _, uid := range userIDs {
		ips := aliveIPs[uid]
		// Sort IPs for consistent hashing
		ipList := make([]string, 0, len(ips))
		for ip := range ips {
			ipList = append(ipList, ip)
		}
		sort.Strings(ipList)

		// Frame variable-length addresses so adjacent IPs cannot collide.
		var header [16]byte
		binary.BigEndian.PutUint64(header[:8], uint64(uid))
		binary.BigEndian.PutUint64(header[8:], uint64(len(ipList)))
		h.Write(header[:])
		for _, ip := range ipList {
			h.Write([]byte(ip))
			h.Write([]byte{0})
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// CurrentOnline returns a snapshot copy of user_id → device count (distinct IPs).
// Lock-free: reads from live snapshot.
func (t *Tracker) CurrentOnline() map[int]int {
	s := t.live.Load()
	cp := make(map[int]int, len(s.online))
	for k, v := range s.online {
		cp[k] = v
	}
	return cp
}

// LogStats logs current tracking statistics.
// Lock-free: reads from live snapshot.
func (t *Tracker) LogStats() {
	s := t.live.Load()
	nlog.TrackerStats(s.connCount, len(s.online))
}

// ActiveConnections returns the last observed active connection count.
// Lock-free: reads from live snapshot.
func (t *Tracker) ActiveConnections() int {
	return t.live.Load().connCount
}

// TotalConnections is deprecated — no longer tracked per-connection.
// Returns 0 for backward compatibility.
func (t *Tracker) TotalConnections() int64 {
	return 0
}

// InboundSpeed returns the last observed inbound (download) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) InboundSpeed() int64 {
	return t.live.Load().inSpeed
}

// OutboundSpeed returns the last observed outbound (upload) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) OutboundSpeed() int64 {
	return t.live.Load().outSpeed
}
