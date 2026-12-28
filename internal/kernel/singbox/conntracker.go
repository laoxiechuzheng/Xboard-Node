package singbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/audit"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Each SingBox owns one ledger for its lifetime. A retiring connection
// continues writing to the same counters and IP references as its successor.
// Grants and connection indexes belong only to the individual ConnTracker.
type accounting struct {
	copies     atomic.Int64
	idle       chan struct{}
	statsMu    sync.RWMutex
	users      map[int]*userStats
	deviceGate atomic.Pointer[func(uuid string) (limit int, hardCapMode bool, onReject func())]

	globalMu         sync.RWMutex
	globalDevices    map[int]map[string]bool
	globalLastUpdate time.Time
}

func newAccounting() *accounting {
	return &accounting{users: make(map[int]*userStats), idle: make(chan struct{}, 1)}
}

// Count the relay until the core has finished its copies, independently
// of the tracked socket lifetime. Register before testing suspension so
// Stop cannot observe zero between the admission check and registration.
func (t *ConnTracker) beginCopy() bool {
	t.copies.Add(1)
	if t.suspended.Load() {
		t.endCopy()
		return false
	}
	return true
}

func (a *accounting) endCopy() {
	if a.copies.Add(-1) == 0 {
		select {
		case a.idle <- struct{}{}:
		default:
		}
	}
}

func (a *accounting) waitCopies(deadline time.Time) {
	if a == nil || a.copies.Load() == 0 {
		return
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for a.copies.Load() > 0 {
		select {
		case <-a.idle:
		case <-timer.C:
			nlog.Core().Warn("singbox: timed out waiting for final copy counters", "pending", a.copies.Load())
			return
		}
	}
}

// ─── Per-user statistics ────────────────────────────────────────────────────

// userStats holds per-user traffic counters and alive IP tracking.
// Traffic counters are lock-free atomics (read on every packet).
// IP tracking uses a lightweight mutex (only touched at connect/disconnect).
type userStats struct {
	upload   atomic.Int64
	download atomic.Int64

	// statsMu protects grant counts across all generations and retirement.
	grants      int
	idleSamples int
	last        [2]int64
	retired     atomic.Bool
	ledger      *accounting
	uid         int

	mu        sync.RWMutex   // RWMutex for concurrent reads
	ips       map[string]int // sourceIP → refcount (number of active conns from that IP)
	connCount int            // total active connections
}

func (a *accounting) statsLocked(uid int) *userStats {
	us := a.users[uid]
	if us == nil {
		us = &userStats{ips: make(map[string]int), ledger: a, uid: uid}
		a.users[uid] = us
	}
	return us
}

// An unwrapped I/O callback can finish after Close and the last sample.
// Retirement subtracts only the reported totals. Forward any later bytes
// under statsMu, including when the same UID already has a fresh grant.
func (u *userStats) record(counter *atomic.Int64, n int64) {
	counter.Add(n)
	if !u.retired.Load() {
		return
	}
	a := u.ledger
	a.statsMu.Lock()
	if u.retired.Load() {
		if delta := counter.Swap(0); delta > 0 {
			current := a.statsLocked(u.uid)
			if counter == &u.upload {
				current.upload.Add(delta)
			} else {
				current.download.Add(delta)
			}
		}
	}
	a.statsMu.Unlock()
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.addConnLocked(sourceIP)
	u.mu.Unlock()
}

func (u *userStats) addConnLocked(sourceIP string) {
	u.connCount++
	u.ips[sourceIP]++
}

// removeConn unregisters a connection from sourceIP.
func (u *userStats) removeConn(sourceIP string) {
	u.mu.Lock()
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// Take the IP set and the active count from a single per-user snapshot.
func (u *userStats) online() (map[string]bool, int) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.connCount == 0 && len(u.ips) == 0 {
		return nil, 0
	}
	ips := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		ips[ip] = true
	}
	return ips, u.connCount
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

// A grant lasts only while the same account continuously owns a UUID.
// Allocate generations process-wide so a replacement tracker cannot reuse
// an earlier box's identity, even after an identical remove/add cycle.
type userGrant struct {
	id         int
	generation uint64
}

var nextGrantGeneration atomic.Uint64

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Architecture: instead of maintaining a per-connection map (O(connections)),
// it maintains per-user atomic counters and IP refcount sets (O(users)).
// This means:
//   - GetUserTraffic is O(users), not O(connections)
//   - No Snapshot/pending buffer needed
//   - No per-connection map lock contention
//   - Bytes are counted directly into per-user atomics via CountFunc callbacks
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	*accounting
	active      atomic.Int64 // local to this generation, for graceful drain
	packetMu    sync.RWMutex
	packetRules []adapter.Rule
	suspended   atomic.Bool
	usersMu     sync.RWMutex
	uuidMap     map[string]userGrant     // Immutable after publication, shared with AnyTLS authenticators
	idUUID      map[int]string           // userID → UUID (naive authenticates by user ID)
	connMap     map[string]*trackedEntry // connID → live TCP conn (force-close + idle janitor)

	// userConns indexes every live TCP and UDP connection of a known user by
	// the UUID it authenticated with, so removing or replacing that UUID cuts
	// the connections instead of letting them run on unaccounted.
	userConns map[string]*liveUserConns

	// Retain UUID ownership for this instance so an old QUIC session cannot
	// become a different panel account after a remove/add cycle. A UUID that
	// ever changed owner is recorded as 0 and refused on HY2/TUIC, whose
	// sessions authenticate by slot (see resolveUserLocked).
	uuidOwners map[string]int

	// idleTimeout is the sing-box equivalent of xray's connIdle. A TCP
	// connection with no read/write activity for this long is closed by the
	// idle janitor. 0 disables the janitor.
	idleTimeout time.Duration

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	auditSink     audit.Sink
	auditNodeID   int
	auditProtocol string
}

// NewConnTracker creates a tracker.
func NewConnTracker(idleTimeout time.Duration) *ConnTracker {
	return newConnTracker(idleTimeout, nil)
}

func newConnTracker(idleTimeout time.Duration, shared *accounting) *ConnTracker {
	if shared == nil {
		shared = newAccounting()
	}
	return &ConnTracker{
		accounting:  shared,
		uuidMap:     make(map[string]userGrant),
		idUUID:      make(map[int]string),
		connMap:     make(map[string]*trackedEntry),
		userConns:   make(map[string]*liveUserConns),
		uuidOwners:  make(map[string]int),
		idleTimeout: idleTimeout,
	}
}

// trackedEntry is a live TCP connection together with its last activity
// timestamp. lastSeen is updated from the data path (Read/Write/CountFunc),
// so it measures real traffic, not connection setup.
type trackedEntry struct {
	conn     net.Conn
	lastSeen atomic.Int64 // unix nanoseconds
}

func (e *trackedEntry) touch() {
	e.lastSeen.Store(time.Now().UnixNano())
}

// liveUserConns is the set of live connections admitted under one grant.
type liveUserConns struct {
	grant userGrant
	conns map[string]userConn // connID → conn
}

// userConn is a tracked connection that can be cut when its user is removed.
type userConn interface {
	kick()
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	t.speedLimitFunc.Store(&fn)
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	t.deviceLimitFunc.Store(&fn)
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Old users that are no longer present keep
// their stats (traffic not yet reported), but every live connection that
// authenticated with a UUID no longer mapped to the same user — a removed
// user, or the old UUID of a reset subscription — is closed, and
// RoutedConnection refuses new connections presenting it.
//
// Callers publish the map BEFORE the inbounds change their credentials: a
// just-added user is then never refused, and a just-removed user that still
// authenticates against the not-yet-updated inbound is refused here.
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	revoked := t.setUserMapLocked(m)
	t.usersMu.Unlock()
	kickRevoked(revoked)
}

// RestrictUserMap narrows the user map to the entries whose UUID still maps
// to the same user in next, closing the connections of every dropped entry
// like SetUserMap. It never adds a UUID or moves one to another user: a
// draining box must lose revoked credentials but never regain one, since its
// inbounds still hold the credential set from before the restart.
// The caller uses the dropped UUIDs to revoke even idle parent sessions.
func (t *ConnTracker) RestrictUserMap(next map[string]int) []string {
	t.usersMu.Lock()
	kept := make(map[string]int, len(t.uuidMap))
	var dropped []string
	for uuid, grant := range t.uuidMap {
		if next[uuid] == grant.id {
			kept[uuid] = grant.id
		} else {
			dropped = append(dropped, uuid)
		}
	}
	revoked := t.setUserMapLocked(kept)
	t.usersMu.Unlock()
	kickRevoked(revoked)
	return dropped
}

// setUserMapLocked installs m and unindexes the connections it revokes; the
// caller kicks them after releasing usersMu.
func (t *ConnTracker) setUserMapLocked(m map[string]int) []userConn {
	previous := t.uuidMap
	t.uuidMap = make(map[string]userGrant, len(m))
	t.idUUID = make(map[int]string, len(m))
	t.statsMu.Lock()
	for _, grant := range previous {
		t.users[grant.id].grants--
	}
	for uuid, uid := range m {
		if uuid == "" || uid <= 0 {
			continue
		}
		if owner, known := t.uuidOwners[uuid]; !known {
			t.uuidOwners[uuid] = uid
		} else if owner != uid {
			t.uuidOwners[uuid] = 0
		}
		// The current owner is resolvable everywhere; only slot-based
		// inbounds keep refusing a UUID that changed owner.
		grant := previous[uuid]
		if grant.id != uid {
			grant = userGrant{id: uid, generation: nextGrantGeneration.Add(1)}
		}
		t.uuidMap[uuid] = grant
		t.idUUID[uid] = uuid
		us := t.statsLocked(uid)
		us.grants++
		us.idleSamples = 0
	}
	t.statsMu.Unlock()
	// Revoked connections leave the index here, under the lock, so a later
	// SetUserMap or CloseByUUID cannot collect them again while their
	// background close is still running: each one is kicked exactly once.
	var revoked []userConn
	for uuid, set := range t.userConns {
		if t.uuidMap[uuid] != set.grant {
			for _, conn := range set.conns {
				revoked = append(revoked, conn)
			}
			delete(t.userConns, uuid)
		}
	}
	return revoked
}

func kickRevoked(revoked []userConn) {
	if len(revoked) > 0 {
		nlog.Core().Info("singbox: closing connections of removed users", "connections", len(revoked))
		kickAll(revoked)
	}
}

// kickAll closes conns in the background: a TLS close can block on a full
// send buffer for seconds, and callers hold the kernel lock.
func kickAll(conns []userConn) {
	for _, conn := range conns {
		go conn.kick()
	}
}

// resolveUserLocked maps the inbound's authenticated user name to the panel
// UUID it stands for and that UUID's current user. Every inbound names users
// by UUID except naive, whose username is the numeric user ID (buildNaive).
// Must be called with usersMu held.
func (t *ConnTracker) resolveUserLocked(ctx context.Context, metadata adapter.InboundContext) (uuid string, grant userGrant, us *userStats) {
	uuid = metadata.User
	if metadata.InboundType == "naive" && uuid != "" {
		if id, err := strconv.Atoi(uuid); err == nil {
			uuid = t.idUUID[id]
		}
	}
	if uuid == "" {
		return "", userGrant{}, nil
	}
	grant, known := t.uuidMap[uuid]
	if !known {
		return uuid, userGrant{}, nil
	}
	if metadata.InboundType == "anytls" {
		if authenticated, bound := ctx.Value(anyTLSOwnerKey{}).(userGrant); bound && authenticated != grant {
			return uuid, userGrant{}, nil
		}
	}
	// HY2 and TUIC bind a live session to a slot whose name is the UUID: a
	// UUID that moved to another user could hand an old session to the new
	// owner, so it stays refused there until the next full Start.
	if (metadata.InboundType == "hysteria2" || metadata.InboundType == "tuic") && t.uuidOwners[uuid] != grant.id {
		return uuid, userGrant{}, nil
	}
	t.statsMu.RLock()
	us = t.users[grant.id]
	t.statsMu.RUnlock()
	return uuid, grant, us
}

// authenticatingInbounds are the inbound types that always name the
// authenticated user, so a connection without one is never a panel user. On
// HY2 and TUIC it is a retired slot. socks, http, mixed and naive stop
// authenticating once their user list is empty (sing's auth.NewAuthenticator
// returns nil), so there it is an anonymous client of an open proxy.
var authenticatingInbounds = map[string]bool{
	"hysteria2": true, "tuic": true, "socks": true, "http": true, "mixed": true, "naive": true,
}

// refusesUnknown reports whether a connection must be refused because its
// authenticated user is not (or no longer) a current user. Other inbound
// types may route connections with an empty metadata.User; those are served
// as before, since an empty user list does not open those protocols up.
func refusesUnknown(metadata adapter.InboundContext, us *userStats) bool {
	if us != nil {
		return false
	}
	return metadata.User != "" || authenticatingInbounds[metadata.InboundType]
}

// registerLocked indexes a live connection under its UUID. It fails when the
// grant changed after resolution, even if the same owner was readmitted.
// Must be called with usersMu held for writing.
func (t *ConnTracker) registerLocked(uuid string, grant userGrant, connID string, conn userConn) bool {
	if t.suspended.Load() || grant.generation == 0 || t.uuidMap[uuid] != grant {
		return false
	}
	set := t.userConns[uuid]
	if set == nil {
		set = &liveUserConns{grant: grant, conns: make(map[string]userConn)}
		t.userConns[uuid] = set
	}
	set.conns[connID] = conn
	return true
}

func (t *ConnTracker) SetAuditSink(sink audit.Sink, nodeID int, protocol string) {
	t.usersMu.Lock()
	t.auditSink = sink
	t.auditNodeID = nodeID
	t.auditProtocol = protocol
	t.usersMu.Unlock()
}

// UpdateGlobalDevices syncs global device state from panel.
func (t *accounting) UpdateGlobalDevices(users map[int][]string) {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		m := make(map[string]bool, len(ips))
		for _, ip := range ips {
			m[normalizeSourceIP(ip)] = true
		}
		t.globalDevices[uid] = m
	}
	t.globalLastUpdate = time.Now()
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

// ClearGlobalDevices resets global device state (on WS disconnect).
func (t *accounting) ClearGlobalDevices() {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool)
	t.globalLastUpdate = time.Time{}
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

// Proxy inbounds account for routed TCP and UDP connections, not TUN flows.
func (t *ConnTracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	if t.suspended.Load() {
		_ = conn.Close()
		return conn
	}
	sourceIP := metadata.Source.Addr.Unmap().String()

	t.usersMu.RLock()
	uuid, grant, us := t.resolveUserLocked(ctx, metadata)
	uid := grant.id
	auditSink, auditNodeID, auditProtocol := t.auditSink, t.auditNodeID, t.auditProtocol
	t.usersMu.RUnlock()

	// A user that is not in the map was removed, had its UUID reset, or is a
	// retired/ambiguous slot: it must never be served or go unaccounted. This
	// also refuses new streams of a session that authenticated before the
	// removal (AnyTLS sessions, multiplexed streams, QUIC connections).
	if refusesUnknown(metadata, us) {
		_ = conn.Close()
		return conn
	}
	if metadata.InboundType == "hysteria2" {
		auditProtocol = "hysteria2"
	}

	if !t.admitDevice(us, uuid, uid, sourceIP) {
		_ = conn.Close()
		return conn
	}

	connID := t.nextID()

	// Store a placeholder for force-close support and the idle janitor. The
	// wrapper is assigned below so closing it also cleans up per-user state.
	entry := &trackedEntry{}
	entry.touch()

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(uuid)
	}

	tc := &trackedConn{
		Conn:     conn,
		tracker:  t,
		us:       us,
		userID:   uid,
		connID:   connID,
		sourceIP: sourceIP,
		uuid:     uuid,
		limiter:  lim,
		entry:    entry,
		ctx:      ctx,
	}
	entry.conn = tc
	t.usersMu.Lock()
	if us != nil && !t.registerLocked(uuid, grant, connID, tc) {
		t.usersMu.Unlock()
		tc.kick()
		return tc
	}
	t.connMap[connID] = entry
	t.usersMu.Unlock()
	// An owner change can invalidate a stream between resolution and
	// registration. Only audit the streams that actually passed both checks.
	if auditSink != nil && uid > 0 {
		auditSink.Record(audit.Event{UserID: uid, UUID: uuid, NodeID: auditNodeID, Core: "singbox", Protocol: auditProtocol, Network: "tcp", SourceIP: sourceIP, Target: metadata.Destination.String()})
	}
	return tc
}

// RoutedPacketConnection wraps UDP with per-user counting. UDP connections
// are not in connMap (the idle janitor is TCP-only) but are indexed per user
// in userConns, so removing a user closes them too.
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	if t.suspended.Load() {
		_ = conn.Close()
		return conn
	}
	sourceIP := metadata.Source.Addr.Unmap().String()

	t.usersMu.RLock()
	uuid, grant, us := t.resolveUserLocked(ctx, metadata)
	uid := grant.id
	auditSink, auditNodeID, auditProtocol := t.auditSink, t.auditNodeID, t.auditProtocol
	t.usersMu.RUnlock()

	// Same rule as RoutedConnection: unknown users are never served.
	if refusesUnknown(metadata, us) {
		_ = conn.Close()
		return conn
	}
	if metadata.InboundType == "hysteria2" {
		auditProtocol = "hysteria2"
	}

	if !t.admitDevice(us, uuid, uid, sourceIP) {
		_ = conn.Close()
		return conn
	}

	connID := t.nextID()

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(uuid)
	}

	tc := &trackedPacketConn{
		PacketConn: conn,
		tracker:    t,
		us:         us,
		userID:     uid,
		connID:     connID,
		sourceIP:   sourceIP,
		uuid:       uuid,
		limiter:    lim,
		ctx:        ctx,
	}
	// The core may route UoT on a placeholder, before reading any real
	// destination. Keep the immutable inbound identity for per-message rules.
	if metadata.Network == N.NetworkUDP || metadata.Domain == uot.LegacyMagicAddress || metadata.Domain == uot.MagicAddress || metadata.Destination.Addr.IsUnspecified() {
		tc.metadata = &metadata
	}
	if us != nil {
		t.usersMu.Lock()
		registered := t.registerLocked(uuid, grant, connID, tc)
		t.usersMu.Unlock()
		if !registered {
			tc.kick()
			return tc
		}
	}
	if auditSink != nil && uid > 0 {
		auditSink.Record(audit.Event{UserID: uid, UUID: uuid, NodeID: auditNodeID, Core: "singbox", Protocol: auditProtocol, Network: "udp", SourceIP: sourceIP, Target: metadata.Destination.String()})
	}
	return tc
}

// Inbound metadata already separates the port. Panel snapshots may carry
// either a bare IP or host:port. Unmap both sources before comparison.
func normalizeSourceIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.Unmap().String()
	}
	return addr
}

// Reserve a local reference in the same critical section as admission so
// concurrent connections on two generations see one another.
func (t *ConnTracker) admitDevice(us *userStats, uuid string, uid int, ip string) bool {
	if us == nil {
		return true
	}
	us.mu.Lock()
	var limit int
	var hardCap bool
	var onReject func()
	if gate := t.deviceGate.Load(); gate != nil {
		limit, hardCap, onReject = (*gate)(uuid)
	} else if lookup := t.deviceLimitFunc.Load(); lookup != nil && *lookup != nil {
		if n, ok := (*lookup)(uuid); ok {
			limit = n
		}
	}
	if limit > 0 && us.ips[ip] == 0 {
		if hardCap && len(us.ips) >= limit {
			us.mu.Unlock()
			if onReject != nil {
				onReject()
			}
			return false
		}
		if !hardCap && t.checkDeviceGateLocked(us, uid, ip, limit) {
			us.mu.Unlock()
			nlog.Core().Info("singbox: device limit gate-keep, rejecting connection", "uid", uid)
			return false
		}
	}
	us.addConnLocked(ip)
	us.mu.Unlock()
	t.active.Add(1)
	return true
}

func (t *ConnTracker) checkDeviceGate(us *userStats, uid int, ip string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}
	us.mu.RLock()
	defer us.mu.RUnlock()
	return t.checkDeviceGateLocked(us, uid, ip, limit)
}

// Keep the original lexicographic selection policy. Counting distinct IPs
// ahead of the candidate avoids allocating and sorting under the user lock.
func (t *ConnTracker) checkDeviceGateLocked(us *userStats, uid int, ip string, limit int) bool {
	if us.ips[ip] > 0 {
		return false
	}
	t.globalMu.RLock()
	var global map[string]bool
	if time.Since(t.globalLastUpdate) <= 60*time.Second {
		global = t.globalDevices[uid]
	}
	t.globalMu.RUnlock()
	if global[ip] {
		return false
	}
	ahead := 0
	for current := range us.ips {
		if current < ip {
			ahead++
		}
	}
	for current := range global {
		if current < ip && us.ips[current] == 0 {
			ahead++
		}
	}
	return ahead >= limit
}

// connIDCounter is process-wide so connection IDs stay unique across the
// current tracker and the draining ones: CloseConnection asks all of them.
var connIDCounter atomic.Int64

func (t *ConnTracker) nextID() string {
	return "sb-" + formatInt36(connIDCounter.Add(1))
}

func formatInt36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var buf [13]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%36]
		n /= 36
	}
	return string(buf[i:])
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *accounting) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.statsMu.Lock()
	defer t.statsMu.Unlock()
	traffic = make(map[int][2]int64, len(t.users))
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	for uid, us := range t.users {
		total := [2]int64{us.upload.Load(), us.download.Load()}
		if total != [2]int64{} {
			traffic[uid] = total
		}
		ips, n := us.online()
		if ips != nil {
			aliveIPs[uid] = ips
		}
		connCount += n
		if us.grants != 0 || n != 0 || ips != nil || us.last != total {
			us.last, us.idleSamples = total, 0
			continue
		}
		us.idleSamples++
		if us.idleSamples <= 2 {
			continue
		}

		// Recheck after publishing the flag: a concurrent final counter
		// either postpones retirement or forwards its bytes via record.
		us.retired.Store(true)
		if us.upload.Load() != total[0] || us.download.Load() != total[1] {
			us.retired.Store(false)
			us.idleSamples = 0
			continue
		}
		us.upload.Add(-total[0])
		us.download.Add(-total[1])
		delete(t.users, uid)
		if total != [2]int64{} {
			// Reset Tracker.lastSeen before a fast re-add whose new totals
			// might already exceed the old cumulative counters.
			traffic[uid] = [2]int64{}
		}
	}
	return
}

// CloseByID force-closes a connection by its ID.
func (t *ConnTracker) CloseByID(id string) bool {
	t.usersMu.RLock()
	entry, ok := t.connMap[id]
	t.usersMu.RUnlock()
	if !ok {
		return false
	}
	if entry != nil && entry.conn != nil {
		entry.conn.Close()
	}
	return true
}

// runIdleJanitor periodically closes TCP connections that have been idle
// longer than idleTimeout. It runs until ctx is cancelled (instance shutdown).
func (t *ConnTracker) runIdleJanitor(ctx context.Context) {
	if t.idleTimeout <= 0 {
		return
	}

	interval := t.idleTimeout / 4
	if interval < 2*time.Second {
		interval = 2 * time.Second
	}
	if interval > 10*time.Second {
		interval = 10 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.closeIdleConns()
		}
	}
}

// closeIdleConns closes TCP connections whose last activity is older than
// idleTimeout. UDP/QUIC connections are intentionally not tracked here.
func (t *ConnTracker) closeIdleConns() {
	cutoff := time.Now().Add(-t.idleTimeout).UnixNano()

	var stale []net.Conn
	t.usersMu.RLock()
	for _, entry := range t.connMap {
		if entry != nil && entry.conn != nil && entry.lastSeen.Load() <= cutoff {
			stale = append(stale, entry.conn)
		}
	}
	t.usersMu.RUnlock()

	for _, conn := range stale {
		// Close is idempotent; the trackedConn.Close wrapper cleans up the
		// per-user IP refcount and removes the connMap entry.
		_ = conn.Close()
	}
}

// CloseByUUID asynchronously closes the user's tracked TCP and UDP
// connections. SingBox separately closes parent sessions on each inbound.
// The user can reconnect until SetUserMap revokes the credential.
func (t *ConnTracker) CloseByUUID(uuid string) int {
	t.usersMu.Lock()
	var conns []userConn
	if set := t.userConns[uuid]; set != nil {
		for _, conn := range set.conns {
			conns = append(conns, conn)
		}
		// Unindex now so each connection is kicked once (see SetUserMap).
		delete(t.userConns, uuid)
	}
	t.usersMu.Unlock()
	kickAll(conns)
	return len(conns)
}

// ActiveCount only includes this box; a new listener cannot prolong an old drain.
func (t *ConnTracker) ActiveCount() int {
	return int(t.active.Load())
}

// removeConnRef removes the connection from connMap and the per-user index
// on close.
func (t *ConnTracker) removeConnRef(uuid, connID string) {
	t.usersMu.Lock()
	delete(t.connMap, connID)
	if set := t.userConns[uuid]; set != nil {
		delete(set.conns, connID)
		if len(set.conns) == 0 {
			delete(t.userConns, uuid)
		}
	}
	t.usersMu.Unlock()
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// Wait for at most one burst, retrying a concurrent downward adjustment.
func waitChunk(ctx context.Context, lim *rate.Limiter, remaining int64) (int, error) {
	for {
		burst := lim.Burst()
		if burst <= 0 {
			return 0, errors.New("rate limiter has no burst capacity")
		}
		chunk := int(min(remaining, int64(burst)))
		err := lim.WaitN(ctx, chunk)
		if err != nil && ctx.Err() == nil && lim.Burst() < chunk {
			continue
		}
		return chunk, err
	}
}

// UDP datagrams and zero-copy counts must stay whole. Only their token
// reservations are split, never the packet or its accounting callback.
func waitBytes(ctx context.Context, lim *rate.Limiter, n int64) error {
	if lim == nil {
		return nil
	}
	for n > 0 {
		chunk, err := waitChunk(ctx, lim, n)
		if err != nil {
			return err
		}
		n -= int64(chunk)
	}
	return nil
}

func writeLimited(ctx context.Context, lim *rate.Limiter, dst io.Writer, b []byte) (int, error) {
	if lim == nil || len(b) == 0 {
		return dst.Write(b)
	}
	written := 0
	for written < len(b) {
		chunk, err := waitChunk(ctx, lim, int64(len(b)-written))
		if err != nil {
			return written, err
		}
		n, err := dst.Write(b[written : written+chunk])
		written += n
		if err != nil {
			return written, err
		}
		if n != chunk {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

// RateLimitedWriter wraps a Writer with context-aware rate limiting.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	return writeLimited(w.ctx, w.limiter, w.writer, b)
}

// RateLimitedReadCloser wraps a Reader with context-aware rate limiting.
type RateLimitedReadCloser struct {
	reader  io.Reader
	limiter *rate.Limiter
	ctx     context.Context
}

func (r *RateLimitedReadCloser) Read(b []byte) (int, error) {
	n, err := r.reader.Read(b)
	if waitErr := waitBytes(r.ctx, r.limiter, int64(n)); waitErr != nil {
		return n, waitErr
	}
	return n, err
}

type trackedConn struct {
	net.Conn
	tracker  *ConnTracker
	us       *userStats // per-user stats (upload/download atomics + IP tracking)
	userID   int        // user ID for device tracking
	connID   string
	sourceIP string
	uuid     string // credential the user authenticated with (userConns key)
	limiter  *rate.Limiter
	entry    *trackedEntry // nil for connections created before the idle janitor existed
	ctx      context.Context
	release  sync.Once
}

func (c *trackedConn) Read(b []byte) (int, error) {
	if c.entry != nil {
		c.entry.touch()
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		if c.us != nil {
			c.us.record(&c.us.upload, int64(n))
		}
		if waitErr := waitBytes(c.ctx, c.limiter, int64(n)); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	if c.entry != nil {
		c.entry.touch()
	}
	n, err := writeLimited(c.ctx, c.limiter, c.Conn, b)
	if n > 0 && c.us != nil {
		c.us.record(&c.us.download, int64(n))
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.release.Do(func() {
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
			c.tracker.active.Add(-1)
		}
		c.tracker.removeConnRef(c.uuid, c.connID)
	})
	return c.Conn.Close()
}

func (c *trackedConn) kick() {
	_ = c.Close()
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		c.us.record(counter, n)
		if c.entry != nil {
			c.entry.touch()
		}
		_ = waitBytes(c.ctx, c.limiter, n)
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.upload)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

// Derive the default restricted set from the renderer. This guard only
// re-evaluates policy for literal restricted IPs, never outbound next hops.
var restrictedTargets = func() []netip.Prefix {
	var networks []netip.Prefix
	for _, rule := range buildRoutes(nil, nil, nil)["rules"].([]M) {
		cidrs, _ := rule["ip_cidr"].([]string)
		for _, cidr := range cidrs {
			networks = append(networks, netip.MustParsePrefix(cidr))
		}
	}
	return networks
}()

func (t *ConnTracker) suspend() {
	t.suspended.Store(true)
	// Wait for existing matches before the router closes any rule set.
	t.packetMu.Lock()
	t.packetRules = nil
	t.packetMu.Unlock()
}

func (c *trackedPacketConn) blocked(dest singM.Socksaddr) bool {
	addr := dest.Addr.Unmap()
	if !addr.IsValid() && dest.Fqdn != "" {
		addr, _ = netip.ParseAddr(dest.Fqdn)
		addr = addr.Unmap()
	}
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("")
	for _, network := range restrictedTargets {
		if network.Contains(addr) {
			// Port zero is meaningful only as the outer UoT placeholder.
			if dest.Port == 0 || c.metadata == nil {
				return true
			}
			md := *c.metadata
			md.Network = N.NetworkUDP
			md.Destination = singM.Socksaddr{Addr: addr, Port: dest.Port}
			md.DestinationAddresses = nil
			md.Domain = ""
			md.IPVersion = 6
			if addr.Is4() {
				md.IPVersion = 4
			}
			// Evaluate the core's actual ordered rules, including local and
			// panel overrides. An allow via some other proxy must not turn
			// into a direct connection through this already-routed session.
			c.tracker.packetMu.RLock()
			defer c.tracker.packetMu.RUnlock()
			for _, r := range c.tracker.packetRules {
				md.ResetRuleCache()
				if !r.Match(&md) {
					continue
				}
				var tag string
				switch action := r.Action().(type) {
				case *R.RuleActionRoute:
					tag = action.Outbound
				case *R.RuleActionBypass:
					if action.Outbound == "" {
						continue
					}
					tag = action.Outbound
				case *R.RuleActionReject, *R.RuleActionHijackDNS:
					return true
				default:
					continue
				}
				return tag == "block" || tag == "" || (md.RouteOutbound != "" && tag != md.RouteOutbound)
			}
			return true
		}
	}
	return false
}

type trackedPacketConn struct {
	N.PacketConn
	metadata *adapter.InboundContext
	tracker  *ConnTracker
	us       *userStats
	userID   int
	connID   string
	sourceIP string
	uuid     string
	limiter  *rate.Limiter
	ctx      context.Context
	release  sync.Once
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	if c.metadata != nil {
		if !c.tracker.beginCopy() {
			return singM.Socksaddr{}, net.ErrClosed
		}
		defer c.tracker.endCopy()
	}
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		err = c.acceptPacket(buffer, dest)
	}
	return dest, err
}

var errPacketDestinationBlocked = errors.New("singbox: prohibited packet destination")

func (c *trackedPacketConn) acceptPacket(b *buf.Buffer, dest singM.Socksaddr) error {
	if c.blocked(dest) {
		return errPacketDestinationBlocked
	}
	n := int64(b.Len())
	if c.us != nil {
		c.us.record(&c.us.upload, n)
	}
	return waitBytes(c.ctx, c.limiter, n)
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	if c.metadata != nil {
		if !c.tracker.beginCopy() {
			buffer.Release()
			return net.ErrClosed
		}
		defer c.tracker.endCopy()
	}
	if c.blocked(dest) {
		buffer.Release()
		return errPacketDestinationBlocked
	}
	n := int64(buffer.Len())
	if err := waitBytes(c.ctx, c.limiter, n); err != nil {
		buffer.Release()
		return err
	}
	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.record(&c.us.download, n)
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	c.release.Do(func() {
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
			c.tracker.active.Add(-1)
		}
		c.tracker.removeConnRef(c.uuid, c.connID)
	})
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) kick() {
	_ = c.Close()
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	return func(n int64) {
		c.us.record(counter, n)
		_ = waitBytes(c.ctx, c.limiter, n)
	}
}

// The UDP pump can report completion when only one direction has
// finished. For routed packets keep the ownership of the buffer and the
// byte count in the same operation. Do not expose a replaceable reader
// or raw offload target. Explicit adapters preserve headroom, zero-copy
// waits and batching while checking real destinations before handoff.
type packetIO struct{ c *trackedPacketConn }

func (p packetIO) Upstream() any                                      { return p.c }
func (p packetIO) ReadPacket(b *buf.Buffer) (singM.Socksaddr, error)  { return p.c.ReadPacket(b) }
func (p packetIO) WritePacket(b *buf.Buffer, d singM.Socksaddr) error { return p.c.WritePacket(b, d) }

type guardedReadWaiter struct {
	N.PacketReadWaiter
	c *trackedPacketConn
}

func (p packetIO) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	raw, ok := bufio.CreatePacketReadWaiter(p.c.PacketConn)
	if !ok {
		return nil, false
	}
	return &guardedReadWaiter{raw, p.c}, true
}

func (w *guardedReadWaiter) WaitReadPacket() (*buf.Buffer, singM.Socksaddr, error) {
	if !w.c.tracker.beginCopy() {
		return nil, singM.Socksaddr{}, net.ErrClosed
	}
	defer w.c.tracker.endCopy()
	b, d, err := w.PacketReadWaiter.WaitReadPacket()
	if err == nil {
		if err = w.c.acceptPacket(b, d); err != nil {
			b.Release()
			return nil, singM.Socksaddr{}, err
		}
	}
	return b, d, err
}

type guardedBatchReader struct {
	N.PacketBatchReadWaiter
	c *trackedPacketConn
}

func (p packetIO) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	raw, ok := bufio.CreatePacketBatchReadWaiter(p.c.PacketConn)
	if !ok {
		return nil, false
	}
	return &guardedBatchReader{raw, p.c}, true
}

// Filter in place, retaining the original order of valid datagrams.
func (c *trackedPacketConn) filterBatch(bs []*buf.Buffer, ds []singM.Socksaddr) (int, int64) {
	if len(bs) != len(ds) {
		buf.ReleaseMulti(bs)
		return 0, 0
	}
	count := 0
	var n int64
	for i, b := range bs {
		if c.blocked(ds[i]) {
			b.Release()
			continue
		}
		bs[count], ds[count] = b, ds[i]
		n += int64(b.Len())
		count++
	}
	return count, n
}

func (w *guardedBatchReader) WaitReadPackets() ([]*buf.Buffer, []singM.Socksaddr, error) {
	if !w.c.tracker.beginCopy() {
		return nil, nil, net.ErrClosed
	}
	defer w.c.tracker.endCopy()
	bs, ds, err := w.PacketBatchReadWaiter.WaitReadPackets()
	if err != nil {
		return bs, ds, err
	}
	count, n := w.c.filterBatch(bs, ds)
	if count == 0 {
		return nil, nil, errPacketDestinationBlocked
	}
	if w.c.us != nil {
		w.c.us.record(&w.c.us.upload, n)
	}
	if err = waitBytes(w.c.ctx, w.c.limiter, n); err != nil {
		buf.ReleaseMulti(bs[:count])
		return nil, nil, err
	}
	return bs[:count], ds[:count], nil
}

type guardedBatchWriter struct {
	N.PacketBatchWriter
	c *trackedPacketConn
}

func (p packetIO) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	raw, ok := bufio.CreatePacketBatchWriter(p.c.PacketConn)
	if !ok {
		return nil, false
	}
	return &guardedBatchWriter{raw, p.c}, true
}
func (w *guardedBatchWriter) WritePacketBatch(bs []*buf.Buffer, ds []singM.Socksaddr) error {
	if !w.c.tracker.beginCopy() {
		buf.ReleaseMulti(bs)
		return net.ErrClosed
	}
	defer w.c.tracker.endCopy()
	count, n := w.c.filterBatch(bs, ds)
	if count == 0 {
		return errPacketDestinationBlocked
	}
	if err := waitBytes(w.c.ctx, w.c.limiter, n); err != nil {
		buf.ReleaseMulti(bs[:count])
		return err
	}
	err := w.PacketBatchWriter.WritePacketBatch(bs[:count], ds[:count])
	if err == nil && w.c.us != nil {
		w.c.us.record(&w.c.us.download, n)
	}
	return err
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.metadata != nil {
		return packetIO{c}, nil
	}
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload)}
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.metadata != nil {
		return packetIO{c}, nil
	}
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download)}
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return c.metadata == nil }

// sing unwraps replaceable packet writers before collecting counters.
// Keep this layer until UnwrapPacketWriter hands it the download callback.
func (c *trackedPacketConn) WriterReplaceable() bool { return c.us == nil && c.metadata == nil }
