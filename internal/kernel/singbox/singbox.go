package singbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// drainTimeout is how long stop() waits for in-flight connections to finish
// naturally after closing all listen sockets, before hard-killing them.
const drainTimeout = 5 * time.Second

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// User operations (AddUsers/RemoveUsers/UpdateUsers) use sing-box's native
// UpdatableInbound interface, which hot-swaps user credentials without
// restarting listeners — zero disruption for users that stay. Connections of
// removed users are closed by the ConnTracker when it gets the new user map.
type SingBox struct {
	cfg config.KernelConfig

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users         []model.UserSpec
	nodeConfig    *model.NodeSpec
	tls           kernel.TLSCert
	runningConfig boxConfig

	// The pinned HY2 inbound authenticates QUIC sessions by array index. Keep
	// these slots stable until a full inbound reconstruction or restart.
	hysteria2Users []option.Hysteria2User

	// TUIC authenticates sessions by array index too, so it gets the same slots.
	tuicUsers []option.TUICUser

	// Accounting and device occupancy span box replacements. Grants,
	// socket indices and the drain counter remain local to each tracker.
	accounts    *accounting
	connTracker *ConnTracker

	// Later revocations must reach both streams and idle parent sessions
	// on every box that is still draining.
	draining map[*ConnTracker]*drainingBox

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)
}

func collectUserSessionClosers(ctx context.Context) []adapter.UserSessionCloser {
	if ctx == nil {
		return nil
	}
	var closers []adapter.UserSessionCloser
	if im := service.FromContext[adapter.InboundManager](ctx); im != nil {
		for _, inb := range im.Inbounds() {
			if closer, ok := inb.(adapter.UserSessionCloser); ok {
				closers = append(closers, closer)
			}
		}
	}
	return closers
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg, accounts: newAccounting()}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Name() string { return "sing-box" }

// SetDeviceGateFunc publishes one policy for current and draining trackers.
// A nil callback restores the existing local device-limit lookup.
func (s *SingBox) SetDeviceGateFunc(fn func(uuid string) (limit int, hardCapMode bool, onReject func())) {
	if fn == nil {
		s.accounts.deviceGate.Store(nil)
		return
	}
	s.accounts.deviceGate.Store(&fn)
}

func (s *SingBox) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  false,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (s *SingBox) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "hy2", "tuic", "naive", "socks", "http", "anytls", "mieru",
	}
}

// defaultSingboxIdleTimeout is the sing-box equivalent of xray's connIdle.
const defaultSingboxIdleTimeout = 35

// idleTimeoutFromConfig resolves the singbox TCP idle timeout from config:
// 0 = default (35s), negative = disabled, positive = explicit seconds.
func idleTimeoutFromConfig(cfg config.KernelConfig) time.Duration {
	t := cfg.IdleTimeout
	if t == 0 {
		t = defaultSingboxIdleTimeout
	}
	if t < 0 {
		return 0
	}
	return time.Duration(t) * time.Second
}

// Reload keeps a user-only or rule-only change in place. A listener change
// or a mixed rules/credentials change needs one isolated candidate: never
// publish its routes, audit identity or credentials to a still-live listener.
func (s *SingBox) Reload(node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.box == nil {
		return fmt.Errorf("not running")
	}
	added, removed := kernel.UserDiff(s.users, users)
	usersChanged := len(added) != 0 || len(removed) != 0
	s.restrictUsersLocked(users)
	cfg, err := s.renderConfig(node, tls)
	if err != nil {
		return err
	}
	if cfg.static != s.runningConfig.static {
		return fmt.Errorf("outbounds or static sing-box configuration changed: restart required")
	}
	rulesChanged := !bytes.Equal(s.runningConfig.core, cfg.core)
	if cfg.listener != s.runningConfig.listener || (rulesChanged && usersChanged) {
		err = s.replaceBoxLocked(cfg, node, users, tls)
		if err != nil && rulesChanged {
			return fmt.Errorf("update rules: %w", err)
		}
		return err
	}
	if rulesChanged {
		opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, cfg.core)
		if err != nil {
			return fmt.Errorf("parse options: %w", err)
		}
		s.connTracker.packetMu.Lock()
		err = s.box.Router().UpdateRules(opts.Route.Rules, opts.Route.RuleSet)
		if err == nil {
			s.connTracker.packetRules = s.box.Router().Rules()
		}
		s.connTracker.packetMu.Unlock()
		if err != nil {
			return fmt.Errorf("update rules: %w", err)
		}
		s.runningConfig.core = cfg.core
	}
	if usersChanged {
		if err := s.reloadInboundsLocked(users); err != nil {
			return err
		}
	}
	s.users, s.nodeConfig, s.tls = slices.Clone(users), node, tls
	return nil
}

func (s *SingBox) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline := time.Now().Add(drainTimeout + time.Second)
	s.stop()

	// A failed replacement can leave only draining generations. Recyclers
	// own Close and signal completion before taking s.mu. Wake them all
	// before joining, without starting another drain timeout per instance.
	for tracker, d := range s.draining {
		tracker.suspended.Store(true)
		d.requestRetirement()
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for tracker, d := range s.draining {
		select {
		case <-d.closed:
			delete(s.draining, tracker)
		case <-timer.C:
			nlog.Core().Warn("singbox: timed out waiting for draining boxes", "boxes", len(s.draining), "pending", s.accounts.copies.Load())
			return
		}
	}
	s.accounts.waitCopies(deadline)
}

func (s *SingBox) stop() {
	if s.box == nil {
		return
	}

	// Step 1: close all listen sockets so no new connections are accepted.
	// im.Close() sets m.started=false so the subsequent box.Close() call is a no-op
	// for inbounds (avoids double-close), but box.Close() still tears down routers
	// and outbounds.
	if im := service.FromContext[adapter.InboundManager](s.ctx); im != nil {
		_ = im.Close()
	}

	// Step 2: wait for in-flight connections to drain naturally (best-effort).
	if s.connTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if s.connTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything that is still open.
	_ = s.closeCurrentLocked()
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(fn)
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	s.accounts.UpdateGlobalDevices(users)
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.accounts.ClearGlobalDevices()
}

// ─── User management (non-disruptive) ───────────────────────────────────────

// AddUsers hot-swaps users into running inbounds. Zero connection disruption.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	existing := make(map[int]struct{}, len(s.users))
	for _, u := range s.users {
		existing[u.ID] = struct{}{}
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if _, dup := existing[u.ID]; !dup {
			toAdd = append(toAdd, u)
		}
	}
	if len(toAdd) == 0 {
		return 0, nil
	}

	merged := append(append([]model.UserSpec{}, s.users...), toAdd...)
	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	return len(toAdd), nil
}

// RemoveUsers hot-swaps users out of running inbounds. Live connections of the
// removed users are closed (by the tracker's SetUserMap); remaining users are
// not disrupted.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		return 0, err
	}
	s.users = kept
	return removed, nil
}

// UpdateUsers replaces the entire user set atomically via hot-swap.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		s.publishUserMapLocked(users)
		if s.connTracker != nil {
			s.connTracker.SetAuditSink(s.cfg.AuditSink, s.nodeConfig.NodeID, inboundProtocol(s.nodeConfig))
		}
		s.users = slices.Clone(users)
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		return 0, 0, err
	}
	s.users = slices.Clone(users)
	return
}

// restrictUsersLocked commits only revocations. Record the smaller list so
// retries, including AddUsers with the same ID, cannot skip reauthentication.
func (s *SingBox) restrictUsersLocked(users []model.UserSpec) {
	next := buildUserMap(users)
	kept := make([]model.UserSpec, 0, len(s.users))
	for _, user := range s.users {
		if next[user.UUID] == user.ID {
			kept = append(kept, user)
		}
	}
	if len(kept) < len(s.users) {
		s.publishUserMapLocked(kept)
		s.users = kept
	}
}

// publishUserMapLocked hands the user map to the current tracker and narrows
// the draining ones to it. Must be called with s.mu held.
func (s *SingBox) publishUserMapLocked(users []model.UserSpec) {
	m := buildUserMap(users)
	// Block authentication as well as retiring parents BEFORE publishing a
	// new owner. Only UpdateUsers on the final inbound may re-enable a UUID.
	if s.nodeConfig != nil && inboundProtocol(s.nodeConfig) == "anytls" {
		var revoked []string
		for _, old := range s.users {
			if m[old.UUID] != old.ID {
				revoked = append(revoked, old.UUID)
			}
		}
		if len(revoked) > 0 {
			for _, closer := range collectUserSessionClosers(s.ctx) {
				closer.RevokeUsers(revoked...)
			}
		}
	}
	if s.connTracker != nil {
		s.connTracker.SetUserMap(m)
	}
	s.restrictDrainingLocked(m)
}

// restrictDrainingLocked narrows every draining tracker to m. Their maps only
// shrink: a draining box still holds the old credentials, so a user re-added
// (or a UUID moved to another user) after the restart must not regain it.
// Must be called with s.mu held.
func (s *SingBox) restrictDrainingLocked(m map[string]int) {
	for _, d := range s.draining {
		if dropped := d.tracker.RestrictUserMap(m); len(dropped) > 0 {
			for _, closer := range d.closers {
				closer.RevokeUsers(dropped...)
			}
		}
	}
}

// Only an in-place updater may change the live listener. An unsupported
// protocol or a failed update goes through the same guarded replacement as
// Reload, with just the previously authorized intersection on failure.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	s.restrictUsersLocked(users)
	inb, err := s.inboundOptions(s.ctx, s.nodeConfig, users, s.tls)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}
	im := service.FromContext[adapter.InboundManager](s.ctx)
	if existing, found := im.Get(inb.Tag); found {
		s.publishUserMapLocked(users)
		matched, updateErr := s.updateInboundUsersLocked(existing, inb)
		if matched && updateErr == nil {
			s.connTracker.SetAuditSink(s.cfg.AuditSink, s.nodeConfig.NodeID, inboundProtocol(s.nodeConfig))
			return nil
		}
		if updateErr != nil {
			nlog.Core().Warn("incremental update failed, recreating inbound", "tag", inb.Tag, "error", updateErr)
		}
		s.publishUserMapLocked(s.users)
	}
	return s.replaceBoxLocked(s.runningConfig, s.nodeConfig, users, s.tls)
}

func (s *SingBox) updateInboundUsersLocked(existing adapter.Inbound, inb option.Inbound) (bool, error) {
	if existing.Type() != inb.Type {
		return false, nil
	}
	matched := false
	var err error
	switch v := existing.(type) {
	case adapter.UpdatableInbound[option.VMessUser]:
		if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
			matched, err = true, v.UpdateUsers(opts.Users)
		}
	case adapter.UpdatableInbound[option.VLESSUser]:
		if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
			matched, err = true, v.UpdateUsers(opts.Users)
		}
	case adapter.UpdatableInbound[option.TrojanUser]:
		if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
			matched, err = true, v.UpdateUsers(opts.Users)
		}
	case adapter.UpdatableInbound[option.Hysteria2User]:
		if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
			slots := stableHysteria2Users(s.hysteria2Users, opts.Users)
			matched, err = true, v.UpdateUsers(slots)
			if err == nil {
				s.hysteria2Users = slots
			}
		}
	case adapter.UpdatableShadowsocksInbound:
		if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
			matched, err = true, v.UpdateUsersByOptions(opts.Users)
		}
	case adapter.UpdatableInbound[option.TUICUser]:
		if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
			slots := stableTUICUsers(s.tuicUsers, opts.Users)
			matched, err = true, v.UpdateUsers(slots)
			if err == nil {
				s.tuicUsers = slots
			}
		}
	case adapter.UpdatableInbound[option.AnyTLSUser]:
		if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
			matched, err = true, v.UpdateUsers(opts.Users)
		}
	case adapter.UpdatableInbound[auth.User]:
		switch opts := inb.Options.(type) {
		case *option.NaiveInboundOptions:
			matched, err = true, v.UpdateUsers(opts.Users)
		case *option.SocksInboundOptions:
			matched, err = true, v.UpdateUsers(opts.Users)
		case *option.HTTPInboundOptions:
			matched, err = true, v.UpdateUsers(opts.Users)
		}
	}
	return matched, err
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	traffic, aliveIPs, connCount = s.accounts.GetUserTraffic()
	return traffic, aliveIPs, connCount, nil
}

// trackersSafe returns the current tracker and the draining ones: a forced
// close must also reach connections still alive on a replaced box.
func (s *SingBox) trackersSafe() []*ConnTracker {
	s.mu.RLock()
	defer s.mu.RUnlock()
	trackers := make([]*ConnTracker, 0, 1+len(s.draining))
	if s.connTracker != nil {
		trackers = append(trackers, s.connTracker)
	}
	for tracker := range s.draining {
		trackers = append(trackers, tracker)
	}
	return trackers
}

func (s *SingBox) sessionClosersSafe() []adapter.UserSessionCloser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	closers := collectUserSessionClosers(s.ctx)
	for _, d := range s.draining {
		closers = append(closers, d.closers...)
	}
	return closers
}

// CloseConnection force-closes a specific connection by its ID.
func (s *SingBox) CloseConnection(_ context.Context, connID string) error {
	trackers := s.trackersSafe()
	if len(trackers) == 0 {
		return fmt.Errorf("not running")
	}
	found := false
	for _, ct := range trackers {
		if ct.CloseByID(connID) {
			found = true
		}
	}
	if !found {
		nlog.Core().Debug("CloseConnection: connection not found (already closed?)", "id", connID)
	}
	return nil
}

// CloseUserConnections terminates all live connections that authenticated
// with a user UUID. User removal already does this; this is for callers that
// need to cut a user that stays registered.
func (s *SingBox) CloseUserConnections(_ context.Context, uuid string) error {
	for _, ct := range s.trackersSafe() {
		ct.CloseByUUID(uuid)
	}
	for _, closer := range s.sessionClosersSafe() {
		closer.CloseUserSessions(uuid)
	}
	return nil
}

// buildUserMap creates a UUID→userID mapping used by ConnTracker to attribute
// connections to the correct user. All sing-box protocols use the user's UUID
// as the inbound name/username, so this covers every protocol.
func buildUserMap(users []model.UserSpec) map[string]int {
	m := make(map[string]int, len(users))
	for _, u := range users {
		if u.UUID == "" || u.ID <= 0 {
			continue
		}
		if uid, exists := m[u.UUID]; exists && uid != u.ID {
			m[u.UUID] = 0
			continue
		}
		m[u.UUID] = u.ID
	}
	return m
}

// stableTUICUsers is the TUIC counterpart of stableHysteria2Users: a removed
// user keeps its slot with a random UUID and password that no client can
// present, so a live session's index never resolves to another account.
func stableTUICUsers(previous, users []option.TUICUser) []option.TUICUser {
	active := make(map[string]option.TUICUser, len(users))
	for _, user := range users {
		active[user.Name] = user
	}
	slots := make([]option.TUICUser, 0, len(previous)+len(users))
	for _, old := range previous {
		if user, exists := active[old.Name]; exists {
			slots = append(slots, user)
			delete(active, old.Name)
		} else {
			slots = append(slots, option.TUICUser{Name: old.Name, UUID: randomUUID(), Password: rand.Text()})
		}
	}
	for _, user := range users {
		if _, exists := active[user.Name]; exists {
			slots = append(slots, user)
			delete(active, user.Name)
		}
	}
	return slots
}

// randomUUID returns a random version 4 UUID string.
func randomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func stableHysteria2Users(previous, users []option.Hysteria2User) []option.Hysteria2User {
	active := make(map[string]option.Hysteria2User, len(users))
	for _, user := range users {
		active[user.Name] = user
	}
	slots := make([]option.Hysteria2User, 0, len(previous)+len(users))
	for _, old := range previous {
		if user, exists := active[old.Name]; exists {
			slots = append(slots, user)
			delete(active, old.Name)
		} else {
			// Never compact or reuse an index while its QUIC session may live.
			// An empty password would enable anonymous HY2 authentication.
			slots = append(slots, option.Hysteria2User{Name: old.Name, Password: rand.Text()})
		}
	}
	for _, user := range users {
		if _, exists := active[user.Name]; exists {
			slots = append(slots, user)
			delete(active, user.Name)
		}
	}
	return slots
}
