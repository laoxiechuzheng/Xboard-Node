package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	googleUUID "github.com/google/uuid"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
	hysteriaaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/xtls/xray-core/main/distro/all"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	// Historical graceful drain interval. Native tasks get a further
	// second to publish counters, within the process shutdown budget.
	drainTimeout = 5 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg          config.KernelConfig
	lifecycleMu  sync.Mutex
	owners       authOwners      // validator index of this instance, protected by lifecycleMu
	lifecycleCtx context.Context // guarded by mu, as are geoCancel and stopping
	geoCancel    context.CancelFunc
	stopping     int
	retiring     map[int][2]int64

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, and cumTraffic. Never held during slow I/O.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	nodeConfig      *model.NodeSpec
	tls             kernel.TLSCert
	protocol        string
	inboundTag      string
	lastKernelHash  string
	cumTraffic      map[int][2]int64
	speedLimitFunc  func(string) *rate.Limiter
	stageBucket     func(int, string, int64) *rate.Limiter
	discardBucket   func(int, string)
	audit           *auditLogger
	sharedRuntime   *sharedRealityRuntime
	statsUsers      statsKeys
	ledger          UserIPLedger
	sharedRetired   []*sharedRealityGeneration
	sharedLedger    atomic.Bool

	// drainingLDs holds the dispatchers of replaced or stopped non-ledger
	// instances while the old generation drains (up to minutes), so user removals
	// and CloseUserConnections still reach their live links.
	drainingLDs map[*LimitDispatcher]*sharedRealityGeneration

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

func New(cfg config.KernelConfig) *Xray {
	audit := newAuditLogger(cfg.AuditSink)
	return &Xray{
		cfg:        cfg,
		cumTraffic: make(map[int][2]int64),
		audit:      audit,
	}
}

func (k *Xray) SetDeviceGateFunc(fn func(uuid string) (limit int, hardCapMode bool, onReject func())) {
	if fn == nil {
		k.ledger.gate.Store(nil)
		return
	}
	k.ledger.gate.Store(&fn)
}

// SetDevicePlanGateFunc binds policy to the actual grant, independent of
// when the control plane publishes the successor's UUID lookup snapshot.
func (k *Xray) SetDevicePlanGateFunc(fn func(uuid string, plan int) (limit int, hardCapMode bool, onReject func())) {
	if fn == nil {
		k.ledger.planGate.Store(nil)
		return
	}
	k.ledger.planGate.Store(&fn)
}

func (k *Xray) CoreVersion() string { return xrayCore.Version() }

// SetLifecycleContext binds resource preparation to the service generation.
// The core itself retains a separate lifetime so shutdown can harvest stats.
func (k *Xray) SetLifecycleContext(ctx context.Context) {
	k.mu.Lock()
	k.lifecycleCtx = ctx
	k.mu.Unlock()
}

func (k *Xray) AppliedUsers() []model.UserSpec {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.users)
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (x *Xray) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate protobuf config  (no lock, pure computation)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	return x.startLocked(nodeConfig, users, tls)
}

// All lifecycle and user-set mutations are serialized. In particular, a
// partial UserManager result must never be published into a newer core.
func (x *Xray) startLocked(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	aliasNode := x.sharedRealityEnabled() && isSharedRealityNode(nodeConfig)
	if aliasNode {
		if err := validateSharedRealityNode(nodeConfig); err != nil {
			return err
		}
		if !sharedRealityNativeTasksAvailable() {
			return fmt.Errorf("shared REALITY requires the native task overlay; build with Makefile or Dockerfile")
		}
	}
	// ── Phase 1: Build config (no shared state) ─────────────────────────
	x.mu.Lock()
	coldVLESS := x.instance == nil && nodeConfig.Protocol == "vless"
	x.mu.Unlock()
	requested := users
	users, owners, err := prepareFullUsers(nodeConfig, users, coldVLESS)
	if err != nil {
		return err
	}
	if err := x.ensureGeoData(nodeConfig); err != nil {
		return err
	}

	data, err := marshalConfig(x.cfg, nodeConfig, users, tls)
	if err != nil {
		return err
	}

	pbConfig, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		if aliasNode {
			return fmt.Errorf("parse shared REALITY xray config: invalid configuration (credential details suppressed)")
		}
		if nodeConfig.TLS == 2 {
			return errors.New("parse xray REALITY configuration: invalid settings (credentials suppressed)")
		}
		return fmt.Errorf("parse xray config: %w", err)
	}
	var sharedRuntime *sharedRealityRuntime
	if aliasNode {
		sharedRuntime, err = x.prepareSharedReality(pbConfig)
		if err != nil {
			return err
		}
		defer sharedRealityPending.Delete(sharedRuntime.token)
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	ctx := context.Background()
	if sharedRuntime != nil {
		ctx = context.WithValue(ctx, sharedRealityContextKey{}, sharedRuntime)
	}
	inst, err := xrayCore.NewWithContext(ctx, pbConfig)
	ld := globalLimitDispatcher.Load()
	globalLimitDispatcher.Store(nil)
	xrayCreationMu.Unlock()
	if err != nil {
		if sharedRuntime != nil {
			return fmt.Errorf("create shared REALITY xray core: invalid configuration (credential details suppressed)")
		}
		if nodeConfig.TLS == 2 {
			return errors.New("create xray REALITY core: invalid settings (credentials suppressed)")
		}
		return fmt.Errorf("create xray: %w", err)
	}
	x.mu.Lock()
	lookup, previous := x.speedLimitFunc, x.users
	x.mu.Unlock()
	staged := x.configureBandwidth(inst, lookup, users, provisionalUUIDs(nodeConfig, previous, requested, users))
	x.configureDispatcher(ld, nodeConfig, users)

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	if err := startWithTimeout(inst, startTimeout); err != nil {
		x.discardStagedUsers(staged)
		if ld != nil {
			ld.ResetConns()
		}
		if nodeConfig.TLS == 2 && !errors.Is(err, context.DeadlineExceeded) {
			return errors.New("start xray REALITY core failed (credentials suppressed)")
		}
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	if aliasNode {
		x.sharedLedger.Store(true)
	}
	retired := x.detachGenerationLocked()
	draining := x.drainingDispatchersLocked()
	x.instance = inst
	x.owners = owners
	x.limitDispatcher = ld
	x.users = users // prepareFullUsers owns this slice
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	x.sharedRuntime = sharedRuntime
	x.statsUsers = make(statsKeys, len(users))
	x.statsUsers.add(users)
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.running.Store(true)
	if sharedRuntime != nil {
		sharedRuntime.lease.activate()
	} else if retired != nil && retired.runtime != nil && retired.runtime.lease != nil {
		retired.runtime.lease.Close()
	}
	x.mu.Unlock()

	// Old instances keep serving their live connections while they drain
	// (minutes). Users missing from the new set must not ride on them; later
	// user changes reach them through drainingDispatchersLocked.
	syncDrainingDispatchers(draining, ld, users, x.cfg.DeviceLimitEnforce)

	// ── Phase 5: Recycle old (background, non-blocking) ─────────────────
	if retired != nil {
		go x.retireSharedReality(retired)
	}

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	// Report a partial start only once the filtered instance is serving.
	// Creation, bind and replacement errors must never carry this marker.
	if skipped := len(requested) - len(users); skipped > 0 {
		return partialStartError(skipped)
	}
	return nil
}

// Reload updates dispatcher limits and handles configuration changes.
// Since Xray does not support granular inbound reconstruction without an
// instance restart for most transport/TLS settings, it triggers a full restart
// if any kernel-affecting fields (hash mismatch) have changed.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	newHash := kernel.ComputeHash(nodeConfig, users)

	x.mu.Lock()
	same := x.instance != nil && x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
	if same {
		x.commitUsersLocked(slices.Clone(users), users, 0)
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
		return nil
	}
	x.mu.Unlock()

	nlog.Core().Info("xray: configuration changed, performing full restart")
	return x.startLocked(nodeConfig, users, tls)
}

// Stop gracefully shuts down the kernel, draining active connections first.
func (x *Xray) Stop() {
	// Interrupt a download before waiting for a Start holding lifecycleMu.
	x.mu.Lock()
	x.stopping++
	if x.geoCancel != nil {
		x.geoCancel()
	}
	x.mu.Unlock()
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.stopGenerations()
	x.mu.Lock()
	x.stopping--
	x.mu.Unlock()
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. The dispatcher intentionally no longer wraps transport links,
// so traffic accounting must come from xray-core itself.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	x.mu.Lock()
	traffic = x.aggregateStatsLocked()
	x.mu.Unlock()
	aliveIPs, connCount = x.ledger.snapshot()
	return traffic, aliveIPs, connCount, nil
}

func (x *Xray) CloseConnection(_ context.Context, _ string) error {
	// No-op: xray doesn't support force-closing individual connections.
	// User removal goes through RemoveUsers which removes the inbound user.
	return nil
}

// CloseUserConnections interrupts every live link that authenticated with the
// user UUID, on the running instance and on instances still draining. User
// removal already does this through the dispatcher's user set; this is for
// callers that need to cut a user that stays registered.
func (x *Xray) CloseUserConnections(_ context.Context, uuid string) error {
	x.mu.Lock()
	dispatchers := append(x.drainingDispatchersLocked(), x.limitDispatcher)
	x.mu.Unlock()
	for _, ld := range dispatchers {
		if ld != nil {
			ld.CloseUUID(uuid)
		}
	}
	return nil
}

// SetSpeedBucketFuncs connects tentative admissions to the same tracker
// that publishes the applied users. Older callers may omit both functions.
func (k *Xray) SetSpeedBucketFuncs(stage func(uid int, uuid string, speedLimit int64) *rate.Limiter, discard func(uid int, uuid string)) {
	k.lifecycleMu.Lock()
	defer k.lifecycleMu.Unlock()
	k.stageBucket, k.discardBucket = stage, discard
}

// SetSpeedLimitFunc wires xray's patched bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.mu.Lock()
	defer x.mu.Unlock()
	x.speedLimitFunc = fn
	x.configureBandwidth(x.instance, fn, x.users, nil)
}

// RefreshUserLimiters rebinds the applied accounts after Service restores
// the authoritative snapshot. A nil lookup result clears a stale bucket.
func (k *Xray) RefreshUserLimiters() {
	k.lifecycleMu.Lock()
	defer k.lifecycleMu.Unlock()
	k.updateBandwidthLimits(nil)
}

// SetDeviceLimitFunc is a no-op for xray — device limits are already
// gate-kept by LimitDispatcher at dispatch time.
func (x *Xray) SetDeviceLimitFunc(_ func(string) (int, bool)) {}

// UpdateGlobalDevices is a no-op for xray — xray handles device limits differently.
func (x *Xray) UpdateGlobalDevices(_ map[int][]string) {}

// ClearGlobalDevices is a no-op for xray.
func (x *Xray) ClearGlobalDevices() {}

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	// An existing ID with a new UUID is a replacement: its old account must
	// leave the inbound and the new one join it, or the dispatcher (pinned to
	// the new UUID) would lock the user out.
	// Preserve input order: if two new accounts claim the same key, the
	// first successful registration wins, not a random map iteration.
	merged := slices.Clone(x.users)
	positions := make(map[int]int, len(merged))
	for i, u := range merged {
		positions[u.ID] = i
	}
	for _, u := range users {
		if idx, ok := positions[u.ID]; ok {
			merged[idx] = u
		} else {
			positions[u.ID] = len(merged)
			merged = append(merged, u)
		}
	}

	toAdd, toReplace := kernel.UserDiff(x.users, merged)
	if len(toAdd) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.commitUsersLocked(merged, merged, 0)
		x.mu.Unlock()
		x.updateDispatcherLimits(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		if x.sharedRealityLedgerEnabled() {
			x.mu.Unlock()
			return 0, err
		}
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.startLocked(nc, merged, t); err != nil {
			return 0, err
		}
		return len(toAdd), nil
	}

	x.mu.Unlock()
	added, _, err := x.applyUserChanges(um, merged, toAdd, toReplace)
	return added, err
}

// RemoveUsers removes users from the running kernel via xray's UserManager API.
// Truly hitless for supported protocols — remaining connections unaffected.
// The removed users' live links are interrupted, and their new (mux/XUDP)
// dispatches refused, when updateDispatcherLimits installs the kept set.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept, revoked []model.UserSpec
	removed := 0
	for _, u := range x.users {
		if _, rm := removeSet[u.ID]; rm {
			revoked = append(revoked, u)
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	if len(kept) == 0 && !x.sharedRealityLedgerEnabled() {
		x.mu.Unlock()
		// Install the empty set first: it interrupts the removed users'
		// live links and refuses their new dispatches, so the instance
		// drains at once instead of serving them while Stop waits.
		x.updateDispatcherLimits(nil)
		x.stopGenerations()
		return removed, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		if x.sharedRealityLedgerEnabled() {
			x.mu.Unlock()
			return 0, err
		}
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.startLocked(nc, kept, t); err != nil {
			return 0, err
		}
		return removed, nil
	}
	x.mu.Unlock()

	ctx := context.Background()
	actualRemoved := 0
	for _, u := range revoked {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser skipped", "user", u.ID, "error", err)
			continue
		}
		x.owners.remove(u.ID)
		actualRemoved++
	}

	x.mu.Lock()
	x.users = kept
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, kept)
	x.mu.Unlock()
	x.updateDispatcherLimits(kept)
	x.removeBandwidthLimits(revoked)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(kept))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported. Live links of removed
// users, and of the old UUID of a user whose UUID changed, are interrupted
// when updateDispatcherLimits installs the new set.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	added, removed = len(toAdd), len(toRemove)

	if len(users) == 0 && !x.sharedRealityLedgerEnabled() {
		x.mu.Unlock()
		// As RemoveUsers does for the last user: install the empty set
		// first, then stop. Keeping an instance with no users would serve
		// anyone on inbounds that read an empty account list as "no
		// authentication" (http), and a restart would do just that.
		x.updateDispatcherLimits(nil)
		x.stopGenerations()
		return 0, removed, nil
	}

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.commitUsersLocked(slices.Clone(users), users, 0)
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		if x.sharedRealityLedgerEnabled() {
			x.mu.Unlock()
			return 0, 0, umErr
		}
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.startLocked(nc, users, t); err != nil {
			return 0, 0, err
		}
		return
	}

	x.mu.Unlock()
	return x.applyUserChanges(um, users, toAdd, toRemove)
}

// Remove and revoke before adding replacements. Publish only accounts the
// inbound accepted. A partial failure must remain visible to the next diff,
// even when the requested set is identical to a previous successful Start.
func (x *Xray) applyUserChanges(um xrayProxy.UserManager, desired, toAdd, toRemove []model.UserSpec) (added, removed int, err error) {
	ctx := context.Background()
	x.mu.Lock()
	proto, nc := x.protocol, x.nodeConfig
	inst, lookup, previous := x.instance, x.speedLimitFunc, x.users
	x.mu.Unlock()
	bm := bandwidthManager(inst)
	provisional := provisionalUUIDs(nc, previous, desired, toAdd)
	var failures []error
	pending := make(map[int]bool, len(toAdd))
	for _, u := range toAdd {
		pending[u.ID] = true
	}
	applied := make([]model.UserSpec, 0, len(desired))
	for _, u := range desired {
		if !pending[u.ID] {
			applied = append(applied, u)
		}
	}
	for _, u := range toRemove {
		if e := um.RemoveUser(ctx, userEmail(u.ID)); e != nil {
			failures = append(failures, fmt.Errorf("xray: cannot remove user %d", u.ID))
		} else {
			x.owners.remove(u.ID)
			removed++
		}
	}
	if len(toRemove) > 0 {
		x.updateDispatcherLimits(applied)
		x.removeBandwidthLimits(toRemove)
	}
	for _, u := range toAdd {
		key, e := x.owners.check(nc, u)
		if e != nil {
			failures = append(failures, e)
			continue
		}
		account, e := toMemoryUser(proto, nc, u)
		if e != nil {
			failures = append(failures, fmt.Errorf("xray: cannot build account for user %d", u.ID))
			continue
		}
		// The validator may authenticate immediately after AddUser. Install
		// the successor's own limit first, and undo it if registration fails.
		staged := x.bindBandwidth(bm, lookup, u, provisional[u.UUID])
		if e = um.AddUser(ctx, account); e != nil {
			if staged {
				x.discardBucket(u.ID, u.UUID)
			}
			if bm != nil {
				bm.SetUserLimiter(account.Email, nil)
			}
			failures = append(failures, fmt.Errorf("xray: cannot add user %d", u.ID))
			continue
		}
		x.owners.claim(u.ID, key)
		applied = append(applied, u)
		added++
	}
	hash := kernel.ComputeHash(nc, applied)
	x.mu.Lock()
	x.commitUsersLocked(applied, desired, added)
	x.lastKernelHash = hash
	if x.statsUsers == nil {
		x.statsUsers = make(statsKeys)
	}
	x.statsUsers.add(applied)
	x.mu.Unlock()
	if len(toAdd) > 0 {
		x.updateDispatcherLimits(applied)
	}
	return added, removed, errors.Join(failures...)
}

var _ kernel.Kernel = (*Xray)(nil)

// ─── Internal helpers ───────────────────────────────────────────────────────

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "hysteria":
		account, err := (&hysteriaaccount.Account{Auth: u.UUID}).AsAccount()
		if err != nil {
			return nil, err
		}
		mu.Account = account
	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if key, ok := ss2022UserKey(nc.Cipher, u.UUID); ok {
			// 2022-blake3 multi-user mode: the same key buildShadowsocks
			// configures, or the inbound cannot decode it.
			raw, err := base64.StdEncoding.DecodeString(key)
			if err != nil {
				return nil, fmt.Errorf("decode SS2022 user key: %w", err)
			}
			if len(raw) != ss2022Methods[strings.ToLower(nc.Cipher)].size {
				return nil, fmt.Errorf("invalid SS2022 key length for %s", nc.Cipher)
			}
			mu.Account = &ss2022.MemoryAccount{Key: raw}
		} else {
			// Traditional SS — build via getCipher path
			ct, err := parseCipherType(nc.Cipher)
			if err != nil {
				return nil, err
			}
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name string to the xray CipherType enum.
func parseCipherType(cipher string) (shadowsocks.CipherType, error) {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305", "aead_chacha20_poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305", "aead_xchacha20_poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305, nil
	case "none", "plain":
		return shadowsocks.CipherType_UNKNOWN, fmt.Errorf("unsupported shadowsocks cipher %q", cipher)
	default:
		return shadowsocks.CipherType_AES_256_GCM, nil
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

type partialStartError int

func (e partialStartError) Error() string {
	return fmt.Sprintf("xray: VLESS started with a valid subset, skipped %d invalid or duplicate accounts", int(e))
}

func (partialStartError) PartialStart() bool { return true }

// The validator key is not necessarily the credential that a dispatcher
// pins to a live link. In particular VLESS ignores two routing bytes, and
// Shadowsocks 2022 indexes the hash of the fixed-width key.
func authenticationKey(nc *model.NodeSpec, u model.UserSpec) (string, error) {
	if u.ID <= 0 || u.UUID == "" {
		return "", fmt.Errorf("xray: invalid account for user %d", u.ID)
	}
	switch nc.Protocol {
	case "vless", "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return "", fmt.Errorf("xray: invalid UUID for user %d", u.ID)
		}
		if nc.Protocol == "vless" {
			id = vless.ProcessUUID(id)
		}
		return string(id[:]), nil
	case "trojan":
		return string(trojanHexSha224(u.UUID)), nil
	case "shadowsocks":
		user, err := toMemoryUser(nc.Protocol, nc, u)
		if err != nil {
			return "", fmt.Errorf("xray: invalid shadowsocks account for user %d", u.ID)
		}
		switch account := user.Account.(type) {
		case *shadowsocks.MemoryAccount:
			return string(account.Key), nil
		case *ss2022.MemoryAccount:
			key := ss2022.DeriveUserPSKHash(account.Key)
			return string(key[:]), nil
		}
		return "", errors.New("xray: unsupported shadowsocks account")
	case "hysteria":
		// The Hysteria validator has separate UUID and raw-string indexes.
		if id, err := googleUUID.Parse(u.UUID); err == nil {
			id[6], id[7] = 0, 0
			return "id:" + string(id[:]), nil
		}
		return "auth:" + u.UUID, nil
	case "socks", "http":
		return u.UUID, nil
	default:
		return "", errors.New("xray: unsupported inbound protocol")
	}
}

// Only successful validator operations change ownership. A failed removal
// revokes dispatch permission but must not free a still-registered key.
type authOwners struct {
	byKey map[string]int
	byID  map[int]string
}

func (a *authOwners) check(nc *model.NodeSpec, u model.UserSpec) (string, error) {
	key, err := authenticationKey(nc, u)
	if err != nil {
		return "", err
	}
	if _, ok := a.byID[u.ID]; ok {
		return "", fmt.Errorf("xray: duplicate account for user %d", u.ID)
	}
	if owner, ok := a.byKey[key]; ok {
		return "", fmt.Errorf("xray: duplicate authentication key for user %d, already registered to user %d", u.ID, owner)
	}
	return key, nil
}

func (a *authOwners) claim(uid int, key string) {
	if a.byID == nil {
		a.byID = make(map[int]string)
		a.byKey = make(map[string]int)
	}
	a.byID[uid], a.byKey[key] = key, uid
}

func (a *authOwners) remove(uid int) {
	if key, ok := a.byID[uid]; ok {
		delete(a.byKey, key)
		delete(a.byID, uid)
	}
}

func prepareFullUsers(nc *model.NodeSpec, users []model.UserSpec, coldVLESS bool) ([]model.UserSpec, authOwners, error) {
	if nc.Protocol == "hysteria" && nc.Version != 2 {
		return nil, authOwners{}, errors.New("xray: unsupported hysteria version")
	}
	if len(users) == 0 {
		return nil, authOwners{}, errors.New("xray: no valid users for inbound")
	}
	owners := authOwners{byID: make(map[int]string, len(users)), byKey: make(map[string]int, len(users))}
	valid := make([]model.UserSpec, 0, len(users))
	for _, u := range users {
		key, err := owners.check(nc, u)
		if err != nil {
			if !coldVLESS {
				return nil, authOwners{}, err
			}
			continue
		}
		owners.claim(u.ID, key)
		valid = append(valid, u)
	}
	if len(valid) == 0 {
		return nil, authOwners{}, errors.New("xray: no valid VLESS users for inbound")
	}
	return valid, owners, nil
}

func (x *Xray) ensureGeoData(nc *model.NodeSpec) error {
	needIP, needSite := kernel.NeedsGeoIP(nc.Routes), kernel.NeedsGeoSite(nc.Routes)
	x.mu.Lock()
	if x.stopping != 0 {
		x.mu.Unlock()
		return context.Canceled
	}
	parent := x.lifecycleCtx
	if parent == nil {
		parent = context.Background()
	}
	if !needIP && !needSite {
		x.mu.Unlock()
		return parent.Err()
	}
	ctx, cancel := context.WithCancel(parent)
	x.geoCancel = cancel
	x.mu.Unlock()
	defer func() {
		cancel()
		x.mu.Lock()
		x.geoCancel = nil
		x.mu.Unlock()
	}()
	dir := x.cfg.GeoDataDir
	err := geodata.EnsureContext(ctx, dir, needIP, needSite, "xray")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		nlog.Core().Warn("geo database unavailable", "error", err)
	}
	return os.Setenv("XRAY_LOCATION_ASSET", dir)
}

// marshalConfig builds the xray JSON config and returns the raw bytes.
func marshalConfig(cfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) ([]byte, error) {
	cfgMap, err := buildConfig(cfg, nc, users, tls)
	if err != nil {
		return nil, err
	}
	if cfg.SharedReality != nil && cfg.SharedReality.Enabled && isSharedRealityNode(nc) {
		// Accounting is mandatory for aliases, even with custom policy files.
		policy := cfgMap["policy"].(M)
		levels := policy["levels"].(M)
		level := levels["0"].(M)
		level["statsUserUplink"] = true
		level["statsUserDownlink"] = true
	}
	data, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout owns cleanup on every error. A timed-out Start may
// still hold statusLock, so its only Close must run off the caller's path.
func startWithTimeout(inst interface {
	Start() error
	Close() error
}, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- inst.Start() }()
	select {
	case err := <-done:
		if err != nil {
			inst.Close()
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		go func() { <-done; inst.Close() }()
		return fmt.Errorf("start xray: timeout after %v: %w", timeout, context.DeadlineExceeded)
	}
}

// Remove just the revoked accounts. Resetting the entire manager briefly
// bypasses limits for unrelated Vision connections racing an update.
func (x *Xray) removeBandwidthLimits(removed []model.UserSpec) {
	x.discardStagedUsers(removed)
	x.mu.Lock()
	inst := x.instance
	x.mu.Unlock()
	if inst == nil {
		return
	}
	if bm, ok := inst.GetFeature(featurebandwidth.ManagerType()).(featurebandwidth.Manager); ok {
		for _, u := range removed {
			bm.SetUserLimiter(userEmail(u.ID), nil)
		}
	}
}

// A speculative UUID lookup might resolve to a rejected candidate or to
// the incumbent during an ownership transfer. Bind those users from their
// own applied speeds until the authoritative snapshot has been published.
func provisionalUUIDs(nc *model.NodeSpec, previous, desired, binding []model.UserSpec) map[string]bool {
	if len(binding) == 0 || (len(previous) == 0 && len(desired) == len(binding)) {
		return nil
	}
	// Compare the same identifiers the validator uses. In particular
	// VLESS aliases can differ in the two route bytes of a UUID.
	keyFor := func(u model.UserSpec) string {
		if nc != nil {
			if key, err := authenticationKey(nc, u); err == nil {
				return key
			}
		}
		return u.UUID
	}
	sources := make(map[string]int, len(previous)+len(desired))
	for _, source := range [][]model.UserSpec{previous, desired} {
		for _, u := range source {
			key := keyFor(u)
			if uid, ok := sources[key]; ok && uid != u.ID {
				sources[key] = 0 // multiple possible owners
			} else {
				sources[key] = u.ID
			}
		}
	}
	var ambiguous map[string]bool
	for _, u := range binding {
		if sources[keyFor(u)] != u.ID {
			if ambiguous == nil {
				ambiguous = make(map[string]bool)
			}
			ambiguous[u.UUID] = true
		}
	}
	return ambiguous
}

// Commit the successful subset and leave retained, unchanged buckets alone.
// In particular a rejected addition never causes another user's UUID to be
// looked up in the speculative snapshot. Called with mu and lifecycleMu held.
func (x *Xray) commitUsersLocked(applied, desired []model.UserSpec, prebound int) {
	previous := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		previous[u.ID] = u
	}
	var changed []model.UserSpec
	// Successful additions occupy the suffix and were bound before AddUser.
	for _, u := range applied[:len(applied)-prebound] {
		if old, ok := previous[u.ID]; !ok || old.UUID != u.UUID || old.SpeedLimit != u.SpeedLimit {
			changed = append(changed, u)
		}
	}
	if len(changed) != 0 {
		x.configureBandwidth(x.instance, x.speedLimitFunc, changed, provisionalUUIDs(x.nodeConfig, x.users, desired, changed))
	}
	x.users = applied
}

func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if users == nil {
		users = x.users
	}
	x.configureBandwidth(x.instance, x.speedLimitFunc, users, nil)
}

func bandwidthManager(inst *xrayCore.Instance) featurebandwidth.Manager {
	if inst == nil {
		return nil
	}
	bm, _ := inst.GetFeature(featurebandwidth.ManagerType()).(featurebandwidth.Manager)
	return bm
}

func (x *Xray) discardStagedUsers(users []model.UserSpec) {
	if x.discardBucket != nil {
		for _, u := range users {
			if u.SpeedLimit > 0 {
				x.discardBucket(u.ID, u.UUID)
			}
		}
	}
}

func (x *Xray) configureBandwidth(inst *xrayCore.Instance, fn func(string) *rate.Limiter, users []model.UserSpec, provisional map[string]bool) (staged []model.UserSpec) {
	bm := bandwidthManager(inst)
	for _, u := range users {
		if x.bindBandwidth(bm, fn, u, provisional[u.UUID]) {
			staged = append(staged, u)
		}
	}
	return staged
}

// Under lifecycleMu. A writer retains its first bucket pointer for its
// whole lifetime. Stage the same bucket that UpdateBuckets will publish.
func (x *Xray) bindBandwidth(bm featurebandwidth.Manager, lookup func(string) *rate.Limiter, u model.UserSpec, provisional bool) (staged bool) {
	if bm == nil {
		return false
	}
	var bucket *rate.Limiter
	if u.SpeedLimit > 0 {
		if lookup != nil && !provisional {
			bucket = lookup(u.UUID)
		}
		if x.stageBucket != nil && x.discardBucket != nil {
			// Pre-revocation can hide the previous UUID owner from the
			// dispatcher while the published snapshot still points to it.
			// Only the tracker can verify UID, UUID and speed together.
			published := bucket
			bucket = x.stageBucket(u.ID, u.UUID, int64(u.SpeedLimit))
			staged = bucket != nil && bucket != published
		}
		if bucket == nil {
			// Compatibility for kernels without a staging provider.
			// A stale or missing snapshot must not let the first writer
			// select the unlimited path. Use the applied owner's rate.
			const bytesPerMbps = 1_000_000 / 8
			bps := min(u.SpeedLimit, math.MaxInt/bytesPerMbps) * bytesPerMbps
			bucket = rate.NewLimiter(rate.Limit(bps), bps)
		}
	}
	bm.SetUserLimiter(userEmail(u.ID), bucket)
	return staged
}

// updateDispatcherLimits configures the LimitDispatcher with the current user
// set: admission (removed users are refused and their live links
// interrupted) and device limits. Speed limits are enforced by the patched
// xray-core bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	nc := x.nodeConfig
	draining := x.drainingDispatchersLocked()
	x.mu.Unlock()
	syncDrainingDispatchers(draining, ld, users, x.cfg.DeviceLimitEnforce)
	if ld == nil {
		if x.audit != nil {
			x.audit.UpdateContext(nc, users)
		}
		return
	}
	x.configureDispatcher(ld, nc, users)
}

// drainingDispatchersLocked returns the dispatchers of instances that keep
// serving their live connections until drained: retired shared REALITY
// generations, and non-ledger instances replaced by Start or stopped.
// Must be called with x.mu held.
func (x *Xray) drainingDispatchersLocked() []*LimitDispatcher {
	var dispatchers []*LimitDispatcher
	for _, generation := range x.sharedRetired {
		if generation.dispatcher != nil {
			dispatchers = append(dispatchers, generation.dispatcher)
		}
	}
	for ld := range x.drainingLDs {
		dispatchers = append(dispatchers, ld)
	}
	return dispatchers
}

// syncDrainingDispatchers installs the current user set on dispatchers of
// instances that are still draining, so a user removed (or re-keyed) after
// its instance was replaced loses those connections as well. Users that stay
// keep them. Each pins credentials the way its own instance's protocol does
// (set by configureDispatcher when it started). current is skipped: the
// caller configures it with its audit context.
func syncDrainingDispatchers(dispatchers []*LimitDispatcher, current *LimitDispatcher, users []model.UserSpec, enforceDeviceLimit bool) {
	for _, ld := range dispatchers {
		if ld == nil || ld == current {
			continue
		}
		// The old inbound has no new accounts. Never rehabilitate an
		// old authenticated session when a UID is removed and later reused.
		ld.mu.RLock()
		previous := ld.identities
		credentialOf := ld.credentialOf
		ld.mu.RUnlock()
		kept := make([]model.UserSpec, 0, len(previous))
		for _, u := range users {
			if identity, ok := previous[u.ID]; ok && identity.uuid == u.UUID {
				kept = append(kept, u)
			}
		}
		ld.installUsers(dispatcherUserSet(kept, credentialOf, enforceDeviceLimit))
	}
}

// credentialFor returns how the node's inbound identifies a user by its panel
// UUID, in the form accountCredential reports a session's account in:
// VLESS/VMess compare the UUID's bytes, Shadowsocks 2022 the derived key and
// every other protocol the exact configured string. A nil node keeps the
// UUID-normalising form.
func credentialFor(nc *model.NodeSpec) func(uuid string) string {
	if nc == nil {
		return normalizeCredential
	}
	switch nc.Protocol {
	case "vless", "vmess":
		return normalizeCredential
	case "shadowsocks":
		cipher := nc.Cipher
		return func(uuid string) string {
			if key, ok := ss2022UserKey(cipher, uuid); ok {
				return key
			}
			return uuid
		}
	}
	return func(uuid string) string { return uuid }
}

// dispatcherUserSet builds the LimitDispatcher maps for users. Both the
// stats email and the UUID map to the user ID; credentialOf (nil means
// normalizeCredential) pins the credential each email must present.
func dispatcherUserSet(users []model.UserSpec, credentialOf func(uuid string) string, enforceDeviceLimit bool) (emailToUID, deviceLimits map[string]int, credentials map[string]string, identities map[int]admissionIdentity) {
	if credentialOf == nil {
		credentialOf = normalizeCredential
	}
	emailToUID = make(map[string]int, len(users)*2)
	deviceLimits = make(map[string]int)
	credentials = make(map[string]string, len(users))
	identities = make(map[int]admissionIdentity, len(users))
	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		credentials[email] = credentialOf(u.UUID)
		identities[u.ID] = admissionIdentity{uuid: u.UUID, plan: u.DeviceLimit}
		if enforceDeviceLimit && u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
	}
	return emailToUID, deviceLimits, credentials, identities
}

func (x *Xray) configureDispatcher(ld *LimitDispatcher, nc *model.NodeSpec, users []model.UserSpec) {
	if ld == nil {
		return
	}
	credentialOf := credentialFor(nc)
	ld.mu.Lock()
	ld.ledger = &x.ledger
	ld.mu.Unlock()
	ld.setCredentialFunc(credentialOf)
	ld.installUsers(dispatcherUserSet(users, credentialOf, x.cfg.DeviceLimitEnforce))
	if x.audit != nil {
		logger := ld.auditLog()
		if logger == nil {
			ld.SetAuditLogger(x.audit.forContext(nc, users))
		} else {
			logger.UpdateContext(nc, users)
		}
	}
}

// xrayCreationMu serialises xrayCore.New() + globalLimitDispatcher capture
// so that concurrent Xray instances in multi-node mode each capture their
// own LimitDispatcher.
var xrayCreationMu sync.Mutex
