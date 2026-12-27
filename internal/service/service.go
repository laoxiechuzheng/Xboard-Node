package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/audit"
	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/cert/dnsproviders"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	speedTracker *limiter.SpeedTracker
	cert         *cert.Manager
	// certRenewedFn replaces cert.CertRenewed in tests; nil uses the manager.
	certRenewedFn func() bool
	auditClient   *audit.Handle

	lastConfig *model.NodeSpec  // latest validated desired config, retained for retries
	lastUsers  []model.UserSpec // full desired list, including credentials held for a config retry
	// A validated config can fail even with no old listener or new identity.
	configRetryPending bool
	// deferredUsers contains only new identities from a failed config+users
	// batch. Independent grants can still reach the old listener.
	deferredUsers []model.UserSpec

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel.
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
	}

	pushInterval int // seconds
	pullInterval int // seconds

	lastUserHash   string     // hash of user list for change detection
	lastConfigHash string     // reconciled config hash, empty when application failed
	pullBackoff    apiBackoff // backoff for panel pull failures
	pushBackoff    apiBackoff // backoff for panel push failures

	// pushActive prevents overlapping push goroutines.
	pushActive atomic.Bool
	pushWG     sync.WaitGroup
	// pullMu guards pullActive (a pull goroutine is in flight, so pulls never
	// overlap) and pullRerun (a resync pull arrived during that pull and must
	// run once it finishes).
	pullMu     sync.Mutex
	pullActive bool
	pullRerun  bool
	// pullResults delivers async pull results back to the main goroutine.
	pullResults chan pullResult
	// userEventSeq counts pushed user events (sync.users, sync.user.delta)
	// handled by the event loop. A pull records it before polling; if it moved
	// by the time the result is applied, the pulled entries of the users those
	// events touched may predate them, so mergePulledUsers keeps the local
	// entries for those users.
	userEventSeq atomic.Uint64
	// userEventMarks records which users each pushed user event touched, for
	// mergePulledUsers (main goroutine only). Marks a finished pull no longer
	// needs are trimmed; past maxUserEventMarks the oldest are dropped and
	// userEventMarksFloor rises to the newest dropped seq, so a pull that
	// started before it treats every user as touched.
	userEventMarks      []userEventMark
	userEventMarksFloor uint64
	// configEventSeq counts pushed configs (sync.config) received by the event
	// loop, even when unchanged or awaiting retry. An older pull must not
	// supersede the most recent validated push.
	configEventSeq atomic.Uint64
	// stalePullDiscards counts consecutive pull results that carried stale
	// data (main goroutine only). Each one schedules a jittered re-pull, up to
	// maxStalePullRepulls in a row; after that the periodic pull reconciles.
	stalePullDiscards int
	// stalePullJitter bounds the random delay before that re-pull.
	stalePullJitter time.Duration

	wsClient        controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents        chan controlplane.Event        // receives data events from push transport
	wsStatusCh      chan controlplane.StatusChange // receives push connectivity notifications
	wsCancel        context.CancelFunc             // cancels the WS client goroutine
	wsDisconnectAt  time.Time                      // when WS last disconnected (zero if connected)
	wsResyncPending atomic.Bool
	// lastWSConnected tracks the connection state observed by the device
	// report ticker. It is used as a fallback to force a device snapshot on a
	// reconnect even if a WS status notification was dropped.
	lastWSConnected  atomic.Bool
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient, wsDisconnectAt (buildMetrics vs main loop).
	metricsMu sync.RWMutex
}

// pullResult carries the outcome of an async pull back to the main goroutine.
type pullResult struct {
	config     *model.NodeSpec
	users      []model.UserSpec
	configHash string
	userHash   string
	// userEventSeq and configEventSeq are the Service counters when the pull
	// started; mailboxGen is the machine mailbox's user generation then.
	userEventSeq   uint64
	configEventSeq uint64
	mailboxGen     uint64
}

// userEventMark records the users one pushed user event touched; all marks a
// full list (sync.users), which touches every user.
type userEventMark struct {
	seq uint64
	ids []int
	all bool
}

// maxUserEventMarks bounds userEventMarks while no pull completes.
const maxUserEventMarks = 4096

// apiBackoff skips the next periodic attempt after a failed one. Attempts
// only run when no skip is pending, so consecutive failures never widen the
// gap: this is a fixed skip-one, not an exponential backoff. Resync pulls
// bypass it.
type apiBackoff struct {
	mu      sync.Mutex
	skipOne bool
}

// shouldSkip reports whether this periodic attempt is skipped and consumes
// the pending skip.
func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	skip := b.skipOne
	b.skipOne = false
	return skip
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipOne = false
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	b.skipOne = true
	b.mu.Unlock()
}

func New(cfg *config.Config) *Service {
	var cp controlplane.ControlPlane
	if cfg.IsStandalone() {
		cp = controlplane.NewLocalControlPlane(cfg)
	} else {
		cp = controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	}
	return newService(cfg, cp)
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)
	kcfg := cfg.Kernel
	var auditClient *audit.Handle
	if cfg.Audit.URL != "" {
		handle, auditErr := audit.Acquire(audit.Config{
			URL: cfg.Audit.URL, Secret: cfg.Audit.Secret, Site: cfg.Audit.Site,
			AgentID: cfg.Audit.AgentID, QueueSize: cfg.Audit.QueueSize, BatchSize: cfg.Audit.BatchSize,
		})
		if auditErr != nil {
			// Audit is best effort: a bad uploader must never stop the proxy.
			nlog.Core().Error("audit uploader disabled", "instance", cfg.InstanceID, "error", auditErr)
		} else {
			auditClient = handle
			kcfg.AuditSink = handle
		}
	}

	var k kernel.Kernel
	switch cfg.Kernel.Type {
	case "singbox":
		k = singbox.New(kcfg)
	case "xray":
		k = xray.New(kcfg)
	default:
		nlog.Core().Warn("unsupported kernel type, defaulting to sing-box", "type", cfg.Kernel.Type)
		k = singbox.New(kcfg)
	}

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	return &Service{
		cfg:          cfg,
		source:       cp,
		sink:         cp,
		kernel:       k,
		tracker:      tracker.New(),
		limiter:      l,
		speedTracker: st,
		cert:         certMgr,
		auditClient:  auditClient,
		wsEvents:     make(chan controlplane.Event, 64),
		wsStatusCh:   make(chan controlplane.StatusChange, 16),
		pullResults:  make(chan pullResult, 1),

		stalePullJitter: wsPullJitter,
	}
}

func (s *Service) Run(ctx context.Context) error {
	if s.auditClient != nil {
		defer s.auditClient.Close()
	}
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	kernelStopped := false
	defer func() {
		if !kernelStopped {
			s.kernel.Stop()
		}
	}()

	// Set up tickers
	trackTicker := time.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pushInterval := time.Duration(math.Max(float64(s.pushInterval), 5)) * time.Second
	pullInterval := time.Duration(s.pullInterval) * time.Second
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := time.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(time.Duration(s.cfg.WS.DiscoveryInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)

	for {
		select {
		case <-ctx.Done():
			if s.sharedRealityBillingEnabled() {
				s.kernel.Stop()
				kernelStopped = true
				// Shared Xray retains its final cumulative ledger after draining.
				traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(context.Background())
				if err != nil {
					nlog.Core().Warn("failed to collect final shared REALITY traffic", "error", err)
				} else {
					s.tracker.Process(traffic, aliveIPs, connCount)
				}
			}
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsync()

		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			// Poll even when WebSocket is connected. WS push gives low latency, while
			// ETag-backed REST polling repairs any missed user/config events.
			nlog.Core().Debug("polling from API")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case <-wsDiscoveryTicker.C:
			s.wsDiscovery(ctx)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.handleWSEvent(ctx, event)
		}
	}
}

// wireKernelCallbacks registers the speed-limit lookup unconditionally and
// the device-limit lookup only when enforcement is enabled. Device IPs are
// always tracked and reported to the panel; with enforcement disabled
// (default) an over-limit user is recorded but never rejected.
func (s *Service) wireKernelCallbacks() {
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	if s.cfg.Kernel.DeviceLimitEnforce {
		s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	}
}
func (s *Service) initialSetup(ctx context.Context) error {
	// Register kernel callbacks before the push/poll branch.
	s.wireKernelCallbacks()

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}

	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert()); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.updateUserState(bootstrap.Users)

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if len(bootstrap.Users) == 0 {
		s.configRetryPending = false
		s.lastConfigHash = computeConfigHash(bootstrap.Config)
		nlog.Core().Warn("no users, kernel will not start until users are available")
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	s.applyRemoteOverrides(ctx, bootstrap.Config)
	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		s.configRetryPending = true
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil {
		return false
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" &&
		!config.IsLogLevelDisabled(s.cfg.Kernel.LogLevel) &&
		nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) bool {
	if newCfg == nil {
		return false
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		nlog.Core().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			nlog.Core().Info(msg)
		}
	}
	return changed
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed mailbox with bootstrap state so delta events can be applied
	// incrementally instead of always triggering REST reconciliation.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	// One drain is one batch. Never hot-apply its candidate credentials
	// separately after a failed config switch.
	configChanged := state.HasConfig && s.stagePushedConfig(ctx, state.Config)
	usersChanged := false
	if state.HasUsers {
		// The drained list is a full list, but only the users the drained
		// events named count as touched by a push.
		s.noteUserEvent(state.TouchedUserIDs, state.TouchedAllUsers)
		if !configChanged {
			s.applyPushedUsers(ctx, state.Users)
		} else if computeUserHash(state.Users) != s.lastUserHash {
			s.invalidateUserCache()
			s.updateUserState(state.Users)
			usersChanged = true
		}
	}
	if configChanged {
		s.applyChanges(ctx, true, usersChanged)
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if !s.wsResyncPending.CompareAndSwap(false, true) {
		return
	}
	if s.nodeLog != nil {
		s.nodeLog.Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	} else {
		nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	}
	s.scheduleResyncAsync(ctx, wsPullJitter)
}

// wsPullJitter spreads REST reconciliation pulls after WS events across a few
// seconds. Without it, every node service that reconnects at the same moment
// hits the panel API simultaneously, causing CPU/traffic spikes.
const wsPullJitter = 5 * time.Second

// scheduleResyncAsync runs resyncViaAPIAsync after a random delay in
// [0, maxJitter]. A zero maxJitter pulls immediately.
func (s *Service) scheduleResyncAsync(ctx context.Context, maxJitter time.Duration) {
	if maxJitter <= 0 {
		s.resyncViaAPIAsync(ctx)
		return
	}
	delay := time.Duration(rand.Int64N(int64(maxJitter) + 1))
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return
		}
		s.resyncViaAPIAsync(ctx)
	}()
}

// scheduleDeviceReportAsync runs a forced device report after a random delay
// in [0, maxJitter]. Jitter spreads reconnect reports across nodes so a
// machine-wide WS reconnect does not stampede the panel.
func (s *Service) scheduleDeviceReportAsync(ctx context.Context, maxJitter time.Duration) {
	delay := time.Duration(0)
	if maxJitter > 0 {
		delay = time.Duration(rand.Int64N(int64(maxJitter) + 1))
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return
		}
		s.sendDeviceReportForce(ctx)
	}()
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: clear disconnect timestamp, REST poll to catch missed events.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.requestWSResync(ctx, "drop_detected")
	}
	if status.Connected {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			nlog.Core().Info("ws connected")
		}
		// After reconnect, proactively pull once to ensure we haven't missed
		// any updates during the disconnection window.
		s.scheduleResyncAsync(ctx, wsPullJitter)
		// The panel clears node devices on disconnect and only restores them
		// when the node reports again. Force a full device snapshot now so the
		// global online-device count recovers immediately instead of waiting
		// for the next online/offline transition.
		s.scheduleDeviceReportAsync(ctx, wsPullJitter)
	} else {
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		s.lastWSConnected.Store(false)
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
		s.scheduleResyncAsync(ctx, wsPullJitter)
	}
}

// wsDiscovery periodically checks WS availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if panel now has
//     WS enabled. If so, create and start a WS client. This handles the case
//     where WS was not enabled at startup but enabled later.
//
//  2. WS disconnected for >10 min: Re-handshake to check if WS config changed.
//     If WS is now disabled, stop the WS client and switch to REST-only.
//     If WS config changed (different URL/channel), restart with new config.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.resyncViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		}
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		if s.wsCancel != nil {
			s.wsCancel()
		}
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// stagePushedConfig validates a push before combining it with any users from
// the same mailbox drain. The hash is committed only on successful application.
func (s *Service) stagePushedConfig(ctx context.Context, cfg *model.NodeSpec) bool {
	if cfg == nil {
		return false
	}
	newConfigHash := computeConfigHash(cfg)
	if newConfigHash == s.lastConfigHash {
		// Nothing to apply, but the panel has this config now: a pull in
		// flight may have read a config the panel has since reverted.
		s.configEventSeq.Add(1)
		return false
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), cfg, s.cert.TLSCert()); err != nil {
		nlog.Core().Warn("ws config validation failed, ignoring update", "error", err)
		return false
	}
	// Initialize nodeLog on first config
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(cfg.Protocol, cfg.ServerPort)
	}
	s.metricsMu.Lock()
	s.lastConfig = cfg
	s.metricsMu.Unlock()
	s.configEventSeq.Add(1)
	// The desired config may differ from the last REST snapshot. Keeping
	// its ETag would let a panel that returns to that snapshot (ABA, with
	// the reverse push lost) answer the next reconciliation pull with 304,
	// leaving this config in place.
	s.invalidateConfigCache()
	s.applyRemoteOverrides(ctx, cfg)
	return true
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	switch event.Type {
	case controlplane.EventSyncConfig:
		if s.stagePushedConfig(ctx, event.Config) {
			s.applyChanges(ctx, true, false)
		}

	case controlplane.EventSyncUsers:
		if event.Users == nil {
			return
		}
		s.noteUserEvent(nil, true)
		s.applyPushedUsers(ctx, event.Users)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		ids := make([]int, len(event.DeltaUsers))
		for i, user := range event.DeltaUsers {
			ids[i] = user.ID
		}
		s.noteUserEvent(ids, false)
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users delta: %s, %d users", event.DeltaAction, len(event.DeltaUsers)))
		}
		prevHash := s.lastUserHash
		s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers)
		if s.lastUserHash != prevHash {
			s.invalidateUserCache()
		}

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

// applyPushedUsers applies a pushed full user list.
func (s *Service) applyPushedUsers(ctx context.Context, users []model.UserSpec) {
	newHash := computeUserHash(users)
	if newHash == s.lastUserHash {
		return
	}
	s.invalidateUserCache()
	if s.nodeLog != nil {
		s.nodeLog.Info(fmt.Sprintf("users updated, %d users", len(users)))
	}
	s.applyUserUpdate(ctx, users, newHash)
}

// noteUserEvent counts a pushed user event and, when pulls run, records the
// users it touched (all for a full list) for mergePulledUsers.
func (s *Service) noteUserEvent(ids []int, all bool) {
	seq := s.userEventSeq.Add(1)
	if s.source == nil || !s.source.SupportsPolling() {
		return
	}
	s.userEventMarks = append(s.userEventMarks, userEventMark{seq: seq, ids: ids, all: all})
	if over := len(s.userEventMarks) - maxUserEventMarks; over > 0 {
		s.userEventMarksFloor = s.userEventMarks[over-1].seq
		s.userEventMarks = append([]userEventMark(nil), s.userEventMarks[over:]...)
	}
}

// trimUserEventMarks drops the marks a pull that started at seq no longer
// needs. Pulls never overlap, so later pulls start at seq or after.
func (s *Service) trimUserEventMarks(seq uint64) {
	i := 0
	for i < len(s.userEventMarks) && s.userEventMarks[i].seq <= seq {
		i++
	}
	if i > 0 {
		s.userEventMarks = append([]userEventMark(nil), s.userEventMarks[i:]...)
	}
}

// mergePulledUsers reconciles a pulled user list with the pushed user events
// handled since the pull started at seq since. The pulled entry of a user
// those events touched may predate them, so the local entry wins for that
// user; every other user takes the pulled entry, which was read after all
// earlier events. A user whose push was lost is therefore repaired by the
// first pull during which no event touches that user, however busy the
// other users are, and an event that does touch it carries its newer state
// anyway.
//
// conflict reports that the pulled and local entries of a touched user
// differ: the panel may have changed that user again during the pull, so the
// caller drops the ETag and re-pulls. A full list (sync.users) touches every
// user, as does a pull older than the retained marks; the pulled list is
// then dropped unless it equals the local one.
func (s *Service) mergePulledUsers(pulled []model.UserSpec, since uint64) (merged []model.UserSpec, conflict bool) {
	touched := make(map[int]struct{})
	all := since < s.userEventMarksFloor
	for _, mark := range s.userEventMarks {
		if all {
			break
		}
		if mark.seq <= since {
			continue
		}
		if mark.all {
			all = true
			break
		}
		for _, id := range mark.ids {
			touched[id] = struct{}{}
		}
	}
	if all {
		if computeUserHash(pulled) == s.lastUserHash {
			return pulled, false
		}
		return nil, true
	}

	local := make(map[int]model.UserSpec, len(touched))
	for _, user := range s.lastUsers {
		if _, ok := touched[user.ID]; ok {
			local[user.ID] = user
		}
	}
	merged = make([]model.UserSpec, 0, len(pulled)+len(local))
	pulledTouched := 0
	for _, user := range pulled {
		if _, ok := touched[user.ID]; !ok {
			merged = append(merged, user)
			continue
		}
		pulledTouched++
		if mine, ok := local[user.ID]; !ok || mine != user {
			conflict = true
		}
	}
	if pulledTouched != len(local) {
		conflict = true
	}
	for _, user := range local {
		merged = append(merged, user)
	}
	return merged, conflict
}

// invalidateUserCache drops the users ETag so the next pull returns the full
// list. It runs when pulled users are not applied, and after a pushed user
// event changed local users: they may then differ from the last REST
// snapshot, and a panel set that returns to that snapshot (ABA) would answer
// 304, so the next pull could not repair a missed reverse event. A pushed
// event that changes nothing keeps the ETag, so the full sync.users the
// panel sends on every WS reconnect does not turn the reconnect pull into a
// full download. Pulls already in flight are covered separately: every
// pushed user event is recorded in userEventMarks, and applyPullResult keeps
// the local entries of the users it touched.
func (s *Service) invalidateUserCache() {
	if s.source != nil {
		s.source.InvalidateUserCache()
	}
}

// invalidateConfigCache drops the config ETag so the next pull returns the
// full config. It runs when a pulled config is not applied, and after a
// pushed sync.config changed the running config.
func (s *Service) invalidateConfigCache() {
	if s.source != nil {
		s.source.InvalidateConfigCache()
	}
}

// certRenewed consumes the pending certificate renewal flag.
func (s *Service) certRenewed() bool {
	if s.certRenewedFn != nil {
		return s.certRenewedFn()
	}
	return s.cert != nil && s.cert.CertRenewed()
}

// maxStalePullRepulls caps consecutive re-pulls after stale pull results.
// WS deltas reach every node of a group at once, so without a cap a burst of
// them faster than a REST round trip keeps every node re-downloading its full
// list. Past the cap the periodic pull reconciles; the dropped ETags make it
// return full data.
const maxStalePullRepulls = 3

// repullAfterStale schedules a jittered resync after applyPullResult could
// not apply all of a pull result: a config or users read before pushed
// events, or users the kernel rejected.
func (s *Service) repullAfterStale(ctx context.Context, staleConfig, staleUsers bool) {
	s.stalePullDiscards++
	if s.stalePullDiscards > maxStalePullRepulls {
		nlog.Core().Warn("pull result not fully applied again, leaving reconciliation to the periodic pull",
			"stale_config", staleConfig, "stale_users", staleUsers, "discards", s.stalePullDiscards)
		return
	}
	nlog.Core().Info("pull result not fully applied, re-pulling",
		"stale_config", staleConfig, "stale_users", staleUsers, "discards", s.stalePullDiscards)
	s.scheduleResyncAsync(ctx, s.stalePullJitter)
}

// pullViaAPIAsync starts a periodic pull: it honours the failure backoff and
// is dropped while another pull is in flight.
func (s *Service) pullViaAPIAsync(ctx context.Context) {
	s.startPull(ctx, false)
}

// resyncViaAPIAsync starts a reconciliation pull (WS connect/disconnect,
// dropped WS events, discovery, a discarded stale pull). It bypasses the
// failure backoff, and when a pull is already in flight it runs again right
// after that one, since the in-flight pull may have read the panel too early.
func (s *Service) resyncViaAPIAsync(ctx context.Context) {
	s.startPull(ctx, true)
}

// startPull fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to
// apply. Jittered resyncs call it off the main goroutine, so it only touches
// state that is safe to share; applyPullResult does the hash comparisons.
func (s *Service) startPull(ctx context.Context, resync bool) {
	if !s.source.SupportsPolling() {
		return
	}
	s.pullMu.Lock()
	if s.pullActive {
		if resync {
			s.pullRerun = true
		}
		s.pullMu.Unlock()
		nlog.Core().Debug("pull already in progress, skipping", "resync", resync)
		return
	}
	if !resync && s.pullBackoff.shouldSkip() {
		s.pullMu.Unlock()
		nlog.Core().Debug("skipping pull due to backoff")
		return
	}
	s.pullActive = true
	s.pullMu.Unlock()

	// The mailbox generation is read first: a drain between the two reads
	// then counts as before the pull (its events are older than the panel
	// read), while a mailbox event received after the generation is either
	// still undrained, and replayed by ReplaceBaseline, or drained after
	// userSeq and marked.
	var mailboxGen uint64
	if s.machineMailbox != nil {
		mailboxGen = s.machineMailbox.UserGeneration()
	}
	userSeq := s.userEventSeq.Load()
	configSeq := s.configEventSeq.Load()

	go func() {
		defer s.finishPull(ctx)
		snapshot, err := s.source.Poll(ctx)
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			s.pullBackoff.onFailure()
			return
		}
		s.pullBackoff.onSuccess()
		if snapshot.ConfigErr != nil {
			// The users are still valid and applied; the source re-fetches
			// the config on every pull until it is fixed.
			nlog.Core().Error("control plane config rejected, keeping the running config", "error", snapshot.ConfigErr)
		}

		result := pullResult{userEventSeq: userSeq, configEventSeq: configSeq, mailboxGen: mailboxGen}
		if snapshot.Config != nil {
			result.config = snapshot.Config
			result.configHash = computeConfigHash(snapshot.Config)
		}
		if snapshot.Users != nil {
			result.users = snapshot.Users
			result.userHash = computeUserHash(snapshot.Users)
		}

		select {
		case s.pullResults <- result:
		case <-ctx.Done():
			// The poll stored ETags for data that is never applied.
			s.invalidateConfigCache()
			s.invalidateUserCache()
		}
	}()
}

// finishPull ends the in-flight pull and starts the resync pull requested
// meanwhile, if any.
func (s *Service) finishPull(ctx context.Context) {
	s.pullMu.Lock()
	rerun := s.pullRerun
	s.pullActive = false
	s.pullRerun = false
	s.pullMu.Unlock()
	if rerun && ctx.Err() == nil {
		s.startPull(ctx, true)
	}
}

// applyPullResult processes the result of an async pull on the main goroutine.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.wsResyncPending.Store(false)
	configChanged := false
	// Consumed here rather than when the pull starts, so a failed pull or a
	// result dropped at shutdown leaves a pending renewal for the next one.
	certChanged := s.certRenewed()

	staleConfig := result.config != nil && result.configEventSeq != s.configEventSeq.Load() &&
		result.configHash != s.lastConfigHash
	if staleConfig {
		// A validated WS sync.config arrived after this pull started.
		// Keep that desired config even if its first application failed.
		// A pending cert renewal still uses it. Discard the older ETag too.
		result.config = nil
		s.invalidateConfigCache()
	}
	if result.config != nil && result.configHash == s.lastConfigHash && !certChanged {
		result.config = nil
	}

	staleUsers := false
	if result.users != nil && result.userEventSeq != s.userEventSeq.Load() {
		// WS user events were applied while this pull was in flight, so the
		// pulled entries of the users they touched may predate them: applying
		// those could restore a removed user or roll back a uuid reset.
		result.users, staleUsers = s.mergePulledUsers(result.users, result.userEventSeq)
		if result.users != nil {
			result.userHash = computeUserHash(result.users)
		}
	}
	s.trimUserEventMarks(result.userEventSeq)

	if certChanged {
		nlog.Core().Info("certificate renewed, kernel restart needed")
		configChanged = true
	}

	if result.config != nil {
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), result.config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("runtime config validation failed", "error", err)
			result.config = nil
			// Keep retrying the config instead of answering 304 for it.
			s.invalidateConfigCache()
		} else {
			configChanged = true
			// Initialize or update node logger
			if s.nodeLog == nil {
				s.nodeLog = nlog.ForNode(result.config.Protocol, result.config.ServerPort)
			}
			s.metricsMu.Lock()
			s.lastConfig = result.config
			s.metricsMu.Unlock()
			s.applyRemoteOverrides(ctx, result.config)
		}
	}

	usersChanged := result.users != nil && result.userHash != s.lastUserHash
	if result.users != nil {
		if usersChanged && !configChanged {
			s.applyUserUpdate(ctx, result.users, result.userHash)
		} else if usersChanged {
			s.updateUserState(result.users)
		}
		if s.machineMailbox != nil {
			// The mailbox folds WS deltas into its own user list and drains it
			// as a full snapshot, so it must start from the panel's current
			// list; a stale baseline would undo REST-only changes on the next
			// delta.
			if s.machineMailbox.ReplaceBaseline(result.users, result.mailboxGen) {
				staleUsers = true
			}
		}
		if s.lastUserHash != result.userHash {
			// The kernel rejected the list and the old users were restored:
			// the ETag must not answer 304 for a list that never applied.
			staleUsers = true
		}
	}

	if staleUsers {
		// The applied list differs from the pulled one (or will, once the
		// mailbox drains), so the ETag must not answer 304 for it.
		s.invalidateUserCache()
	}
	if staleConfig || staleUsers {
		s.repullAfterStale(ctx, staleConfig, staleUsers)
	} else {
		s.stalePullDiscards = 0
	}

	if configChanged {
		s.applyChanges(ctx, true, usersChanged)
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}

	s.metricsMu.RLock()
	prevUsers = slices.Clone(s.lastUsers)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = slices.Clone(users)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = slices.Clone(users)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
}

func (s *Service) recordAppliedConfig(nc *model.NodeSpec, users []model.UserSpec) {
	s.appliedState.Config = nc
	s.appliedState.Users = users
	s.configRetryPending = false
	s.deferredUsers = nil
	s.lastConfigHash = computeConfigHash(nc)
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	if err := s.kernel.Start(nc, users, s.cert.TLSCert()); err != nil {
		nlog.Core().Error("failed to start kernel", "error", err)
		// Poll cached its ETag on receipt. Allow a full REST retry and a
		// same-hash WS retry, including a failed certificate-only reload.
		// Keep appliedState and the push generation intact.
		s.lastConfigHash = ""
		s.invalidateConfigCache()
		return false
	}

	s.recordAppliedConfig(nc, users)

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// ensureRunning starts the kernel if it is not running and there are users +
// config available. Returns true if the kernel is running afterwards.
func (s *Service) ensureRunning() bool {
	if s.kernel.IsRunning() {
		return true
	}
	if len(s.lastUsers) > 0 && s.lastConfig != nil {
		return s.startKernel(s.lastConfig, s.lastUsers)
	}
	return false
}

// ─── User update entry points ───────────────────────────────────────────────

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	prevUsers, prevHash := s.prepareUserState(users)
	pending := s.configRetryPending
	if pending && len(users) == 0 {
		// The pending config now has a valid stopped target.
		s.applyChanges(ctx, true, true)
		return
	}
	if !s.kernel.IsRunning() {
		if s.lastConfig != nil && len(users) > 0 && !s.ensureRunning() && !pending {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}

	allowed := s.lastUsers
	var held []model.UserSpec
	if len(s.deferredUsers) > 0 {
		held, allowed = partitionCredentials(users, s.deferredUsers)
	}
	added, removed, err := s.kernel.UpdateUsers(allowed)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if pending {
			// Do not resurrect a later revocation by rolling the desired
			// list back while the same candidate is still failing. Stop
			// the old listener if it could not enforce the revocation.
			_, revoked := partitionCredentials(s.appliedState.Users, allowed)
			if len(revoked) > 0 {
				s.kernel.Stop()
				s.appliedState.Users = nil
			}
			s.deferredUsers = held
		}
		if !s.startKernel(s.lastConfig, users) && !pending {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}
	s.appliedState.Users = allowed
	s.deferredUsers = held
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta applies an incremental user change (add or remove) directly
// via the kernel's atomic user API. Kernel updates run before updateUserState.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) {
	switch action {
	case "add":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		merged := mergeUsers(s.lastUsers, deltaUsers)

		// A uuid change (e.g. a subscription reset) goes through the full
		// update: UpdateUsers swaps the old uuid for the new one in a single
		// diff and restarts the kernel if that fails. Removing the old uuid
		// first could empty and stop a one-user kernel before the add.
		if s.configRetryPending || !s.kernel.IsRunning() || changesUUID(s.lastUsers, deltaUsers) {
			s.applyUserUpdate(ctx, merged, "")
			return
		}

		prevUsers, prevHash := s.prepareUserState(merged)
		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("AddUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		s.appliedState.Users = s.lastUsers
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)

		if s.configRetryPending {
			s.applyUserUpdate(ctx, filtered, "")
			return
		}
		if !s.kernel.IsRunning() {
			s.updateUserState(filtered)
			return
		}

		prevUsers, prevHash := s.prepareUserState(filtered)
		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		s.appliedState.Users = s.lastUsers
		if s.nodeLog != nil && removed > 0 {
			s.nodeLog.Info(fmt.Sprintf("users removed: -%d", removed))
		}

	default:
		nlog.Core().Warn(fmt.Sprintf("unknown user delta action: %s", action))
	}
}

// changesUUID reports whether delta carries a known user ID with a new uuid.
func changesUUID(base, delta []model.UserSpec) bool {
	uuids := make(map[int]string, len(base))
	for _, u := range base {
		uuids[u.ID] = u.UUID
	}
	for _, u := range delta {
		if old, ok := uuids[u.ID]; ok && old != u.UUID {
			return true
		}
	}
	return false
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// partitionCredentials matches both account and credential. Limit changes
// neither grant a deferred identity nor revoke an otherwise retained one.
func partitionCredentials(users, known []model.UserSpec) (matched, other []model.UserSpec) {
	uuids := make(map[int]string, len(known))
	for _, u := range known {
		uuids[u.ID] = u.UUID
	}
	matched = make([]model.UserSpec, 0, min(len(users), len(known)))
	other = []model.UserSpec{}
	for _, u := range users {
		if uuid, ok := uuids[u.ID]; ok && uuid == u.UUID {
			matched = append(matched, u)
		} else {
			other = append(other, u)
		}
	}
	return
}

// applyChanges applies config changes to the kernel. User-only changes are
// handled by applyUserUpdate/applyUserDelta directly via the atomic user API.
func (s *Service) applyChanges(ctx context.Context, configChanged, usersChanged bool) {
	if !configChanged {
		return
	}

	if s.lastConfig == nil || len(s.lastUsers) == 0 {
		if len(s.lastUsers) == 0 {
			if s.kernel.IsRunning() {
				// Stop drains gracefully, and a stopped xray instance keeps
				// serving its links for minutes: revoke everyone first, as
				// removing the last user does.
				if _, _, err := s.kernel.UpdateUsers([]model.UserSpec{}); err != nil {
					nlog.Core().Warn("revoking users before stopping the kernel failed", "error", err)
				}
			}
			s.kernel.Stop()
			s.appliedState.Users = nil
			s.configRetryPending = false
			s.deferredUsers = nil
			// The desired stopped state is reconciled. The first future
			// users start the kernel with the staged configuration.
			s.lastConfigHash = computeConfigHash(s.lastConfig)
		}
		return
	}

	if usersChanged && s.kernel.IsRunning() {
		// Revoke removed or rotated credentials on the old listener first.
		// If both Reload and Start fail, only this intersection may remain
		// active; future user-only updates must keep the additions withheld.
		kept, held := partitionCredentials(s.lastUsers, s.appliedState.Users)
		if len(kept) < len(s.appliedState.Users) {
			if _, _, err := s.kernel.UpdateUsers(kept); err != nil {
				nlog.Core().Warn("revoking users before config switch failed, stopping kernel", "error", err)
				s.kernel.Stop()
				kept = nil
			}
		}
		s.appliedState.Users = kept
		s.deferredUsers = held
	}

	// If config changed, delegate to kernel.Reload. The kernel implementation
	// decides whether to hot-swap users, reconstruct inbounds, or restart itself.
	if s.kernel.IsRunning() {
		if err := s.kernel.Reload(s.lastConfig, s.lastUsers, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn(fmt.Sprintf("reload failed, restarting: %v", err))
		} else {
			s.recordAppliedConfig(s.lastConfig, s.lastUsers)
			if s.nodeLog != nil {
				s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			}
			return
		}
	}
	// Only config application enters this state. A user-only startup
	// failure still rolls back the tentative user list and its limiters.
	if !s.startKernel(s.lastConfig, s.lastUsers) {
		s.configRetryPending = true
	}
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() && !s.sharedRealityBillingEnabled() {
		return
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("push already in progress, skipping")
		return
	}
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.pushActive.Store(false)
		return
	}

	s.pushWG.Add(1)
	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	go func() {
		defer s.pushWG.Done()
		defer s.pushActive.Store(false)
		if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			if len(traffic) > 0 {
				s.tracker.RestoreTraffic(traffic)
			}
			if len(aliveIPs) > 0 {
				s.tracker.RestoreAliveIPs(aliveIPs)
			}
			s.pushBackoff.onFailure()
			return
		}
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

func (s *Service) sharedRealityBillingEnabled() bool {
	if s.cfg == nil || cfgKernelType(s.cfg) != "xray" || s.cfg.Kernel.SharedReality == nil || !s.cfg.Kernel.SharedReality.Enabled {
		return false
	}
	spec := s.appliedState.Config
	return spec != nil && spec.Protocol == "vless" && spec.TLS == 2 &&
		(spec.Network == "" || spec.Network == "tcp" || spec.Network == "raw") && !spec.GetProxyProtocol()
}

// pushReportSync is used only during shutdown to ensure final data is sent.
func (s *Service) pushReportSync() {
	if !s.sink.SupportsReporting() {
		return
	}
	shared := s.sharedRealityBillingEnabled()
	if shared {
		// An unsuccessful in-flight report must restore its data before flushing.
		s.pushWG.Wait()
	}
	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
		if shared {
			s.tracker.RestoreTraffic(traffic)
			s.tracker.RestoreAliveIPs(aliveIPs)
		}
	}
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	if s.auditClient != nil {
		stats := s.auditClient.Snapshot()
		m["audit"] = map[string]interface{}{
			"queued":   stats.Queued,
			"uploaded": stats.Uploaded,
			"dropped":  stats.Dropped,
			"retries":  stats.Retries,
		}
	}
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = s.tracker.TotalConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":    s.speedTracker.HasLimits(),
		"limited_users": s.speedTracker.LimitedUserCount(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(cfg)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch() {
	s.metricsMu.RLock()
	wsClient := s.wsClient
	s.metricsMu.RUnlock()
	if wsClient == nil || !wsClient.IsConnected() {
		s.lastWSConnected.Store(false)
		return
	}

	wasConnected := s.lastWSConnected.Swap(true)
	devices := s.tracker.FlushAliveIPs()
	// FlushAliveIPs returns nil if no changes since last flush
	if devices == nil {
		if wasConnected {
			nlog.Core().Debug("device snapshot unchanged, skipping")
			return
		}
		// The connection just came back: the panel cleared our devices on
		// disconnect, so send the current snapshot even though it is unchanged.
		devices = s.tracker.SnapshotAliveIPs()
	}
	s.sink.ReportDevices(wsClient, devices)
	nlog.Core().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports device snapshot to panel.
func (s *Service) reportDevices() {
	s.sendDeviceBatch()
}

// sendDeviceReportForce reports the current device snapshot unconditionally,
// bypassing change detection. It is used after a WS reconnect because the
// panel clears node devices while the connection is down and only restores
// them after the node reports again.
func (s *Service) sendDeviceReportForce(ctx context.Context) {
	_ = ctx
	s.metricsMu.RLock()
	wsClient := s.wsClient
	s.metricsMu.RUnlock()
	if wsClient == nil || !wsClient.IsConnected() {
		return
	}
	devices := s.tracker.SnapshotAliveIPs()
	s.sink.ReportDevices(wsClient, devices)
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	needsCert := false
	switch spec.Protocol {
	case "hysteria", "hysteria2", "hy2", "tuic", "anytls":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			needsCert = true
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec, _ string) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func cfgKernelType(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cfg.Kernel.Type))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
