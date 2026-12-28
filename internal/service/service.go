package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"golang.org/x/time/rate"
)

type lifecycleContextSetter interface{ SetLifecycleContext(context.Context) }
type appliedUsersProvider interface{ AppliedUsers() []model.UserSpec }

type speedBucketSetter interface {
	SetSpeedBucketFuncs(stage func(uid int, uuid string, speedLimit int64) *rate.Limiter, discard func(uid int, uuid string))
}

type userLimiterRefresher interface{ RefreshUserLimiters() }

type Service struct {
	vmessOrigin                                      bool
	limitsNeedCommit                                 bool
	wsConfigApplied, wsPolicyApplied, wsUsersApplied uint64 // last committed receipts on the service loop

	rejectDevice      func()
	userDeviceLimits  atomic.Pointer[map[string]int]
	kernelRunning     atomic.Bool
	usersRetryPending bool
	reportMu          sync.Mutex // serializes admission with the shutdown barrier
	reportsClosed     bool
	reportCancel      context.CancelFunc // non-nil only for the admitted batch, guarded by reportMu
	reportDrainTimer  *time.Timer
	restAliveDue      atomic.Bool

	identity                           nodeIdentity
	devicePolicy                       atomic.Pointer[model.DeviceLimitPolicy]
	policyRejectedTotal                atomic.Uint64
	restReportedTotal, wsReportedTotal atomic.Uint64
	degraded                           atomic.Bool

	certRetryPending bool
	kickReport       *time.Timer
	kickReportCh     <-chan time.Time
	deviceSendMu     sync.Mutex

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
	// userEventMarksFloor rises to the newest dropped seq. Treat every
	// user as touched only if the GET did not supersede those marks.
	userEventMarks      []userEventMark
	userEventMarksFloor uint64
	// Old sources have no receipt. Preserve their conservative overflow
	// fallback even when interleaved with sequenced marks.
	droppedLegacySeq, droppedReceived uint64
	// configEventSeq counts pushed configs (sync.config) received by the event
	// loop, even when unchanged or awaiting retry. An older pull must not
	// supersede the most recent validated push.
	configEventSeq atomic.Uint64
	// Positions in the common push sequence, owned by the service loop.
	// A reset has no core, and an invalid policy has no policy position.
	corePushSeq, policyPushSeq uint64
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
	configReceived, usersReceived uint64

	reset      *controlplane.PolicyReset
	failed     bool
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
	seq, receivedSeq uint64
	ids              []int
	all              bool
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

func (s *Service) Health() (running, wsConnected bool) {
	s.metricsMu.RLock()
	ws := s.wsClient
	s.metricsMu.RUnlock()
	return s.kernelRunning.Load(), ws != nil && ws.IsConnected()
}

func (s *Service) Degraded() bool { return s.degraded.Load() }

func (s *Service) Run(ctx context.Context) error { return s.RunSupervised(ctx, nil) }

func tickerInterval(seconds int) time.Duration {
	return time.Duration(min(86400, max(1, seconds))) * time.Second
}

// RunSupervised releases the supervisor's admission slot as soon as bootstrap
// completes, including startup errors. The service owns this generation.
func (s *Service) RunSupervised(ctx context.Context, initialized func()) error {
	if initialized != nil {
		defer func() {
			if initialized != nil {
				initialized()
			}
		}()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The loop can be busy in a kernel operation when the generation is
	// cancelled. Start the report drain independently of that operation.
	stopDrain := context.AfterFunc(ctx, s.closeReportAdmission)
	defer stopDrain()
	if setter, ok := s.kernel.(lifecycleContextSetter); ok {
		setter.SetLifecycleContext(ctx)
	}
	s.initIdentity()
	if s.auditClient != nil {
		defer s.auditClient.Close()
	}
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	kernelStopped := false
	defer func() {
		if !kernelStopped {
			s.stopKernel()
		}
		if s.kickReport != nil {
			s.kickReport.Stop()
		}
	}()
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	if initialized != nil {
		initialized()
		initialized = nil
	}

	// Set up tickers
	trackTicker := time.NewTicker(tickerInterval(s.cfg.Node.TrackInterval))
	pushInterval := tickerInterval(max(s.pushInterval, 5))
	pullInterval := tickerInterval(s.pullInterval)
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := time.NewTicker(tickerInterval(s.cfg.Node.DeviceReportInterval))

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(tickerInterval(s.cfg.WS.DiscoveryInterval))

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	// A WS bootstrap may first try to bind after Run has entered the event
	// loop. Recheck broken starts even if panel polling is set to 30 minutes.
	retryTicker := time.NewTicker(time.Minute)
	defer retryTicker.Stop()

	s.startWSClient(ctx)

	for {
		select {
		case <-ctx.Done():
			s.closeReportAdmission()
			if s.stoppedLedgerAvailable() {
				s.stopKernel()
				kernelStopped = true
				// Drain the kernel and the in-flight HTTP request concurrently. A failed
				// report must restore its batch before the last sample and flush.
				s.pushWG.Wait()
				// Drain before taking the final cumulative sample.
				traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(context.Background())
				if err != nil {
					nlog.Core().Warn("failed to collect final traffic", "error", err)
				} else {
					s.tracker.Process(traffic, aliveIPs, connCount)
				}
			}
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsyncContext(ctx)

		case <-s.kickReportCh:
			s.kickReportCh = nil
			// Sample on the service loop so a pre-kick sample cannot overwrite it.
			s.trackAndEnforce(ctx)
			s.sendDeviceReportForce(ctx)
		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			// Poll even when WebSocket is connected. WS push gives low latency, while
			// ETag-backed REST polling repairs any missed user/config events.
			nlog.Core().Debug("polling from API")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case <-retryTicker.C:
			if (s.Degraded() || s.usersRetryPending) && s.source.SupportsPolling() {
				if s.Degraded() || s.configRetryPending {
					s.invalidateConfigCache()
				}
				s.invalidateUserCache()
				s.resyncViaAPIAsync(ctx)
			}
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

// Bind callbacks once; changing policy only publishes a new snapshot.
func (s *Service) wireKernelCallbacks() {
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	if setter, ok := s.kernel.(speedBucketSetter); ok {
		setter.SetSpeedBucketFuncs(s.speedTracker.StageBucket, s.speedTracker.DiscardStagedBucket)
	}
	s.wireDeviceGate()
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
		s.metricsMu.Lock()
		s.wsClient = bootstrap.Push
		s.metricsMu.Unlock()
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
	if s.cfg.IsStandalone() {
		if err := ValidateStandaloneCandidate(bootstrap.Config, s.cfg.Kernel, bootstrap.Users); err != nil {
			return err
		}
	}
	bootstrap.ResolveEnable(s.rejectPendingEnable)
	if err := s.validateServiceConfig(bootstrap.Config); err != nil {
		if p := bootstrap.Config.DeviceLimitPolicy; p == nil || !p.Enforce {
			s.applyDeviceLimitPolicy(p)
		}
		return err
	}
	s.applyDeviceLimitPolicy(bootstrap.Config.DeviceLimitPolicy)

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.updateUserState(bootstrap.Users)

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if _, err := s.applyRemoteOverrides(ctx, bootstrap.Config); err != nil {
		return fmt.Errorf("initial certificate: %w", err)
	}
	if len(bootstrap.Users) == 0 {
		s.configRetryPending = false
		s.lastConfigHash = computeConfigHash(bootstrap.Config)
		nlog.Core().Warn("no users, kernel will not start until users are available")
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		s.configRetryPending = true
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) (certChanged bool, err error) {
	defer func() {
		s.certRetryPending = err != nil
		if err != nil {
			s.configRetryPending = true
			s.degraded.Store(true)
			s.lastConfigHash = ""
			s.invalidateConfigCache()
		}
	}()
	if nc == nil {
		return false, nil
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" &&
		!config.IsLogLevelDisabled(s.cfg.Kernel.LogLevel) &&
		nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if recovered := s.pendingPanelContent(nc); recovered != nil {
		return s.applyNodeCert(ctx, recovered, true)
	}
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig, RequiresCertificate(nc))
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false, nil
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig, required bool) (bool, error) {
	if newCfg == nil {
		return false, nil
	}
	cfgCopy := newCfg.WithStorageFrom(s.cfg.Cert)

	cfgCopy.CertMode = strings.ToLower(strings.TrimSpace(cfgCopy.CertMode))
	changed, err := s.cert.ReconfigureRequired(ctx, cfgCopy, required)
	if err != nil {
		return false, err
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
	return changed, nil
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	if client, ok := s.wsClient.(interface{ SetStatusAck(func(uint64)) }); ok {
		client.SetStatusAck(s.ackWSStatus)
	}
	if client, ok := s.wsClient.(interface {
		SetIdentity(string, string, string, string, string)
	}); ok {
		id := s.identity
		client.SetIdentity(id.instanceID, id.hostname, id.agentVersion, id.coreType, id.coreVersion)
	}
	s.metricsMu.Lock()
	if s.wsDisconnectAt.IsZero() {
		s.wsDisconnectAt = time.Now()
	}
	s.metricsMu.Unlock()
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

func (s *Service) rejectPendingEnable(enable controlplane.PendingEnable) bool {
	if enable.Source == nil {
		return false
	}
	if _, err := s.checkServiceConfig(enable.Source); err != nil {
		nlog.Core().Warn("rejected device policy enable with invalid source config", "error", err)
		return true
	}
	return false
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if s.rejectPendingEnable(state.Enable) {
		if state.ConfigReceived == state.PolicyReceived {
			state.HasConfig = false
		}
		state.Reset, state.PolicyReceived = state.Enable.Disable, state.Enable.DisableReceived
	} else if state.Enable.Source != nil && state.ConfigReceived != state.PolicyReceived {
		// An unrelated later core (possibly carrying a malformed policy)
		// cannot validate or veto this independently checked enable.
		if s.pushPolicy(state.Policy, state.PolicyReceived, 0) {
			s.invalidateConfigCache()
		}
		state.PolicyReceived = 0
	}
	s.applyPushedReset(state.Reset, state.PolicyReceived)
	// One drain is one batch. Never hot-apply its candidate credentials
	// separately after a failed config switch.
	configChanged := false
	if state.HasConfig {
		configChanged = s.stagePushedConfig(ctx, state.Config, state.ConfigReceived, state.PolicyReceived, state.PolicyReceived != 0 && state.Reset == nil)
	} else if state.PolicyReceived != 0 && state.Reset == nil {
		if s.pushPolicy(state.Policy, state.PolicyReceived, 0) {
			s.invalidateConfigCache()
		}
	}
	usersChanged := false
	if state.HasUsers {
		// The drained list is a full list, but only the users the drained
		// events named count as touched by a push.
		if len(state.UserMarks) == 0 {
			s.noteUserReceipt(state.TouchedUserIDs, state.TouchedAllUsers, state.UsersReceived)
		}
		for _, mark := range state.UserMarks {
			s.noteUserReceipt(mark.IDs, mark.All, mark.Received)
		}
		s.wsUsersApplied = max(s.wsUsersApplied, state.UsersReceived)
		if !configChanged {
			s.applyPushedUsers(ctx, state.Users)
		} else if s.usersRetryPending || computeUserHash(state.Users) != s.lastUserHash {
			s.invalidateUserCache()
			s.updateUserState(state.Users)
			usersChanged = true
		}
	}
	if configChanged {
		s.applyChanges(ctx, true, usersChanged)
	}
	for _, uuid := range state.Kicks {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: uuid})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		s.invalidateConfigCache()
		s.invalidateUserCache()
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
	return s.buildMetricsFor(monitor.Collect(), &s.wsReportedTotal)
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: clear disconnect timestamp, REST poll to catch missed events.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.invalidateConfigCache()
		s.invalidateUserCache()
		s.requestWSResync(ctx, "drop_detected")
		return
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
		s.restAliveDue.Store(true)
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
	} else if s.wsClient.IsConnected() {
		return
	} else if s.wsDisconnectAt.IsZero() {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Now()
		s.metricsMu.Unlock()
		return
	} else if time.Since(s.wsDisconnectAt) > 10*time.Minute {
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

	if (s.wsClient != nil && s.wsClient.IsConnected()) || (s.wsClient == nil && pushClient == nil) {
		return
	}
	if s.wsCancel != nil {
		s.wsCancel()
		s.wsCancel = nil
	}
	if s.lastWSConnected.Swap(false) {
		s.restAliveDue.Store(true)
	}
	s.metricsMu.Lock()
	s.wsClient = pushClient
	s.wsDisconnectAt = time.Time{}

	s.metricsMu.Unlock()
	s.startWSClient(ctx)
}

// stagePushedConfig validates a push before combining it with any users from
// the same mailbox drain. The hash is committed only on successful application.
func (s *Service) stagePushedConfig(ctx context.Context, cfg *model.NodeSpec, coreReceived, policyReceived uint64, hasPolicy bool) bool {
	if cfg == nil {
		return false
	}
	hasPolicy = hasPolicy && (policyReceived == 0 || policyReceived > s.wsPolicyApplied)
	staleCore := coreReceived != 0 && coreReceived <= s.wsConfigApplied
	newConfigHash := computeConfigHash(cfg)
	p := cfg.DeviceLimitPolicy
	enabling := hasPolicy && p != nil && p.Enforce && !p.Invalid
	// Even when a newer REST response retired only the core, an enable
	// must pass runtime validation against the exact frame that carried it.
	changed := !staleCore && newConfigHash != s.lastConfigHash
	if changed || enabling {
		origin, err := s.checkServiceConfig(cfg)
		if err != nil {
			if hasPolicy && (p == nil || !p.Invalid && !p.Enforce) {
				s.applyPushedReset(&controlplane.PolicyReset{Policy: p}, policyReceived)
			}
			if changed && !s.kernel.IsRunning() {
				s.degraded.Store(true)
			}
			nlog.Core().Warn("ws config validation failed, ignoring update", "error", err)
			return false
		}
		if changed {
			s.vmessOrigin = origin
		}
	}
	if staleCore {
		if hasPolicy && s.pushPolicy(p, policyReceived, 0) {
			s.invalidateConfigCache()
		}
		return false
	}
	if !hasPolicy {
		cfg = cfg.Clone()
		cfg.DeviceLimitPolicy = s.devicePolicy.Load()
	}
	s.corePushSeq = s.configEventSeq.Add(1)
	s.wsConfigApplied = max(s.wsConfigApplied, coreReceived)
	policyChanged := hasPolicy && s.pushPolicy(cfg.DeviceLimitPolicy, policyReceived, s.corePushSeq)
	if newConfigHash == s.lastConfigHash || (policyChanged && newConfigHash == computeConfigHash(s.lastConfig)) {
		if policyChanged {
			s.invalidateConfigCache()
		}
		return false
	}
	// Initialize nodeLog on first config
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(cfg.Protocol, cfg.ServerPort)
	}
	s.metricsMu.Lock()
	s.lastConfig = cfg
	s.metricsMu.Unlock()
	// The desired config may differ from the last REST snapshot. Keeping
	// its ETag would let a panel that returns to that snapshot (ABA, with
	// the reverse push lost) answer the next reconciliation pull with 304,
	// leaving this config in place.
	s.invalidateConfigCache()
	// Keep the failed candidate for retry and still process same-batch
	// revocations in applyChanges. Never start it with old certificate material.
	if _, err := s.applyRemoteOverrides(ctx, cfg); err != nil {
		nlog.Core().Error("ws certificate rejected, keeping current listener", "error", err)
	}
	return true
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	// Current-session checks protect translation. Once queued, an ordered
	// receipt remains valid across EOF until superseded by a committed baseline.
	if event.Received == 0 {
		if event.Type != controlplane.EventSyncUserKick && event.IsCurrent != nil && !event.IsCurrent() {
			return
		}
	} else if event.Type == controlplane.EventSyncUsers || event.Type == controlplane.EventSyncUserDelta {
		if event.Received <= s.wsUsersApplied {
			return
		}
		before := s.userEventSeq.Load()
		defer func() {
			if s.userEventSeq.Load() != before {
				s.wsUsersApplied = event.Received
			}
		}()
	}
	switch event.Type {
	case controlplane.EventSyncConfig:
		s.applyPushedReset(event.Reset, event.Received)
		if s.stagePushedConfig(ctx, event.Config, event.Received, event.Received, event.Reset == nil) {
			s.applyChanges(ctx, true, false)
		}

	case controlplane.EventSyncUserKick:
		if strings.TrimSpace(event.KickUUID) == "" {
			return
		}
		if err := s.kernel.CloseUserConnections(ctx, event.KickUUID); err != nil {
			nlog.Core().Warn("manual connection close failed", "user_id", event.KickUserID, "error", err)
		}
		if s.kickReportCh == nil {
			// Coalesce a batch of kicks into a single fresh sample 1-3s later.
			s.kickReport = time.NewTimer(time.Second + time.Duration(rand.Int64N(int64(2*time.Second)+1)))
			s.kickReportCh = s.kickReport.C
		}
	case controlplane.EventSyncUsers:
		if event.Users == nil {
			return
		}
		s.noteUserReceipt(nil, true, event.Received)
		s.applyPushedUsers(ctx, event.Users)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		ids := make([]int, len(event.DeltaUsers))
		for i, user := range event.DeltaUsers {
			ids[i] = user.ID
		}
		s.noteUserReceipt(ids, false, event.Received)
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
	if !s.usersRetryPending && newHash == s.lastUserHash {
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
	s.noteUserReceipt(ids, all, 0)
}

func (s *Service) noteUserReceipt(ids []int, all bool, received uint64) {
	seq := s.userEventSeq.Add(1)
	if s.source == nil || !s.source.SupportsPolling() {
		return
	}
	s.userEventMarks = append(s.userEventMarks, userEventMark{seq: seq, receivedSeq: received, ids: ids, all: all})
	if over := len(s.userEventMarks) - maxUserEventMarks; over > 0 {
		s.userEventMarksFloor = s.userEventMarks[over-1].seq
		for _, mark := range s.userEventMarks[:over] {
			if mark.receivedSeq == 0 {
				s.droppedLegacySeq = mark.seq
			}
			s.droppedReceived = max(s.droppedReceived, mark.receivedSeq)
		}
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

// A poll captures a service sequence before GET config and a transport
// receipt just before GET user. Ignore pushes received before the latter,
// even if consumed during the poll. Legacy sources only have the first cut.
// For later deltas, retain the local entries and take every untouched user
// from REST. A later full list or unaccounted overflow touches everyone.
// A conflict invalidates the ETag and schedules a fresh reconciliation.
func (s *Service) mergePulledUsers(pulled []model.UserSpec, since, received uint64) (merged []model.UserSpec, conflict bool) {
	touched := make(map[int]struct{})
	all := since < s.userEventMarksFloor && (s.droppedLegacySeq > since || s.droppedReceived > received)
	for _, mark := range s.userEventMarks {
		if all {
			break
		}
		if mark.seq <= since || (mark.receivedSeq != 0 && mark.receivedSeq <= received) {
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

	if len(touched) == 0 {
		return pulled, false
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
		result := pullResult{userEventSeq: userSeq, configEventSeq: configSeq, mailboxGen: mailboxGen, reset: snapshot.Reset,
			configReceived: snapshot.ConfigReceived, usersReceived: snapshot.UsersReceived}
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			s.wsResyncPending.Store(false)
			s.pullBackoff.onFailure()
			if result.reset != nil {
				result.failed = true
				select {
				case s.pullResults <- result:
				case <-ctx.Done():
				}
			}
			return
		}
		s.pullBackoff.onSuccess()
		if snapshot.ConfigErr != nil {
			// The users are still valid and applied; the source re-fetches
			// the config on every pull until it is fixed.
			nlog.Core().Error("control plane config rejected, keeping the running config", "error", snapshot.ConfigErr)
		}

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

// A REST field retires only receipts that preceded its own request. Both
// the service queue and the machine mailbox must observe the same boundary.
func (s *Service) commitConfigReceipts(core, policy uint64) {
	s.wsConfigApplied = max(s.wsConfigApplied, core)
	s.wsPolicyApplied = max(s.wsPolicyApplied, policy)
	if s.machineMailbox != nil && (core != 0 || policy != 0) {
		s.machineMailbox.CommitConfig(core, policy)
	}
}

// applyPullResult processes the result of an async pull on the main goroutine.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.wsResyncPending.Store(false)
	newerCore := s.corePushSeq > result.configEventSeq && (result.configReceived == 0 || s.wsConfigApplied > result.configReceived)
	newerPolicy := s.policyPushSeq > result.configEventSeq && (result.configReceived == 0 || s.wsPolicyApplied > result.configReceived)
	if result.reset != nil && !newerPolicy {
		s.applyDeviceLimitPolicy(result.reset.Policy)
		s.commitConfigReceipts(0, result.configReceived)
	}
	if result.failed {
		// Do not consume a pending renewal on an incomplete pull.
		return
	}
	configChanged := false
	// Consumed here rather than when the pull starts, so a failed pull or a
	// result dropped at shutdown leaves a pending renewal for the next one.
	certChanged := s.certRenewed()

	staleConfig := false
	if cfg := result.config; cfg != nil {
		p := cfg.DeviceLimitPolicy
		sameCore := result.configHash == s.lastConfigHash
		staleCore := newerCore && !sameCore
		validPolicy := p == nil || !p.Invalid
		staleConfig = staleCore || (newerPolicy && validPolicy && !samePolicy(p, s.devicePolicy.Load()))
		if staleConfig {
			s.invalidateConfigCache()
		}
		// A valid disable survives a bad core. Enabling enforcement requires
		// validation of the accompanying configuration.
		var validationErr error
		if staleCore {
			_, validationErr = s.checkServiceConfig(cfg)
		} else if !sameCore || certChanged {
			validationErr = s.validateServiceConfig(cfg)
		}
		changed := false
		var coreReceipt, policyReceipt uint64
		if !newerPolicy && (validationErr == nil || p == nil || !p.Enforce) {
			changed = s.applyDeviceLimitPolicy(p)
			if validPolicy {
				policyReceipt = result.configReceived
			}
		}
		if !staleCore && validationErr == nil {
			coreReceipt = result.configReceived
		}
		s.commitConfigReceipts(coreReceipt, policyReceipt)
		switch {
		case staleCore:
			result.config = nil
		case validationErr != nil:
			if !s.kernel.IsRunning() {
				s.degraded.Store(true)
			}
			nlog.Core().Warn("runtime config validation failed", "error", validationErr)
			result.config = nil
			s.invalidateConfigCache()
		case !certChanged && (sameCore || (changed && result.configHash == computeConfigHash(s.lastConfig))):
			if changed && s.configRetryPending {
				s.invalidateConfigCache()
			}
			result.config = nil
		case newerPolicy:
			result.config = cfg.Clone()
			result.config.DeviceLimitPolicy = s.devicePolicy.Load()
		}
	}

	staleUsers := false
	if result.users != nil && result.userEventSeq != s.userEventSeq.Load() {
		// WS user events were applied while this pull was in flight, so the
		// pulled entries of the users they touched may predate them: applying
		// those could restore a removed user or roll back a uuid reset.
		result.users, staleUsers = s.mergePulledUsers(result.users, result.userEventSeq, result.usersReceived)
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
		configChanged = true
		// Initialize or update node logger
		if s.nodeLog == nil {
			s.nodeLog = nlog.ForNode(result.config.Protocol, result.config.ServerPort)
		}
		s.metricsMu.Lock()
		s.lastConfig = result.config
		s.metricsMu.Unlock()
		if _, err := s.applyRemoteOverrides(ctx, result.config); err != nil {
			nlog.Core().Error("polled certificate rejected, keeping current listener", "error", err)
		}
	}

	usersChanged := result.users != nil && (s.usersRetryPending || result.userHash != s.lastUserHash)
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
			if s.machineMailbox.ReplaceBaseline(result.users, max(result.mailboxGen, result.usersReceived)) {
				staleUsers = true
			}
		}
		if (s.usersRetryPending && !configChanged) || s.lastUserHash != result.userHash {
			// An incomplete application must not become a cached success:
			// the ETag must not answer 304 for a list that never applied.
			staleUsers = true
		}
	}

	if staleUsers && !s.usersRetryPending {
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
	// The accepted authorization target supersedes older grants even if a
	// different account is still awaiting repair. A 304 or discarded full
	// snapshot never advances the users boundary.
	if result.users != nil && s.lastUserHash == result.userHash {
		s.wsUsersApplied = max(s.wsUsersApplied, result.usersReceived)
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

// lastUsers is always the desired authorization snapshot. A failed
// operation changes appliedState.Users, never the target of the next retry.
func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.publishUserLimits(users)
	s.metricsMu.Lock()
	s.lastUsers = slices.Clone(users)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
}

// limitOwners keeps a single owner per credential in the tentative
// limiter snapshot. The incumbent wins even if the conflicting row was
// listed first. A transfer becomes visible only after the kernel accepts it.
func (s *Service) limitOwners(users []model.UserSpec) []model.UserSpec {
	if len(users) == 0 {
		return users
	}
	xrayKeys := cfgKernelType(s.cfg) == "xray" && s.lastConfig != nil
	key := func(u model.UserSpec) string {
		if xrayKeys {
			return limitCredentialKey(s.lastConfig, u)
		}
		return u.UUID
	}
	incumbent := make(map[string]model.UserSpec, len(s.appliedState.Users))
	for _, u := range s.appliedState.Users {
		incumbent[key(u)] = u
	}
	chosen := make([]model.UserSpec, 0, len(users))
	byCredential := make(map[string]int, len(users))
	for _, u := range users {
		k := key(u)
		owner, exists := incumbent[k]
		if i, duplicate := byCredential[k]; duplicate {
			if exists && owner.ID == u.ID {
				chosen[i] = u
			}
			continue
		}
		byCredential[k] = len(chosen)
		if exists && owner.ID != u.ID {
			u = owner
			s.limitsNeedCommit = true
		}
		chosen = append(chosen, u)
	}
	return chosen
}

func (s *Service) publishUserLimits(users []model.UserSpec) {
	// Keep the active instance's keys intact while a different credential
	// format is only a candidate. A successful switch republishes its users.
	if live, next := s.appliedState.Config, s.lastConfig; live != nil && next != nil &&
		cfgKernelType(s.cfg) == "xray" && (live.Protocol != next.Protocol || live.Cipher != next.Cipher) && s.kernel.IsRunning() {
		s.limitsNeedCommit = true
		s.prepareLiveRateChanges(users)
		return
	}
	s.limitsNeedCommit = false
	users = s.limitOwners(users)
	s.publishLimitSnapshot(users)
}

// During a cipher switch, only an unchanged live identity can safely
// reuse a published bucket. Adjust positive rates in place before the
// kernel asks for the new rate, so it cannot stage a second bucket while
// the existing streams still reference the first one.
func (s *Service) prepareLiveRateChanges(users []model.UserSpec) {
	if !s.speedTracker.HasLimits() {
		return
	}
	live := s.appliedState.Users
	byID := make(map[int]int, len(live))
	for i, u := range live {
		if u.SpeedLimit > 0 {
			byID[u.ID] = i
		}
	}
	var updated []model.UserSpec
	for _, u := range users {
		i, ok := byID[u.ID]
		if !ok || u.UUID != live[i].UUID || u.SpeedLimit <= 0 || u.SpeedLimit == live[i].SpeedLimit {
			continue
		}
		if updated == nil {
			updated = slices.Clone(live)
		}
		updated[i].SpeedLimit = u.SpeedLimit
	}
	if updated != nil {
		s.publishLimitSnapshot(updated)
	}
}

func (s *Service) publishLimitSnapshot(users []model.UserSpec) {
	limits := make(map[string]int, len(users))
	for _, u := range users {
		if u.DeviceLimit > 0 {
			limits[u.UUID] = u.DeviceLimit
		}
	}
	s.userDeviceLimits.Store(&limits)
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
}

// The core caches bucket pointers, so publish the authoritative snapshots
// first and only then ask the active instance to rebind its per-user buckets.
func (s *Service) restoreAppliedLimits() {
	// The candidate cipher may collapse two credentials that the still
	// running instance treats as distinct. Never filter its confirmed list.
	s.limitsNeedCommit = false
	s.publishLimitSnapshot(s.appliedState.Users)
	if refresher, ok := s.kernel.(userLimiterRefresher); ok {
		refresher.RefreshUserLimiters()
	}
}

func (s *Service) stopKernel() {
	s.kernelRunning.Store(false)
	s.kernel.Stop()
}

func (s *Service) noteAppliedUsers(users []model.UserSpec) {
	s.appliedState.Users = slices.Clone(users)
	if s.limitsNeedCommit {
		s.restoreAppliedLimits()
	}
	s.usersRetryPending = false
	s.kernelRunning.Store(s.kernel.IsRunning())
}

// An update may remove A and successfully add B before failing on C.
// Never put A back in a subsequent restart or forget to remove B when the
// next full snapshot omits it. Stop if revocation cannot be confirmed.
func (s *Service) reconcileUserFailure(previous []model.UserSpec) {
	actual := previous
	if provider, ok := s.kernel.(appliedUsersProvider); ok {
		actual = provider.AppliedUsers()
	}
	if !s.kernel.IsRunning() {
		actual = nil
	}
	if _, revoked := partitionCredentials(actual, s.lastUsers); len(revoked) > 0 {
		s.stopKernel()
		actual = nil
	}
	s.kernelRunning.Store(s.kernel.IsRunning())
	s.appliedState.Users = slices.Clone(actual)
	s.usersRetryPending = true
	s.invalidateUserCache()
	s.restoreAppliedLimits()
}

func (s *Service) recordAppliedConfig(nc *model.NodeSpec, users []model.UserSpec) {
	s.degraded.Store(false)
	s.appliedState.Config = nc
	s.noteAppliedUsers(users)
	s.configRetryPending = false
	s.deferredUsers = nil
	s.lastConfigHash = computeConfigHash(nc)
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	return s.startKernelAttempt(nc, users, false)
}

func (s *Service) startKernelAttempt(nc *model.NodeSpec, users []model.UserSpec, userRetry bool) bool {
	if s.certRetryPending || s.cert.AwaitingContent() {
		return false
	}
	if !s.limitsNeedCommit && (s.usersRetryPending || s.configRetryPending) {
		s.publishUserLimits(users)
	}
	wasRunning := s.kernel.IsRunning()
	err := s.kernel.Start(nc.Clone(), slices.Clone(users), s.cert.TLSCert())
	applied := users
	partialStart := false
	if err != nil && !wasRunning && s.kernel.IsRunning() {
		// A normal failed replacement may still have an old working listener.
		// Only the explicit partial-start contract can commit the new config.
		var partial interface{ PartialStart() bool }
		provider, ok := s.kernel.(appliedUsersProvider)
		if ok && errors.As(err, &partial) && partial.PartialStart() {
			actual := provider.AppliedUsers()
			if _, unexpected := partitionCredentials(actual, users); len(actual) > 0 && len(unexpected) == 0 {
				applied = actual
				partialStart = true
				err = nil
			}
		}
	}
	if err != nil {
		running := s.kernel.IsRunning()
		s.kernelRunning.Store(running)
		if userRetry && wasRunning && running && !s.configRetryPending && s.lastConfigHash != "" && s.lastConfigHash == computeConfigHash(nc) {
			// A rejected user-only fallback left the confirmed listener intact.
			// Losing its hash would turn a same-config pull into a failed switch
			// and hold back new, valid credentials along with the invalid ones.
			return false
		}
		s.degraded.Store(true)
		nlog.Core().Error("failed to start kernel", "error_type", fmt.Sprintf("%T", err))
		// Poll cached its ETag on receipt. Allow a full REST retry and a
		// same-hash WS retry, including a failed certificate-only reload.
		// Keep appliedState and the push generation intact.
		s.lastConfigHash = ""
		s.invalidateConfigCache()
		return false
	}

	s.recordAppliedConfig(nc, applied)
	if partialStart {
		s.usersRetryPending = true
		s.restoreAppliedLimits()
		s.invalidateUserCache()
		nlog.Core().Warn("kernel started with a partial user set", "applied", len(applied), "desired", len(users))
	}

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(applied)))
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
	previous := s.appliedState.Users
	if previous == nil && s.kernel.IsRunning() {
		previous = s.lastUsers
	}
	s.updateUserState(users)
	pending := s.configRetryPending
	if pending && len(users) == 0 {
		// The pending config now has a valid stopped target.
		s.applyChanges(ctx, true, true)
		return
	}
	if !s.kernel.IsRunning() {
		if s.lastConfig != nil && len(users) > 0 && !s.ensureRunning() {
			s.reconcileUserFailure(previous)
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
		nlog.Core().Warn("user update incomplete, retrying authorized snapshot", "error_type", fmt.Sprintf("%T", err))
		s.deferredUsers = held
		if !s.startKernelAttempt(s.lastConfig, users, true) {
			s.reconcileUserFailure(previous)
		}
		return
	}
	if s.usersRetryPending && !s.configRetryPending && s.kernel.IsRunning() && s.appliedState.Config != nil {
		// A failed fallback Start invalidated this hash. Successful in-place
		// reconciliation confirms the listener still uses its original config.
		s.lastConfigHash = computeConfigHash(s.appliedState.Config)
		s.degraded.Store(false)
	}
	s.noteAppliedUsers(allowed)
	if len(held) > 0 {
		s.restoreAppliedLimits()
	}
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
		if s.usersRetryPending || s.configRetryPending || !s.kernel.IsRunning() || changesUUID(s.lastUsers, deltaUsers) {
			s.applyUserUpdate(ctx, merged, "")
			return
		}

		previous := s.lastUsers
		s.updateUserState(merged)
		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn("AddUsers failed, falling back to UpdateUsers", "error_type", fmt.Sprintf("%T", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				nlog.Core().Error("UpdateUsers fallback failed", "error_type", fmt.Sprintf("%T", err))
				s.reconcileUserFailure(previous)
				return
			}
		}
		s.noteAppliedUsers(s.lastUsers)
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)

		if s.configRetryPending || s.usersRetryPending {
			s.applyUserUpdate(ctx, filtered, "")
			return
		}
		if !s.kernel.IsRunning() {
			s.updateUserState(filtered)
			return
		}

		previous := s.lastUsers
		s.updateUserState(filtered)
		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn("RemoveUsers failed, falling back to UpdateUsers", "error_type", fmt.Sprintf("%T", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				nlog.Core().Error("UpdateUsers fallback failed", "error_type", fmt.Sprintf("%T", err))
				s.reconcileUserFailure(previous)
				return
			}
		}
		s.noteAppliedUsers(s.lastUsers)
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

	// Preserve first-arrival order for competing credentials.
	index := make(map[int]int, len(base)+len(delta))
	out := make([]model.UserSpec, 0, len(base)+len(delta))
	for _, list := range [][]model.UserSpec{base, delta} {
		for _, u := range list {
			if i, exists := index[u.ID]; exists {
				out[i] = u
				continue
			}
			index[u.ID] = len(out)
			out = append(out, u)
		}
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
					nlog.Core().Warn("revoking users before stopping the kernel failed", "error_type", fmt.Sprintf("%T", err))
				}
			}
			s.stopKernel()
			s.noteAppliedUsers(nil)
			if s.certRetryPending || s.cert.AwaitingContent() {
				return
			}
			s.degraded.Store(false)
			s.configRetryPending = false
			s.deferredUsers = nil
			// The desired stopped state is reconciled. The first future
			// users start the kernel with the staged configuration.
			s.lastConfigHash = computeConfigHash(s.lastConfig)
		}
		return
	}

	if (usersChanged || s.usersRetryPending) && s.kernel.IsRunning() {
		// Revoke removed or rotated credentials on the old listener first.
		// If both Reload and Start fail, only this intersection may remain
		// active; future user-only updates must keep the additions withheld.
		kept, held := partitionCredentials(s.lastUsers, s.appliedState.Users)
		revoking := len(kept) < len(s.appliedState.Users)
		if revoking {
			if _, _, err := s.kernel.UpdateUsers(kept); err != nil {
				nlog.Core().Warn("revoking users before config switch failed, stopping kernel", "error_type", fmt.Sprintf("%T", err))
				s.stopKernel()
				kept = nil
			}
		}
		s.appliedState.Users = kept
		s.deferredUsers = held
		if revoking {
			// The old instance can already admit retained users at new
			// rates. Promote their buckets before starting a candidate,
			// and drop revoked UUIDs before a successor can reuse them.
			s.restoreAppliedLimits()
			// A successful switch must also publish the full target. Kernels
			// without staged buckets need that lookup ready before admission.
			if _, stages := s.kernel.(speedBucketSetter); stages {
				s.limitsNeedCommit = true
			} else {
				s.publishUserLimits(s.lastUsers)
			}
		}
	}

	if s.certRetryPending || s.cert.AwaitingContent() {
		s.reconcileUserFailure(s.appliedState.Users)
		return
	}

	// If config changed, delegate to kernel.Reload. The kernel implementation
	// decides whether to hot-swap users, reconstruct inbounds, or restart itself.
	if s.kernel.IsRunning() {
		if !s.limitsNeedCommit && (s.usersRetryPending || s.configRetryPending) {
			s.publishUserLimits(s.lastUsers)
		}
		if err := s.kernel.Reload(s.lastConfig.Clone(), slices.Clone(s.lastUsers), s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("reload failed, restarting", "error_type", fmt.Sprintf("%T", err))
		} else {
			s.recordAppliedConfig(s.lastConfig, s.lastUsers)
			if s.nodeLog != nil {
				s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			}
			return
		}
	}
	if !s.startKernel(s.lastConfig, s.lastUsers) {
		s.configRetryPending = true
		s.reconcileUserFailure(s.appliedState.Users)
	}
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() && !s.stoppedLedgerAvailable() {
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

// closeReportAdmission leaves the running HTTP client timeout unchanged.
// Only shutdown imposes the additional five-second deadline on the old batch.
func (s *Service) closeReportAdmission() {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	if s.reportsClosed {
		return
	}
	s.reportsClosed = true
	if s.reportCancel != nil {
		s.reportDrainTimer = time.AfterFunc(5*time.Second, s.reportCancel)
	}
}

func (s *Service) finishReport() {
	s.reportMu.Lock()
	if s.reportDrainTimer != nil {
		s.reportDrainTimer.Stop()
		s.reportDrainTimer = nil
	}
	s.reportCancel()
	s.reportCancel = nil
	s.pushActive.Store(false)
	s.reportMu.Unlock()
	s.pushWG.Done()
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() { s.pushReportAsyncContext(context.Background()) }

func (s *Service) pushReportAsyncContext(ctx context.Context) {
	if !s.sink.SupportsReporting() {
		return
	}
	s.reportMu.Lock()
	if ctx.Err() != nil || s.reportsClosed || s.pushActive.Load() || s.pushBackoff.shouldSkip() {
		s.reportMu.Unlock()
		return
	}
	s.pushActive.Store(true)
	s.pushWG.Add(1)
	reportCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.reportCancel = cancel
	s.reportMu.Unlock()

	// Snapshot collection must not hold up the shutdown timer.
	payload, seq := s.collectReport()
	go func() {
		defer s.finishReport()
		if err := s.sendReport(reportCtx, payload, seq); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			s.pushBackoff.onFailure()
			return
		}
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(payload.Traffic), len(payload.Online))
	}()
}

func (s *Service) collectReport() (controlplane.ReportPayload, uint64) {
	traffic := s.tracker.FlushTraffic()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	var alive map[int][]string
	var seq uint64
	if metrics["ws_connected"] == true {
		// A legacy panel replaces the entire node on REST alive updates.
		s.restAliveDue.Store(true)
	} else if s.restAliveDue.Swap(false) {
		alive, seq = s.tracker.ForceAliveIPsFor(tracker.ChannelREST)
	} else {
		alive, seq = s.tracker.FlushAliveIPsFor(tracker.ChannelREST)
	}
	return controlplane.ReportPayload{
		Traffic: traffic, Alive: alive, Online: s.tracker.CurrentOnline(), CPU: status.CPU,
		Mem:     [2]uint64{status.MemTotal, status.MemUsed},
		Swap:    [2]uint64{status.SwapTotal, status.SwapUsed},
		Disk:    [2]uint64{status.DiskTotal, status.DiskUsed},
		Metrics: metrics,
	}, seq
}

func (s *Service) sendReport(ctx context.Context, payload controlplane.ReportPayload, seq uint64) error {
	var err error
	if sink, ok := s.sink.(controlplane.ContextSink); ok {
		err = sink.ReportContext(ctx, payload)
	} else {
		err = s.sink.Report(payload)
	}
	if err != nil {
		s.tracker.RestoreTraffic(payload.Traffic)
		if payload.Alive != nil {
			s.tracker.MarkAliveRetry(tracker.ChannelREST, seq)
		}
		// Only one REST report may be in flight. Roll its cursor back so the
		// next successful report includes rejections from this failed interval.
		s.restReportedTotal.Store(payload.Metrics["policy_rejected_total"].(uint64) - payload.Metrics["policy_rejected_delta"].(uint64))
	}
	return err
}

func (s *Service) stoppedLedgerAvailable() bool {
	// The bundled Xray now retains ordinary and shared generations after
	// Stop. Other Kernel implementations may only retain the shared ledger.
	_, bundledXray := s.kernel.(*xray.Xray)
	return bundledXray || cfgKernelType(s.cfg) == "singbox" || s.sharedRealityBillingEnabled()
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
	s.pushWG.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	payload, seq := s.collectReport()
	if err := s.sendReport(ctx, payload, seq); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
	}
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	return s.buildMetricsFor(status, &s.restReportedTotal)
}

func (s *Service) buildMetricsFor(status monitor.Status, cursor *atomic.Uint64) map[string]interface{} {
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

	s.addTelemetry(m, status, wsConnected, cursor)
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
	// The model also uses json:"-" to keep kernel.ComputeHash identical.
	core := *cfg
	core.DeviceLimitPolicy = nil
	data, _ := json.Marshal(&core)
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
func (s *Service) sendDeviceBatch() { s.sendDeviceSnapshot(false) }

func (s *Service) reportDevices() { s.sendDeviceBatch() }

func (s *Service) sendDeviceReportForce(ctx context.Context) {
	if ctx.Err() == nil {
		s.sendDeviceSnapshot(true)
	}
}

func (s *Service) sendDeviceSnapshot(force bool) {
	// Reconnect jitter and periodic ticks can race. Serialize snapshot
	// generation with enqueue so an older forced snapshot never wins.
	s.deviceSendMu.Lock()
	defer s.deviceSendMu.Unlock()
	s.metricsMu.RLock()
	wsClient := s.wsClient
	s.metricsMu.RUnlock()
	if wsClient == nil || !wsClient.IsConnected() {
		if s.lastWSConnected.Swap(false) {
			s.restAliveDue.Store(true)
		}
		return
	}
	var devices map[int][]string
	var seq uint64
	if !s.lastWSConnected.Swap(true) || force {
		devices, seq = s.tracker.ForceAliveIPsFor(tracker.ChannelWS)
	} else {
		devices, seq = s.tracker.FlushAliveIPsFor(tracker.ChannelWS)
	}
	if devices == nil {
		return
	}
	if sender, ok := wsClient.(interface{ TrySendDeviceReport(map[int][]string) bool }); ok {
		if !sender.TrySendDeviceReport(devices) {
			s.tracker.MarkAliveRetry(tracker.ChannelWS, seq)
			return
		}
	} else {
		s.sink.ReportDevices(wsClient, devices)
	}
	// The WS report can displace the last REST contribution even when no
	// REST tick observes this connection. Force a fresh fallback snapshot.
	s.restAliveDue.Store(true)
}

// Runtime validation

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if err := validateStaticNode(spec, cfgKernelType(cfg), kcfgSupported, cfg != nil && cfg.IsStandalone()); err != nil {
		return err
	}
	if spec.TLS != 2 {
		if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
			return err
		}
	}
	return validateRuntimeCertConfig(spec)
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	if spec.TLS == 2 {
		return validateRealityRequirements(spec, kernelType)
	}
	if RequiresCertificate(spec) && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	return nil
}

func RequiresCertificate(spec *model.NodeSpec) bool {
	if spec == nil {
		return false
	}
	if spec.TLS != 0 {
		return spec.TLS == 1
	}
	switch spec.Protocol {
	case "hysteria", "hysteria2", "hy2", "tuic", "anytls", "trojan":
		return true
	}
	return false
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

func validateRealityRequirements(spec *model.NodeSpec, kernelType string) error {
	if spec.Protocol != "vless" && spec.Protocol != "trojan" && !(kernelType == "xray" && spec.Protocol == "vmess") {
		return fmt.Errorf("protocol %q does not support REALITY with %s", spec.Protocol, kernelType)
	}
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
