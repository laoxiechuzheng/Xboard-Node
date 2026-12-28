package controlplane

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// A reconnect or a replacement WS client shares the same sequence space.
type pushReceipts struct {
	config, users atomic.Uint64
}

func (r *pushReceipts) reserve(kind EventType) uint64 {
	switch kind {
	case EventSyncConfig:
		return r.config.Add(1)
	case EventSyncUsers, EventSyncUserDelta:
		return r.users.Add(1)
	}
	return 0
}

type PanelControlPlane struct {
	received pushReceipts
	cfg      config.PanelConfig
	wsCfg    config.WSConfig
	kcfg     config.KernelConfig
	client   *panel.Client
}

type panelPushClient struct {
	inner *panel.WSClient
}

func NewPanelControlPlane(panelCfg config.PanelConfig, wsCfg config.WSConfig, kcfg config.KernelConfig) *PanelControlPlane {
	return &PanelControlPlane{
		cfg:    panelCfg,
		wsCfg:  wsCfg,
		kcfg:   kcfg,
		client: panel.NewClient(panelCfg),
	}
}

func (p *PanelControlPlane) SupportsPolling() bool       { return true }
func (p *PanelControlPlane) SupportsDiscovery() bool     { return true }
func (p *PanelControlPlane) SupportsReporting() bool     { return true }
func (p *PanelControlPlane) SupportsDeviceReports() bool { return true }

func (p *PanelControlPlane) InvalidateUserCache()   { p.client.ResetUserETag() }
func (p *PanelControlPlane) InvalidateConfigCache() { p.client.ResetConfigETag() }

func (p *PanelControlPlane) Initial(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- Event, statuses chan<- StatusChange) (Bootstrap, error) {
	hs, err := p.client.HandshakeContext(ctx)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("handshake: %w", err)
	}

	bootstrap := Bootstrap{PushInterval: hs.Settings.PushInterval, PullInterval: hs.Settings.PullInterval}
	if hs.WebSocket.Enabled && hs.WebSocket.WSURL != "" {
		bootstrap.Push = p.newPushClient(ctx, metricsFn, events, statuses, hs.WebSocket.WSURL)
		return bootstrap, nil
	}

	nlog.Core().Info("websocket disabled, using REST API")
	configSnapshot, err := p.client.GetConfigContext(ctx)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial config fetch: %w", err)
	}
	if configSnapshot == nil {
		return Bootstrap{}, fmt.Errorf("initial config is nil")
	}
	users, err := p.client.GetUsersContext(ctx)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial user fetch: %w", err)
	}
	bootstrap.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, p.kcfg)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial config normalize: %w", err)
	}
	bootstrap.Users = model.UserSpecsFromPanel(users)
	return bootstrap, nil
}

func (p *PanelControlPlane) Poll(ctx context.Context) (Snapshot, error) {
	return pollPanel(ctx, p.client, p.kcfg, "poll", &p.received)
}

// policyReset is only called for a decoded, authenticated, node-matched
// response. A nil config (including 304) cannot indicate a panel rollback.
func policyReset(cfg *panel.NodeConfig, err error) *PolicyReset {
	var p *panel.DeviceLimitPolicy
	var malformed *panel.ConfigDecodeError
	switch {
	case cfg != nil && strings.TrimSpace(cfg.Protocol) != "":
		p = cfg.DeviceLimitPolicy
	case errors.As(err, &malformed) && malformed.NodeID > 0:
		p = malformed.Policy
	default:
		return nil
	}
	if p != nil && (p.Invalid || p.Enforce) {
		return nil
	}
	return &PolicyReset{Policy: (*model.DeviceLimitPolicy)(p)}
}

// pollPanel fetches config and users as one snapshot. The client stores each
// ETag as soon as its 200 arrives, but a later error drops the core/user
// snapshot, so the ETags this poll stored are reset again: kept, they would
// turn the next poll into a 304 for data the caller never received.
//
// A config that fails normalization does not fail the poll: the users are
// still returned (user expiry, bans and removals must keep syncing while an
// admin fixes the config) and the error is reported in Snapshot.ConfigErr.
// Only the config ETag is reset, so the next poll re-checks the config
// instead of getting a 304 for one that was never applied.
func pollPanel(ctx context.Context, client *panel.Client, kcfg config.KernelConfig, label string, received *pushReceipts) (out Snapshot, pollErr error) {
	// Carry the config boundary even on a failed users call: an independent
	// disable/rollback can still be accepted by the service in that case.
	var cfgSeq, userSeq uint64
	if received != nil {
		defer func() { out.ConfigReceived = cfgSeq; out.UsersReceived = userSeq }()
		cfgSeq = received.config.Load()
	}
	configSnapshot, configErr := client.GetConfigContext(ctx)
	if configErr != nil && !errors.Is(configErr, panel.ErrInvalidConfig) {
		return Snapshot{}, fmt.Errorf("%s config: %w", label, configErr)
	}
	if configErr != nil {
		client.ResetConfigETag()
	}
	fail := func(err error) (Snapshot, error) {
		if configSnapshot != nil {
			client.ResetConfigETag()
		}
		// A malformed full list or a transport failure also warrants a
		// full retry, even if an older users ETag was still cached.
		client.ResetUserETag()
		return Snapshot{Reset: policyReset(configSnapshot, configErr)}, err
	}
	if received != nil {
		userSeq = received.users.Load()
	}
	users, err := client.GetUsersContext(ctx)
	if err != nil {
		return fail(fmt.Errorf("%s users: %w", label, err))
	}
	select {
	case <-ctx.Done():
		return fail(ctx.Err())
	default:
	}
	snapshot := Snapshot{Users: model.UserSpecsFromPanel(users)}
	if configErr != nil {
		snapshot.ConfigErr = fmt.Errorf("%s config decode: %w", label, configErr)
		snapshot.Reset = policyReset(nil, configErr)
		return snapshot, nil
	}
	snapshot.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, kcfg)
	if err != nil {
		client.ResetConfigETag()
		snapshot.Config = nil
		snapshot.Reset = policyReset(configSnapshot, configErr)
		snapshot.ConfigErr = fmt.Errorf("%s config normalize: %w", label, err)
	}
	return snapshot, nil
}

func (p *PanelControlPlane) Discover(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- Event, statuses chan<- StatusChange) (PushClient, error) {
	hs, err := p.client.HandshakeContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if hs.WebSocket.Enabled && hs.WebSocket.WSURL != "" {
		return p.newPushClient(ctx, metricsFn, events, statuses, hs.WebSocket.WSURL), nil
	}
	return nil, nil
}

func (p *PanelControlPlane) Report(payload ReportPayload) error {
	return p.ReportContext(context.Background(), payload)
}

func (p *PanelControlPlane) ReportContext(ctx context.Context, payload ReportPayload) error {
	return p.client.ReportContext(ctx, payload.Traffic, payload.Alive, payload.Online, payload.CPU, payload.Mem, payload.Swap, payload.Disk, payload.Metrics)
}

func (p *PanelControlPlane) ReportDevices(push PushClient, devices map[int][]string) {
	if push != nil {
		push.SendDeviceReport(devices)
	}
}

func (p *PanelControlPlane) Metrics() APIMetrics {
	api := p.client.SnapshotMetrics()
	return APIMetrics{Success: api.Success, Failure: api.Failure}
}

func (p *PanelControlPlane) newPushClient(ctx context.Context, metricsFn func() map[string]interface{}, events chan<- Event, statuses chan<- StatusChange, wsURL string) PushClient {
	cfg := panel.WSClientConfig{
		StatusInterval:   time.Duration(p.wsCfg.StatusInterval) * time.Second,
		HandshakeTimeout: time.Duration(p.wsCfg.HandshakeTimeout) * time.Second,
		ReadTimeout:      time.Duration(p.wsCfg.ReadTimeout) * time.Second,
		BackoffInitial:   time.Duration(p.wsCfg.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(p.wsCfg.BackoffMax) * time.Second,
	}
	var resyncQueued atomic.Bool
	requestResync := func() {
		if !resyncQueued.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer resyncQueued.Store(false)
			select {
			case <-ctx.Done():
			case statuses <- StatusChange{NeedsResync: true}:
			case <-time.After(30 * time.Second):
				nlog.Core().Warn("ws resync request dropped after timeout")
			}
		}()
	}
	inner := panel.NewWSClient(
		wsURL,
		p.cfg.Token,
		p.cfg.NodeID,
		cfg,
		p.wsEventHandler(ctx, events, requestResync),
		func(status panel.WSStatusChange) {
			if status.NeedsResync {
				if status.NodeID == 0 || status.NodeID == p.cfg.NodeID {
					p.client.ResetUserETag()
					requestResync()
				}
				return
			}
			select {
			case statuses <- StatusChange{Connected: status.Connected}:
			default:
				nlog.Core().Warn("ws status channel full, dropping status change", "connected", status.Connected)
			}
		},
		metricsFn,
	)
	return &panelPushClient{inner: inner}
}

func (p *PanelControlPlane) wsEventHandler(ctx context.Context, events chan<- Event, requestResync func()) func(panel.WSEvent) {
	return func(event panel.WSEvent) {
		if event.NodeID != 0 && event.NodeID != p.cfg.NodeID {
			return
		}
		// Reserve order before translation or a blocking channel send. Gaps
		// (rejected frames) have no effect on the consumer's applied order.
		seq := p.received.reserve(EventType(event.Type))
		translated, err := TranslateWSEvent(event, p.kcfg)
		translated.Received = seq
		// Reading custom route definitions may outlive a failed writer.
		if event.Type != panel.WSEventSyncUserKick && event.IsCurrent != nil && !event.IsCurrent() {
			return
		}
		if err != nil {
			nlog.Core().Warn("invalid ws config, requesting refresh", "type", event.Type)
			p.client.ResetConfigETag()
			requestResync()
			if translated.Reset == nil {
				return
			}
		}
		if translated.Type == EventSyncUserKick || translated.Type == EventSyncConfig || (translated.Type == EventSyncUserDelta && translated.DeltaAction == "remove") {
			// Neither a manual kick, a revocation nor a policy rollback may
			// be discarded under backpressure.
			deliverOrdered(ctx, events, translated)
			return
		}
		select {
		case events <- translated:
		default:
			nlog.Core().Warn("ws event channel full, dropping event", "type", translated.Type)
			requestResync()
		}
	}
}

func TranslateWSEvent(event panel.WSEvent, kcfg config.KernelConfig) (Event, error) {
	translated := Event{IsCurrent: event.IsCurrent, KickUUID: event.UUID, KickUserID: event.UserID, Type: EventType(event.Type), DeltaAction: event.DeltaAction, DeviceUsers: event.DeviceUsers}
	if event.ConfigErr != nil {
		if event.Type == panel.WSEventSyncConfig && event.ConfigErr.NodeID == event.NodeID {
			translated.Reset = policyReset(nil, event.ConfigErr)
		}
		return translated, event.ConfigErr
	}
	if event.Config != nil {
		if event.NodeID != 0 && event.Config.NodeID != 0 && event.NodeID != event.Config.NodeID {
			return Event{}, errors.New("ws config node mismatch")
		}
		var err error
		translated.Config, err = model.NodeSpecFromPanelValidated(event.Config, kcfg)
		if err != nil {
			if event.Type == panel.WSEventSyncConfig {
				translated.Reset = policyReset(event.Config, nil)
			}
			return translated, fmt.Errorf("translate node config: %w", err)
		}
	}
	if event.Users != nil {
		translated.Users = model.UserSpecsFromPanel(event.Users)
	}
	if event.DeltaUsers != nil {
		translated.DeltaUsers = model.UserSpecsFromPanel(event.DeltaUsers)
	}
	return translated, nil
}

func (p *panelPushClient) Run(ctx context.Context) { p.inner.Run(ctx) }
func (p *panelPushClient) IsConnected() bool       { return p.inner.IsConnected() }
func (p *panelPushClient) SendDeviceReport(devices map[int][]string) {
	p.inner.SendDeviceReport(devices)
}

func (p *panelPushClient) SetIdentity(id, hostname, version, core, coreVersion string) {
	p.inner.SetIdentity(id, hostname, version, core, coreVersion)
}
func (p *panelPushClient) TrySendDeviceReport(devices map[int][]string) bool {
	return p.inner.TrySendDeviceReport(devices)
}

func (p *panelPushClient) SetStatusAck(ack func(uint64)) { p.inner.SetStatusAck(ack) }

func deliverOrdered(ctx context.Context, events chan<- Event, event Event) {
	select {
	case events <- event:
	case <-ctx.Done():
	}
}
