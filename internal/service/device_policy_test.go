package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

type gateKernel struct {
	*fakeKernel
	gate   func(string) (int, bool, func())
	stops  int
	kicked []string
}

func (k *gateKernel) SetDeviceGateFunc(f func(string) (int, bool, func())) { k.gate = f }
func (k *gateKernel) CoreVersion() string                                  { return "test-core" }
func (k *gateKernel) Stop()                                                { k.stops++; k.fakeKernel.Stop() }
func (k *gateKernel) CloseUserConnections(_ context.Context, uuid string) error {
	k.kicked = append(k.kicked, uuid)
	return nil
}

func newGateService(t *testing.T) (*Service, *gateKernel, *blockingPollSource) {
	t.Helper()
	src := newBlockingPollSource()
	k := &gateKernel{fakeKernel: &fakeKernel{running: true}}
	s := newPollingTestService(k.fakeKernel, src)
	s.kernel = k
	s.tracker = tracker.New()
	s.cfg.AgentVersion = "test-agent"
	s.initIdentity()
	s.wireKernelCallbacks()
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "one", DeviceLimit: 2}, {ID: 2, UUID: "two"}})
	s.recordAppliedConfig(s.lastConfig, s.lastUsers)
	return s, k, src
}

func TestHotPolicyGateAndStalePull(t *testing.T) {
	s, k, src := newGateService(t)
	ctx := t.Context()
	assertGate := func(id string, limit int, hard bool) {
		t.Helper()
		if got, h, _ := k.gate(id); got != limit || h != hard {
			t.Fatalf("gate %s = %d/%v want %d/%v", id, got, h, limit, hard)
		}
	}
	assertGate("one", 0, false)
	p := &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3, PolicyHash: "0011223344556677"}
	next := *s.lastConfig
	next.DeviceLimitPolicy = p
	if computeConfigHash(&next) != s.lastConfigHash || kernel.ComputeHash(&next, s.lastUsers) != kernel.ComputeHash(s.lastConfig, s.lastUsers) {
		t.Fatal("policy leaked into restart hashes")
	}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
	if src.configInvalidations.Load() != 1 || s.configEventSeq.Load() != 1 {
		t.Fatal("policy push did not advance generation and drop REST ETag")
	}
	assertGate("one", 3, true)
	assertGate("two", 0, true)
	s.applyPullResult(ctx, pullResult{config: s.lastConfig, configHash: s.lastConfigHash})
	assertGate("one", 3, true)
	src.waitPoll(t)
	src.reply(t, pollReply{})
	s.applyPullResult(ctx, receivePullResult(t, s))
	waitPullIdle(t, s)
	next.DeviceLimitPolicy = &model.DeviceLimitPolicy{Invalid: true}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
	assertGate("one", 3, true)
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.machineMailbox.MarkReady()
	next.DeviceLimitPolicy = &model.DeviceLimitPolicy{TriggerMode: "fixed", FixedThreshold: 3}
	s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
	s.drainMachineMailbox(ctx)
	assertGate("one", 0, true)
	pull := func(policy *model.DeviceLimitPolicy) {
		c := *s.lastConfig
		c.DeviceLimitPolicy = policy
		s.applyPullResult(ctx, pullResult{config: &c, configHash: s.lastConfigHash, configEventSeq: s.configEventSeq.Load()})
	}
	pull(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "plan_grace", Grace: 1})
	assertGate("one", 3, true)
	pull(nil)
	assertGate("one", 0, false)
	if s.devicePolicy.Load() != nil || k.startCalls+k.reloadCalls+k.updateCalls+k.stops+len(k.kicked) != 0 || !k.running {
		t.Fatal("policy-only change disrupted the kernel")
	}
}

func TestPolicyRollbackOverridesLegacyOptIn(t *testing.T) {
	s, k, _ := newGateService(t)
	s.cfg.Kernel.DeviceLimitEnforce = true
	s.wireKernelCallbacks()
	if limit, hard, _ := k.gate("one"); limit != 2 || hard {
		t.Fatal("legacy opt-in lost")
	}
	s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 6})
	s.applyDeviceLimitPolicy(nil)
	if limit, _, _ := k.gate("one"); limit != 0 {
		t.Fatal("panel rollback must fail open")
	}
}

func TestTelemetryIndependentRejectionCursors(t *testing.T) {
	t.Setenv("XBOARD_INSTANCE_ID", "test-node")
	s, k, _ := newGateService(t)
	s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3, PolicyHash: "0011223344556677"})
	_, _, reject := k.gate("one")
	reject()
	reject()
	status := monitor.Status{CPU: 42, CPUPerCore: []float64{42}, MemUsed: 1, MemTotal: 4, Uptime: 60}
	rest := s.buildMetrics(status)
	for _, key := range []string{"uptime", "goroutines", "active_connections", "total_connections", "total_users", "active_users", "inbound_speed", "outbound_speed", "cpu_per_core", "load", "speed_limiter", "gc", "api", "ws", "limits", "updated_at", "kernel_status", "instance_id", "hostname", "agent_version", "core_type", "core_version", "ws_connected", "online_users", "cpu_percent", "mem_percent", "mem_used_bytes", "mem_total_bytes", "swap_used_bytes", "swap_total_bytes", "disk_used_bytes", "disk_total_bytes", "uptime_seconds", "applied_policy_hash", "applied_policy_enforce", "policy_rejected_delta", "policy_rejected_total"} {
		if _, ok := rest[key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
	if rest["instance_id"] != "test-node" || rest["agent_version"] != "test-agent" || rest["core_version"] != "test-core" || rest["mem_percent"] != 25.0 || rest["applied_policy_enforce"] != true || rest["policy_rejected_delta"] != uint64(2) {
		t.Fatalf("metrics %+v", rest)
	}
	reject()
	ws := s.wsMetrics()
	if s.wsMetrics()["policy_rejected_delta"] != uint64(3) {
		t.Fatal("unsent frame moved WS cursor")
	}
	s.ackWSStatus(3)
	s.ackWSStatus(1)
	if ws["policy_rejected_delta"] != uint64(3) || s.buildMetrics(status)["policy_rejected_delta"] != uint64(1) || s.wsMetrics()["policy_rejected_delta"] != uint64(0) {
		t.Fatal("cross-channel rejection counts lost")
	}
}

func TestManualKickPreservesAuthorization(t *testing.T) {
	s, k, _ := newGateService(t)
	before := slices.Clone(s.lastUsers)
	s.machineMailbox = controlplane.NewNodeMailbox()
	s.machineMailbox.MarkReady()
	for range 2 {
		s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: "one"})
	}
	s.drainMachineMailbox(t.Context())
	if !slices.Equal(k.kicked, []string{"one"}) || !slices.Equal(s.lastUsers, before) || k.removeCalls+k.updateCalls+k.stops != 0 || s.kickReportCh == nil {
		t.Fatal("kick changed authorization or did not schedule a report")
	}
	s.kickReport.Stop()
}

func TestFailedCertificateRevokesBeforeRetry(t *testing.T) {
	s, k, src := newGateService(t)
	old := s.appliedState.Config
	next := *old
	next.CertConfig = &config.CertConfig{CertMode: "content", CertContent: "invalid", KeyContent: "invalid"}
	users := []model.UserSpec{{ID: 1, UUID: "replacement"}}
	s.applyPullResult(t.Context(), pullResult{config: &next, configHash: computeConfigHash(&next), users: users, userHash: computeUserHash(users)})
	if !s.configRetryPending || !s.certRetryPending || s.lastConfigHash != "" || src.configInvalidations.Load() == 0 || k.updateCalls != 1 || len(s.appliedState.Users) != 0 || len(s.deferredUsers) != 1 || s.appliedState.Config != old || k.startCalls+k.reloadCalls != 0 {
		t.Fatal("failed certificate was committed or revocation missed")
	}
	next.CertConfig = &config.CertConfig{CertMode: "none"}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
	if s.configRetryPending || s.lastConfigHash != computeConfigHash(&next) || k.reloadCalls != 1 || !slices.Equal(s.appliedState.Users, users) {
		t.Fatal("corrected certificate did not recover")
	}
}

func TestResyncAfterFailedPoll(t *testing.T) {
	s, _, src := newGateService(t)
	s.wsResyncPending.Store(true)
	s.resyncViaAPIAsync(t.Context())
	src.waitPoll(t)
	src.reply(t, pollReply{err: errors.New("failed")})
	waitPullIdle(t, s)
	if s.wsResyncPending.Load() {
		t.Fatal("resync remained latched")
	}
}

type contextReportSink struct {
	*billingLifecycleSink
	reported bool
}

func (c *contextReportSink) ReportContext(ctx context.Context, p controlplane.ReportPayload) error {
	deadline, ok := ctx.Deadline()
	c.reported = ok && ctx.Err() == nil && time.Until(deadline) > 0 && time.Until(deadline) <= 8*time.Second
	return c.Report(p)
}
func TestSingBoxShutdownLedgerAndFreshContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k := &billingLifecycleKernel{final: map[int][2]int64{7: {130, 240}}, stopped: make(chan struct{}), onStart: cancel}
	sink := &contextReportSink{billingLifecycleSink: &billingLifecycleSink{}}
	s := newBillingLifecycleService(nil, k, sink.billingLifecycleSink)
	s.cfg.Kernel.Type = "singbox"
	s.sink = sink
	s.tracker.Process(map[int][2]int64{7: {100, 180}}, nil, 0)
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !sink.reported || k.finalReads != 1 || k.stopCalls != 1 || len(sink.reports) != 1 || sink.reports[0][7] != [2]int64{130, 240} {
		t.Fatalf("tail ledger lost, reports %v", sink.reports)
	}
}

type policyBootstrapSource struct {
	noopSource
	spec *model.NodeSpec
	push controlplane.PushClient
}

func (p *policyBootstrapSource) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return controlplane.Bootstrap{Config: p.spec, Users: []model.UserSpec{}, Push: p.push}, nil
}
func (p *policyBootstrapSource) SupportsDiscovery() bool { return true }
func (p *policyBootstrapSource) Discover(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return p.push, nil
}

func TestZeroUserBootstrapChecksCertificateAndPolicy(t *testing.T) {
	s, k, _ := newGateService(t)
	k.running = false
	spec := &model.NodeSpec{Protocol: "vless", CertConfig: &config.CertConfig{CertMode: "content", CertContent: "wrong", KeyContent: "wrong"},
		DeviceLimitPolicy: &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 7, ApplyToUnlimited: true}}
	s.source = &policyBootstrapSource{spec: spec}
	if err := s.initialSetup(t.Context()); err == nil || !s.configRetryPending || s.lastConfigHash != "" {
		t.Fatalf("accepted invalid cert: %v", err)
	}
	if limit, hard, _ := k.gate("two"); !hard || limit != 7 {
		t.Fatal("zero-user bootstrap skipped policy")
	}
	s.applyPushedUsers(t.Context(), []model.UserSpec{{ID: 1, UUID: "one"}})
	if k.startCalls != 0 {
		t.Fatal("started with invalid certificate")
	}
	spec.CertConfig = &config.CertConfig{CertMode: "none"}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: spec})
	if k.startCalls != 1 || s.configRetryPending {
		t.Fatal("did not start after recovery")
	}
}

func TestDiscoveryReplacesOnlyLongDisconnectedPush(t *testing.T) {
	s, _, _ := newGateService(t)
	old, next := &fakePushClient{}, &fakePushClient{}
	s.source = &policyBootstrapSource{push: next}
	s.wsClient = old
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.wsCancel = cancel
	s.wsDisconnectAt = time.Now().Add(-time.Minute)
	s.wsDiscovery(t.Context())
	if ctx.Err() != nil || s.wsClient != old {
		t.Fatal("replaced during normal reconnect")
	}
	s.wsDisconnectAt = time.Now().Add(-11 * time.Minute)
	s.wsDiscovery(t.Context())
	if ctx.Err() == nil || s.wsClient != next {
		t.Fatal("old push client not cancelled and replaced")
	}
	s.wsCancel()
}

func TestFailedReportRetriesLatestDevicesAndRejections(t *testing.T) {
	s, _, _ := newGateService(t)
	sink := &billingLifecycleSink{finalErr: errors.New("report failed")}
	s.sink = sink
	s.tracker.Process(map[int][2]int64{1: {10, 20}}, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)
	s.policyRejectedTotal.Store(2)
	payload, seq := s.collectReport()
	s.tracker.Process(map[int][2]int64{1: {30, 40}}, nil, 0)
	if err := s.sendReport(t.Context(), payload, seq); err == nil {
		t.Fatal("expected failed report")
	}
	s.policyRejectedTotal.Add(1)
	next, _ := s.collectReport()
	if next.Alive == nil || len(next.Alive) != 0 || next.Traffic[1] != [2]int64{30, 40} || next.Metrics["policy_rejected_delta"] != uint64(3) {
		t.Fatalf("stale or missing retry %+v", next)
	}
}

type kickReportPush struct {
	fakePushClient
	delivered chan map[int][]string
}

func (p *kickReportPush) TrySendDeviceReport(devices map[int][]string) bool {
	p.delivered <- devices
	return true
}

func TestKickResamplesBeforeAsyncDeviceReport(t *testing.T) {
	s, k, _ := newGateService(t)
	push := &kickReportPush{fakePushClient: fakePushClient{connected: true}, delivered: make(chan map[int][]string, 1)}
	s.source = &policyBootstrapSource{spec: s.lastConfig, push: push}
	s.sink = &fakeSink{}
	s.wsEvents = make(chan controlplane.Event, 1)
	s.cfg.Node.TrackInterval = 60
	s.cfg.Node.DeviceReportInterval = 60
	s.cfg.WS.DiscoveryInterval = 60
	s.tracker.Process(nil, map[int]map[string]bool{1: {"old": true}}, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	s.wsEvents <- controlplane.Event{Type: controlplane.EventSyncUserKick, KickUUID: "one"}
	go func() { done <- s.Run(ctx) }()
	select {
	case devices := <-push.delivered:
		if devices == nil || len(devices) > 0 || time.Since(start) < time.Second {
			t.Fatalf("unexpected post-kick snapshot %v after %s", devices, time.Since(start))
		}
	case err := <-done:
		t.Fatalf("service quit early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("kick was not followed by a fresh device report")
	}
	cancel()
	if err := <-done; err != nil || len(k.kicked) != 1 || k.kicked[0] != "one" {
		t.Fatalf("kick %v, shutdown %v", k.kicked, err)
	}
}
