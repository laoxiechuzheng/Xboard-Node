package service

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type mutatingRenderer struct{ *gateKernel }

func (k *mutatingRenderer) Protocols() []string { return []string{"vless", "trojan", "anytls"} }
func corruptRenderInput(n *model.NodeSpec) {
	if n.Protocol == "trojan" {
		n.TLS = 1
	}
	if n.Network == "xhttp" {
		delete(n.NetworkSettings["extra"].(map[string]any), "headers")
	}
}
func (k *mutatingRenderer) Start(n *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	corruptRenderInput(n)
	return k.fakeKernel.Start(n, users, tls)
}
func (k *mutatingRenderer) Reload(n *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	corruptRenderInput(n)
	return k.fakeKernel.Reload(n, users, tls)
}

func withSelfCert(t *testing.T, s *Service) {
	t.Helper()
	s.cfg.Cert = config.CertConfig{CertMode: "self", Domain: "edge.example.test", CertDir: t.TempDir()}
	s.cert = cert.NewManager(s.cfg.Cert)
	if err := s.cert.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cert.Stop)
}

func TestHotPolicySurvivesRendererMutation(t *testing.T) {
	for _, n := range []*model.NodeSpec{
		{Protocol: "trojan", TLS: 0, ServerPort: 8443},
		{Protocol: "vless", Network: "xhttp", NetworkSettings: map[string]any{"extra": map[string]any{"headers": []any{}}}, ServerPort: 8443},
	} {
		for _, channel := range []string{"REST", "WS", "mailbox"} {
			t.Run(n.Protocol+"/"+channel, func(t *testing.T) {
				s, k, _ := newGateService(t)
				s.kernel = &mutatingRenderer{k}
				withSelfCert(t, s)
				ctx := t.Context()
				s.lastConfig = n.Clone()
				if !s.startKernel(s.lastConfig, s.lastUsers) {
					t.Fatal("bootstrap")
				}
				if s.lastConfigHash != computeConfigHash(n) {
					t.Fatal("Start mutated desired spec")
				}
				s.applyChanges(ctx, true, false)
				if s.lastConfigHash != computeConfigHash(n) {
					t.Fatal("Reload mutated desired spec")
				}
				k.startCalls, k.reloadCalls = 0, 0
				mb := controlplane.NewNodeMailbox()
				mb.MarkReady()
				s.machineMailbox = mb
				for _, threshold := range []int{4, 3, 0} {
					candidate := n.Clone()
					candidate.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: threshold > 0, TriggerMode: "fixed", FixedThreshold: max(1, threshold)}
					event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: candidate}
					switch channel {
					case "WS":
						s.handleWSEvent(ctx, event)
					case "REST":
						s.applyPullResult(ctx, pullResult{config: candidate, configHash: computeConfigHash(candidate), configEventSeq: s.configEventSeq.Load()})
					case "mailbox":
						mb.Apply(event)
						s.drainMachineMailbox(ctx)
					}
					if limit, _, _ := k.gate("one"); limit != threshold {
						t.Fatalf("limit %d, want %d", limit, threshold)
					}
				}
				if k.startCalls+k.reloadCalls+k.updateCalls+k.stops != 0 || !k.running {
					t.Fatal("policy caused lifecycle change")
				}
			})
		}
	}
}

func serveReview(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	t.Cleanup(func() { server.Close() })
	go server.Serve(ln)
	return "http://" + ln.Addr().String()
}

func TestPolicyResetDespiteFailedUsers(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
		stale      bool
	}{
		{"rollback", "", 500, false}, {"disabled", ",\"device_limit_policy\":{\"enforce\":false}", 200, false}, {"lateRollback", "", 500, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, k, _ := newGateService(t)
			userRequest := make(chan struct{})
			release := make(chan struct{})
			url := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/config") {
					w.Header().Set("ETag", "candidate")
					w.Write([]byte("{\"node_id\":2,\"protocol\":\"vless\",\"server_port\":443" + test.body + "}"))
					return
				}
				close(userRequest)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(test.status)
				w.Write([]byte("{\"users\":null}"))
			})
			s.source = controlplane.NewPanelControlPlane(config.PanelConfig{URL: url, NodeID: 2}, config.WSConfig{}, s.cfg.Kernel)
			s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 4})
			ctx := t.Context()
			s.pullViaAPIAsync(ctx)
			select {
			case <-userRequest:
			case <-time.After(3 * time.Second):
				t.Fatal("user request missing")
			}
			want := 0
			if test.stale {
				want = 7
				cfg := s.lastConfig.Clone()
				cfg.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: want}
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: cfg})
			}
			close(release)
			result := receivePullResult(t, s)
			if result.reset == nil || !result.failed || result.config != nil || result.users != nil {
				t.Fatal("partial pull not isolated")
			}
			s.applyPullResult(ctx, result)
			if n, _, _ := k.gate("one"); n != want || k.reloadCalls+k.updateCalls != 0 {
				t.Fatalf("limit=%d want=%d", n, want)
			}
		})
	}
}

func TestRejectedRouteRollsBackPolicyOnly(t *testing.T) {
	s, k, _ := newGateService(t)
	s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3})
	event, err := controlplane.TranslateWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: 3, Config: &panel.NodeConfig{NodeID: 3, Protocol: "vless", ServerPort: 443, CustomRouteRules: []panel.CustomRouteRule{{Action: panel.RouteAction{Type: "bad-route"}}}}}, s.cfg.Kernel)
	if err == nil || event.Reset == nil {
		t.Fatal("missing independent rollback")
	}
	s.handleWSEvent(t.Context(), event)
	if s.devicePolicy.Load() != nil || k.startCalls+k.reloadCalls+k.stops != 0 || s.configEventSeq.Load() == 0 {
		t.Fatal("rollback lost or invalid config applied")
	}
}

func TestRequiredTLSRejectsEmptyCandidate(t *testing.T) {
	for _, protocol := range []string{"trojan", "anytls"} {
		for _, mode := range []string{"", " NONE "} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				s, k, _ := newGateService(t)
				s.kernel = &mutatingRenderer{k}
				withSelfCert(t, s)
				old := s.cert.TLSCert()
				cfg := &model.NodeSpec{Protocol: protocol, CertConfig: &config.CertConfig{CertMode: mode, Domain: "edge.example.test"}}
				s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: cfg})
				if !s.configRetryPending || s.lastConfigHash != "" || k.reloadCalls+k.startCalls+k.stops != 0 || !k.running || !slices.Equal(s.cert.TLSCert().CertPEM, old.CertPEM) {
					t.Fatal("required TLS lost or invalid config committed")
				}
			})
		}
	}
}

func TestRESTDevicesYieldToWSAndRefreshOnFallback(t *testing.T) {
	s, _, _ := newGateService(t)
	s.tracker.Process(nil, map[int]map[string]bool{1: {"10.0.0.1": true}}, 1)
	if p, _ := s.collectReport(); len(p.Alive) != 1 {
		t.Fatal("missing REST snapshot")
	}
	ws := &fakePushClient{connected: true}
	s.wsClient = ws
	s.tracker.Process(nil, map[int]map[string]bool{1: {"10.0.0.2": true}}, 1)
	if p, _ := s.collectReport(); p.Alive != nil || p.Metrics["instance_id"] == "" {
		t.Fatal("WS snapshot overwritten or missing identity")
	}
	s.tracker.Process(nil, map[int]map[string]bool{1: {"10.0.0.1": true}}, 1)
	ws.connected = false
	if p, _ := s.collectReport(); len(p.Alive) != 1 {
		t.Fatal("fallback suppressed unchanged REST snapshot")
	}
}

func TestShutdownDoesNotResubmitAcceptedTraffic(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	k := &billingLifecycleKernel{final: map[int][2]int64{7: {150, 280}}, stopped: make(chan struct{})}
	batches := make(chan [2]int64, 3)
	url := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Traffic map[int][2]int64 }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		batches <- payload.Traffic[7]
		if payload.Traffic[7][0] == 100 {
			cancel()
			select {
			case <-k.stopped:
			case <-time.After(3 * time.Second):
				t.Error("shutdown stalled")
			}
			time.Sleep(50 * time.Millisecond)
			if r.Context().Err() != nil {
				t.Error("accepted request cancelled")
			}
		}
		w.WriteHeader(200)
	})
	s := newBillingLifecycleService(nil, k, &billingLifecycleSink{})
	s.cfg.Kernel.Type = "singbox"
	s.sink = controlplane.NewPanelControlPlane(config.PanelConfig{URL: url, NodeID: 2}, config.WSConfig{}, s.cfg.Kernel)
	s.tracker.Process(map[int][2]int64{7: {100, 200}}, nil, 0)
	k.onStart = func() { s.pushReportAsyncContext(ctx) }
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || <-batches != [2]int64{100, 200} || <-batches != [2]int64{50, 80} {
		t.Fatal("accepted batch billed twice or tail lost")
	}
}

type partialKernel struct {
	*fakeKernel
	applied []model.UserSpec
	fail    bool
}

func (k *partialKernel) AppliedUsers() []model.UserSpec { return slices.Clone(k.applied) }
func (k *partialKernel) UpdateUsers(u []model.UserSpec) (int, int, error) {
	k.updateCalls++
	k.applied = slices.Clone(u)
	if k.fail {
		k.applied = slices.DeleteFunc(k.applied, func(v model.UserSpec) bool { return v.ID == 3 })
		return 0, 0, errors.New("partial")
	}
	return 0, 0, nil
}

func TestPartialFailureForcesSameHashRetry(t *testing.T) {
	s, k, src := newGateService(t)
	p := &partialKernel{fakeKernel: k.fakeKernel, fail: true}
	p.startErr = errors.New("failed")
	s.kernel = p
	desired := []model.UserSpec{{ID: 2, UUID: "two"}, {ID: 3, UUID: "three"}}
	s.applyPushedUsers(t.Context(), desired)
	if !s.usersRetryPending || !slices.Equal(s.appliedState.Users, desired[:1]) || !slices.Equal(s.lastUsers, desired) || src.invalidations.Load() == 0 {
		t.Fatal("partial state lost")
	}
	p.fail = false
	s.applyPullResult(t.Context(), pullResult{users: desired, userHash: computeUserHash(desired)})
	if p.updateCalls != 2 || !slices.Equal(p.applied, desired) || s.usersRetryPending {
		t.Fatal("same hash not retried")
	}
}

func TestRealXrayPartialUpdateCannotResurrectAfterConfigSwitch(t *testing.T) {
	for _, mode := range []string{"add", "full"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			cfg := &config.Config{Kernel: config.KernelConfig{Type: "xray", LogLevel: "none", ConfigDir: t.TempDir()}}
			s := New(cfg)
			s.wireKernelCallbacks()
			t.Cleanup(s.kernel.Stop)
			port := func() int {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				return ln.Addr().(*net.TCPAddr).Port
			}
			n := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port()}
			a := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}
			kept := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000002"}
			added := model.UserSpec{ID: 3, UUID: "00000000-0000-4000-8000-000000000003"}
			bad := model.UserSpec{ID: 4, UUID: strings.Repeat("!", 40)}
			s.lastConfig = n
			s.updateUserState([]model.UserSpec{a, kept})
			if !s.startKernel(n, s.lastUsers) {
				t.Fatal("real xray did not start")
			}
			actual := func() []model.UserSpec { return s.kernel.(appliedUsersProvider).AppliedUsers() }
			if mode == "add" {
				s.applyUserDelta(ctx, "add", []model.UserSpec{bad, added})
				if !s.usersRetryPending || !slices.Contains(actual(), added) || !slices.Contains(s.appliedState.Users, added) {
					t.Fatal("lost partially successful grant")
				}
				s.applyPushedUsers(ctx, []model.UserSpec{a, kept})
				if slices.Contains(actual(), added) || s.usersRetryPending {
					t.Fatal("partially applied grant survived full snapshot")
				}
				return
			}
			s.applyPushedUsers(ctx, []model.UserSpec{kept, added, bad})
			if !s.usersRetryPending || slices.Contains(actual(), a) || !slices.Contains(actual(), added) || slices.Contains(s.lastUsers, a) {
				t.Fatal("partial revocation was rolled back")
			}
			next := n.Clone()
			next.ServerPort = port()
			s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
			if slices.Contains(actual(), a) || slices.Contains(s.lastUsers, a) || !s.configRetryPending {
				t.Fatal("configuration switch resurrected a revoked identity")
			}
			s.applyPushedUsers(ctx, []model.UserSpec{kept, added})
			s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
			if s.configRetryPending || s.usersRetryPending || computeUserHash(actual()) != computeUserHash([]model.UserSpec{kept, added}) {
				t.Fatal("fresh snapshot did not converge")
			}
		})
	}
}

type lifecycleProbe struct {
	*gateKernel
	generation context.Context
}

func (k *lifecycleProbe) SetLifecycleContext(ctx context.Context) { k.generation = ctx }
func TestGenerationCancellationReachesKernel(t *testing.T) {
	s, k, _ := newGateService(t)
	probe := &lifecycleProbe{gateKernel: k}
	s.kernel = probe
	s.source = &policyBootstrapSource{spec: s.lastConfig}
	s.sink = &fakeSink{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.RunSupervised(ctx, func() { cancel() }); err != nil {
		t.Fatal(err)
	}
	if probe.generation == nil || probe.generation.Err() == nil {
		t.Fatal("kernel resource preparation outlived generation")
	}
}

// A kernel can invoke the gate while holding its own user lock. Exercise it
// without constructing a limiter or a kernel, and hold both service locks.
func TestGateReadsImmutableSnapshotsOnly(t *testing.T) {
	s := &Service{}
	s.rejectDevice = s.recordPolicyRejection
	limits := map[string]int{"one": 4}
	s.userDeviceLimits.Store(&limits)
	s.applyDeviceLimitPolicy(&model.DeviceLimitPolicy{Enforce: true, TriggerMode: "plan_grace", Grace: 2})
	s.metricsMu.Lock()
	s.pullMu.Lock()
	defer s.metricsMu.Unlock()
	defer s.pullMu.Unlock()
	done := make(chan bool, 1)
	go func() {
		n, hard, reject := s.deviceGateFunc("one")
		if reject != nil {
			reject()
		}
		done <- n == 6 && hard && s.policyRejectedTotal.Load() == 1
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("gate missed limits or accounting")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gate took a service lock")
	}
}
