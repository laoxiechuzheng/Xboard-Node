package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// A response arriving six seconds after panel acceptance must not cause
// restoration of an already committed batch, even across shutdown.
func TestPeriodicReportDrainStartsAtShutdown(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown=%v", shutdown), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			k := &billingLifecycleKernel{final: map[int][2]int64{7: {150, 280}}, stopped: make(chan struct{})}
			got := make(chan [2]int64, 3)
			url := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				var body struct{ Traffic map[int][2]int64 }
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				got <- body.Traffic[7]
				if body.Traffic[7][0] == 100 {
					if shutdown {
						// Almost two seconds elapsed before cancellation. The remaining
						// client response time is covered only by a fresh drain window.
						time.Sleep(1800 * time.Millisecond)
						cancel()
						select {
						case <-k.stopped:
						case <-time.After(time.Second):
							t.Error("kernel did not stop concurrently")
						}
						time.Sleep(4200 * time.Millisecond)
					} else {
						time.Sleep(6 * time.Second)
					}
					if r.Context().Err() != nil {
						t.Error("accepted report canceled before response")
					}
				}
				w.WriteHeader(http.StatusOK)
			})
			s := newBillingLifecycleService(nil, k, &billingLifecycleSink{})
			s.cfg.Kernel.Type = "singbox"
			s.sink = controlplane.NewPanelControlPlane(config.PanelConfig{URL: url, NodeID: 2}, config.WSConfig{}, s.cfg.Kernel)
			s.tracker.Process(map[int][2]int64{7: {100, 200}}, nil, 0)
			k.onStart = func() {
				s.pushReportAsyncContext(ctx)
				if !shutdown {
					go func() { s.pushWG.Wait(); cancel() }()
				}
			}
			done := make(chan error, 1)
			go func() { done <- s.Run(ctx) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("report did not finish")
			}
			if len(got) != 2 || <-got != [2]int64{100, 200} || <-got != [2]int64{50, 80} || s.tracker.HasTraffic() {
				t.Fatal("accepted batch resubmitted or tail lost")
			}
		})
	}
}

type stuckPeriodicSink struct {
	fakeSink
	started chan struct{}
	elapsed chan time.Duration
}

func (sink *stuckPeriodicSink) ReportContext(ctx context.Context, _ controlplane.ReportPayload) error {
	start := time.Now()
	close(sink.started)
	<-ctx.Done()
	sink.elapsed <- time.Since(start)
	return ctx.Err()
}

func TestShutdownDrainsStuckPeriodicReport(t *testing.T) {
	t.Parallel()
	s, _, _ := newGateService(t)
	sink := &stuckPeriodicSink{started: make(chan struct{}), elapsed: make(chan time.Duration, 1)}
	s.sink = sink
	s.pushReportAsync()
	<-sink.started
	s.closeReportAdmission()
	select {
	case d := <-sink.elapsed:
		if d < 4900*time.Millisecond || d > 7*time.Second {
			t.Fatalf("drain duration %s", d)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("report never canceled")
	}
	s.pushWG.Wait()
	s.pushReportAsync()
	if s.pushActive.Load() {
		t.Fatal("report admitted after shutdown")
	}
}

func TestShortWSConnectionForcesRESTAlive(t *testing.T) {
	for _, kind := range []string{"enqueue", "disconnect"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := newGateService(t)
			s.source = noopSource{}
			s.sink = &fakeSink{}
			s.tracker.Process(nil, map[int]map[string]bool{1: {"10.0.0.1": true}}, 1)
			initial, _ := s.collectReport()
			if len(initial.Alive) != 1 {
				t.Fatal("missing initial snapshot")
			}
			ws := &fakePushClient{connected: true}
			s.wsClient = ws
			if kind == "enqueue" {
				s.sendDeviceBatch()
			}
			ws.connected = false
			if kind == "disconnect" {
				s.handleWSStatus(t.Context(), controlplane.StatusChange{})
			}
			next, _ := s.collectReport()
			if !slices.Equal(next.Alive[1], initial.Alive[1]) {
				t.Fatal("short WS connection suppressed fallback")
			}
			if repeated, _ := s.collectReport(); repeated.Alive != nil {
				t.Fatal("forced snapshot sent twice")
			}
		})
	}
}

func TestExpiredWSSnapshotCannotOverwriteNewDisable(t *testing.T) {
	s, k, _ := newGateService(t)
	enabled := s.lastConfig.Clone()
	enabled.DeviceLimitPolicy = &model.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 3}
	expired := func() bool { return false }
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: enabled})
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Reset: &controlplane.PolicyReset{}})
	seq := s.configEventSeq.Load()
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, IsCurrent: expired, Config: enabled})
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUsers, IsCurrent: expired, Users: []model.UserSpec{}})
	if s.devicePolicy.Load() != nil || s.configEventSeq.Load() != seq || len(s.lastUsers) != 2 || k.updateCalls != 0 {
		t.Fatal("stale snapshot reached current service")
	}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUserKick, IsCurrent: expired, KickUUID: "one"})
	if len(k.kicked) != 1 {
		t.Fatal("kick mistaken for a snapshot")
	}
	s.kickReport.Stop()
}

func TestExplicitTLSRequiresMaterial(t *testing.T) {
	for _, p := range []string{"vless", "vmess", "trojan", "http", "anytls", "hysteria", "tuic"} {
		spec := &model.NodeSpec{Protocol: p, TLS: 1}
		if !RequiresCertificate(spec) || validateTLSRequirements(spec, kernel.TLSCert{}, "singbox") == nil {
			t.Fatalf("%s lost TLS requirement", p)
		}
	}
}

func TestRealSingBoxVLESSTLSPreservesListener(t *testing.T) {
	ln := retryListen(t, "127.0.0.1:0")
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	s := New(&config.Config{Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "none"}})
	withSelfCert(t, s)
	s.wireKernelCallbacks()
	s.lastConfig = &model.NodeSpec{NodeID: 7, Protocol: "vless", TLS: 1, ListenIP: "127.0.0.1", ServerPort: port}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}})
	if !s.startKernel(s.lastConfig, s.lastUsers) {
		t.Fatal("start TLS listener")
	}
	t.Cleanup(s.stopKernel)
	initial := s.appliedState.Config
	pem := s.cert.TLSCert().CertPEM
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("invalid self certificate")
	}
	check := func() {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: pool, ServerName: "edge.example.test", MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	check()
	for _, mode := range []string{"", " NONE "} {
		next := initial.Clone()
		next.CertConfig = &config.CertConfig{CertMode: mode, Domain: "edge.example.test"}
		s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
		if !s.configRetryPending || !s.certRetryPending || s.lastConfigHash != "" || s.appliedState.Config != initial || !slices.Equal(s.cert.TLSCert().CertPEM, pem) {
			t.Fatalf("bad TLS candidate committed for mode %q", mode)
		}
		check()
	}
}

func TestStandaloneRealityValidation(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, core := range []string{"singbox", "xray"} {
		spec := &model.NodeSpec{Protocol: "vless", TLS: 2, TLSSettings: map[string]any{"server_name": "example.test", "private_key": key}}
		spec.TLSSettings["short_id"] = ""
		if err := ValidateStandaloneRuntime(spec, core); (err == nil) != (core == "singbox") {
			t.Fatalf("unexpected empty short ID result for %s: %v", core, err)
		}
		for _, id := range []any{nil, "0", "xyz1", "0123456789abcdef00", 22, []any{"ab", nil}, []string{}} {
			spec.TLSSettings["short_id"] = id
			if err := ValidateStandaloneRuntime(spec, core); err == nil || !strings.Contains(err.Error(), "short_id") {
				t.Fatalf("core=%s invalid id accepted: %v", core, id)
			}
		}
		for _, id := range []any{"ab", []string{"abcd", "AB"}, []any{"01", "1234567890abcdef"}} {
			spec.TLSSettings["short_id"] = id
			if err := ValidateStandaloneRuntime(spec, core); err != nil {
				t.Fatal(err)
			}
		}
		spec.TLSSettings["private_key"] = "secret-sentinel"
		if err := ValidateStandaloneRuntime(spec, core); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
			t.Fatal("bad key accepted or leaked")
		}
	}
}

type subsetStartErr bool

func (e subsetStartErr) Error() string      { return "incomplete start" }
func (e subsetStartErr) PartialStart() bool { return bool(e) }

type subsetStarter struct {
	*fakeKernel
	applied []model.UserSpec
	result  error
	started bool
}

func (k *subsetStarter) Start(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error {
	k.running = k.started
	return k.result
}
func (k *subsetStarter) AppliedUsers() []model.UserSpec { return slices.Clone(k.applied) }

type subsetSource struct {
	*blockingPollSource
	bootstrap controlplane.Bootstrap
}

func (src *subsetSource) Initial(context.Context, func() map[string]any, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return src.bootstrap, nil
}

func TestColdStartRecognizesOnlyConfirmedPartialSuccess(t *testing.T) {
	accepted := model.UserSpec{ID: 1, UUID: "one", DeviceLimit: 4}
	desired := []model.UserSpec{accepted, {ID: 2, UUID: "bad", DeviceLimit: 6}}
	for _, tc := range []struct {
		name                         string
		err                          error
		running, old, hasUsers, want bool
	}{
		{"partial", fmt.Errorf("wrapped: %w", subsetStartErr(true)), true, false, true, true},
		{"empty", subsetStartErr(true), true, false, false, false},
		{"not running", subsetStartErr(true), false, false, true, false},
		{"ordinary", errors.New("failed"), true, false, true, false},
		{"marker false", subsetStartErr(false), true, false, true, false},
		{"old listener", subsetStartErr(true), true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, gate, src := newGateService(t)
			gate.running = tc.old
			k := &subsetStarter{fakeKernel: gate.fakeKernel, result: tc.err, started: tc.running}
			if tc.hasUsers {
				k.applied = []model.UserSpec{accepted}
			}
			s.kernel = k
			s.source = &subsetSource{src, controlplane.Bootstrap{Config: &model.NodeSpec{Protocol: "vless", ServerPort: 8443}, Users: desired}}
			err := s.initialSetup(t.Context())
			if (err == nil) != tc.want {
				t.Fatalf("start result %v", err)
			}
			if !tc.want {
				return
			}
			if !s.usersRetryPending || s.configRetryPending || src.invalidations.Load() == 0 || !slices.Equal(s.appliedState.Users, k.applied) || !slices.Equal(s.lastUsers, desired) || s.deviceLimit("bad") != 0 || s.deviceLimit("one") != 4 || !s.kernelRunning.Load() || s.lastConfigHash != computeConfigHash(s.lastConfig) {
				t.Fatal("partial start was lost or overcommitted")
			}
		})
	}
}

func TestRealXrayColdStartPartialPreservesTargetAndRepairs(t *testing.T) {
	ln := retryListen(t, "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	n := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port}
	users := []model.UserSpec{
		{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", DeviceLimit: 2},
		{ID: 2, UUID: "22222222-2222-4222-8222-222222222222", DeviceLimit: 4},
		{ID: 3, UUID: "j1111111-1111-4111-8111-111111111111", DeviceLimit: 8},
	}
	s := New(&config.Config{Kernel: config.KernelConfig{Type: "xray", ConfigDir: t.TempDir(), LogLevel: "none"}})
	src := &subsetSource{newBlockingPollSource(), controlplane.Bootstrap{Config: n, Users: users}}
	s.source = src
	t.Cleanup(s.stopKernel)
	if err := s.initialSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !s.kernel.IsRunning() || !s.usersRetryPending || s.configRetryPending || !slices.Equal(s.lastUsers, users) ||
		!slices.Equal(s.appliedState.Users, users[:2]) || s.deviceLimit(users[2].UUID) != 0 || src.invalidations.Load() == 0 {
		t.Fatal("valid subset was not preserved separately from desired users")
	}
	applied := s.kernel.(appliedUsersProvider)
	if !slices.Equal(applied.AppliedUsers(), users[:2]) {
		t.Fatal("service and Xray disagree")
	}
	fixed := slices.Clone(users)
	fixed[2].UUID = "33333333-3333-4333-8333-333333333333"
	s.applyPushedUsers(t.Context(), fixed)
	if s.usersRetryPending || s.configRetryPending || !s.kernel.IsRunning() ||
		computeUserHash(applied.AppliedUsers()) != computeUserHash(fixed) ||
		computeUserHash(s.appliedState.Users) != computeUserHash(fixed) || s.deviceLimit(fixed[2].UUID) != 8 {
		t.Fatal("corrected snapshot did not converge")
	}
}
