package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/tracker"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
)

func TestRenderKeepsNodeHashInput(t *testing.T) {
	for _, node := range []*model.NodeSpec{
		{Protocol: "trojan", TLS: 0, ListenIP: "127.0.0.1"},
		{Protocol: "vless", Network: "xhttp", ListenIP: "127.0.0.1", NetworkSettings: M{"extra": M{"empty": []any{}, "keep": []any{M{"empty": []any{}, "value": "retained"}}, "nested": M{"empty": []any{}}}}},
	} {
		before, _ := json.Marshal(node)
		rendered, err := buildConfig(config.KernelConfig{}, node, nil, kernel.TLSCert{})
		if err != nil {
			t.Fatal(err)
		}
		stream := rendered["inbounds"].([]M)[0]["streamSettings"].(M)
		if node.Protocol == "trojan" {
			if stream["security"] != "tls" {
				t.Fatal("Trojan lost default TLS")
			}
		} else {
			extra := stream["xhttpSettings"].(M)["extra"].(M)
			data, _ := json.Marshal(extra)
			if strings.Contains(string(data), "empty") {
				t.Fatalf("empty field survived: %s", data)
			}
			extra["keep"].([]any)[0].(M)["value"] = "changed"
		}
		after, _ := json.Marshal(node)
		if !bytes.Equal(before, after) {
			t.Fatalf("%s renderer changed hash input", node.Protocol)
		}
	}
}

func TestGateReadAndReservationSerialized(t *testing.T) {
	for _, before := range []int{0, 1} {
		x := New(config.KernelConfig{})
		entered, resume := make(chan struct{}), make(chan struct{})
		x.SetDeviceGateFunc(func(string) (int, bool, func()) {
			close(entered)
			<-resume
			return before, true, nil
		})
		a, b := make(chan func(), 1), make(chan func(), 1)
		go func() { a <- x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.1", true, 0) }()
		<-entered
		bucket, ok := x.ledger.users.Load(1)
		if !ok || bucket.(*ipReferences).mu.TryLock() {
			if ok {
				bucket.(*ipReferences).mu.Unlock()
			}
			close(resume)
			t.Fatal("policy read outside UID critical section")
		}
		x.SetDeviceGateFunc(func(string) (int, bool, func()) { return 1 - before, true, nil })
		ready := make(chan struct{})
		go func() { close(ready); b <- x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.2", true, 0) }()
		<-ready
		close(resume)
		ar, br := <-a, <-b
		if ar == nil || (br != nil) != (before == 1) {
			t.Fatalf("non-serial admission with initial limit %d", before)
		}
		ar()
		if br != nil {
			br()
		}
	}
}

func TestAppliedUsersRejectsInvalidFullReplacement(t *testing.T) {
	x := newRemovalTestXray(t)
	users := []model.UserSpec{{ID: 1, UUID: removalUUID1}}
	if err := x.Start(vlessNode(freeTCPPort(t)), users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	old := x.instance
	for _, proto := range []string{"vless", "vmess"} {
		node := vlessNode(freeTCPPort(t))
		node.Protocol = proto
		if err := x.Reload(node, []model.UserSpec{{ID: 2, UUID: removalUUID2}, {ID: 3, UUID: strings.Repeat("!", 40)}}, kernel.TLSCert{}); err == nil {
			t.Fatalf("accepted invalid %s", proto)
		}
		got := x.AppliedUsers()
		if x.instance != old || !slices.Equal(got, users) {
			t.Fatal("failed rebuild changed registered users")
		}
		got[0].UUID = "overwritten"
		if !slices.Equal(users, x.AppliedUsers()) {
			t.Fatal("AppliedUsers aliases kernel state")
		}
	}
	n, _, err := x.UpdateUsers([]model.UserSpec{{ID: 2, UUID: removalUUID2}, {ID: 3, UUID: strings.Repeat("!", 40)}})
	if n != 1 || err == nil || !slices.Equal(x.AppliedUsers(), []model.UserSpec{{ID: 2, UUID: removalUUID2}}) {
		t.Fatal("partial result lost or revoked user revived")
	}
}

func TestRealityErrorsSuppressCredentials(t *testing.T) {
	var log bytes.Buffer
	nlog.Init(&log, slog.LevelDebug, false)
	defer nlog.Init(nil, slog.LevelInfo, true)
	const sentinel = "never-log-this-sentinel"
	for _, field := range []string{"private_key", "short_id"} {
		x := New(config.KernelConfig{})
		node := vlessNode(freeTCPPort(t))
		node.TLS = 2
		node.TLSSettings = M{"server_name": "cover.test", "private_key": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)), "short_id": "0102"}
		node.TLSSettings[field] = sentinel
		err := x.Start(node, []model.UserSpec{{ID: 1, UUID: removalUUID1}}, kernel.TLSCert{})
		x.Stop()
		if err == nil || strings.Contains(err.Error(), sentinel) || strings.Contains(log.String(), sentinel) {
			t.Fatalf("unsafe error or accepted invalid %s", field)
		}
	}
}

type blockedGeoTransport struct{ started, finished chan struct{} }

func (b blockedGeoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	close(b.started)
	<-req.Context().Done()
	close(b.finished)
	return nil, req.Context().Err()
}
func TestGeoPreparationHonorsServiceAndStop(t *testing.T) {
	for _, mode := range []string{"service", "stop"} {
		t.Run(mode, func(t *testing.T) {
			fake := blockedGeoTransport{make(chan struct{}), make(chan struct{})}
			old := http.DefaultTransport
			http.DefaultTransport = fake
			defer func() { http.DefaultTransport = old }()
			x := New(config.KernelConfig{GeoDataDir: t.TempDir()})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			x.SetLifecycleContext(ctx)
			node := vlessNode(freeTCPPort(t))
			node.Routes = []model.RouteRule{{Match: []string{"geoip:cn"}, Action: "block"}}
			result := make(chan error, 1)
			go func() { result <- x.Reload(node, []model.UserSpec{{ID: 1, UUID: removalUUID1}}, kernel.TLSCert{}) }()
			select {
			case <-fake.started:
			case <-time.After(time.Second):
				t.Fatal("no Geo transfer")
			}
			stopped := make(chan struct{})
			go func() {
				if mode == "service" {
					cancel()
				} else {
					x.Stop()
				}
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("stop blocked behind startup")
			}
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("generation not canceled")
			}
			select {
			case <-fake.finished:
			case <-time.After(time.Second):
				t.Fatal("HTTP request still running")
			}
		})
	}
}

func TestOrdinaryCopyTaskTail(t *testing.T) {
	for _, mode := range []string{"stop", "reload", "remove"} {
		t.Run(mode, func(t *testing.T) {
			users := []model.UserSpec{{ID: 1, UUID: removalUUID1}}
			ld := newTestDispatcher()
			x, mgr := newStatsBackedXray(t, users, ld)
			x.configureDispatcher(ld, nil, users)
			t.Cleanup(x.Stop)
			tail := mustRegisterCounter(t, mgr, counterName(1, "downlink"))
			started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			ld.innerDisp = &testLinkDispatcher{called: func(ctx context.Context) error {
				return task.Run(ctx, func() error {
					close(started)
					<-resume
					tail.Add(37)
					return nil
				})
			}}
			ctx, cancel := context.WithCancel(ledgerContext(t, "192.0.2.1"))
			defer cancel()
			go func() {
				defer close(done)
				_ = ld.DispatchLink(ctx, removalDest, &transport.Link{Reader: nopReader{}, Writer: buf.Discard})
			}()
			<-started
			if mode == "reload" {
				if err := x.Start(vlessNode(freeTCPPort(t)), users, kernel.TLSCert{}); err != nil {
					close(resume)
					t.Fatal(err)
				}
			}
			shutdown := make(chan struct{})
			if mode == "stop" {
				go func() { x.Stop(); close(shutdown) }()
			} else {
				if mode == "remove" {
					x.mu.Lock()
					x.users = nil
					x.mu.Unlock()
					x.updateDispatcherLimits(nil)
				}
				cancel()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				close(resume)
				t.Fatal("dispatch did not finish on cancellation")
			}
			if ld.pending.Load() != 1 {
				close(resume)
				t.Fatal("copy task not separately tracked")
			}
			x.GetUserTraffic(t.Context())
			if mode == "reload" && !isDraining(x, ld) {
				close(resume)
				t.Fatal("premature retirement")
			}
			if mode == "stop" {
				select {
				case <-shutdown:
					close(resume)
					t.Fatal("stop lost in-flight copy")
				default:
				}
			}
			close(resume)
			waitFor(t, "native task", func() bool { return ld.pending.Load() == 0 })
			if mode == "stop" {
				<-shutdown
			}
			if mode == "reload" {
				waitFor(t, "old instance retirement", func() bool { return !isDraining(x, ld) })
			}
			report := tracker.New()
			sample := func() { tr, alive, n, _ := x.GetUserTraffic(t.Context()); report.Process(tr, alive, n) }
			sample()
			sample()
			if got := report.FlushTraffic()[1]; got != [2]int64{0, 37} {
				t.Fatalf("copy tail counted incorrectly: %v", got)
			}
			if mode == "remove" {
				if len(x.statsUsers) != 0 || len(x.cumTraffic) != 0 {
					t.Fatal("retired UID retained")
				}
				x.users = users
				x.statsUsers.add(users)
				x.configureDispatcher(ld, nil, users)
				mustRegisterCounter(t, mgr, counterName(1, "downlink")).Add(100)
				sample()
				if got := report.FlushTraffic()[1]; got != [2]int64{0, 100} {
					t.Fatalf("rapid readmission lost bytes: %v", got)
				}
			}
		})
	}
}

func TestSharedStopHasIndependentBudget(t *testing.T) {
	x, _ := newStatsBackedXray(t, nil, nil)
	x.sharedLedger.Store(true)
	x.sharedRuntime = &sharedRealityRuntime{tasks: 1}
	started := time.Now()
	done := make(chan struct{})
	go func() { x.Stop(); close(done) }()
	select {
	case <-done:
		if time.Since(started) < shutdownCopyBudget {
			t.Fatal("abandoned task before budget expired")
		}
	case <-time.After(7 * time.Second):
		t.Fatal("shutdown consumed the final report budget")
	}
}
