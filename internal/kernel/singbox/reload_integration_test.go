package singbox

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

func reloadEcho(t *testing.T, port int, user model.UserSpec, target net.Addr, payload string) net.Conn {
	t.Helper()
	stream := newAnyTLSRemovalClient(t, port, user.UUID).open(t, target)
	if err := anyTLSEcho(stream, payload); err != nil {
		t.Fatalf("%s: %v", payload, err)
	}
	return stream
}

func reloadSOCKSHop(t *testing.T, cfg config.KernelConfig) (model.OutboundConfig, func(int)) {
	t.Helper()
	// A successful echo alone could still have taken the direct route.
	hop := New(cfg)
	proxy := model.UserSpec{ID: 71, UUID: "00000000-0000-4000-8000-000000000071"}
	proxyPort := freeTCPPort(t)
	if err := hop.Start(&model.NodeSpec{Protocol: "socks", ServerPort: proxyPort}, []model.UserSpec{proxy}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hop.Stop)
	outbound := model.OutboundConfig{Tag: "relay", Protocol: "socks", Settings: M{
		"server": "127.0.0.1", "server_port": proxyPort, "username": proxy.UUID, "password": proxy.UUID,
	}}
	return outbound, func(size int) {
		t.Helper()
		want := [2]int64{int64(size), int64(size)}
		deadline := time.Now().Add(2 * time.Second)
		for {
			traffic, _, _ := hop.connTracker.GetUserTraffic()
			if traffic[proxy.ID] == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("relay traffic = %v, want %v", traffic, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestSingBoxReloadNewOutboundRequiresRestart(t *testing.T) {
	for _, source := range []string{"panel", "custom-file"} {
		t.Run(source, func(t *testing.T) {
			cfg := config.KernelConfig{
				Type: "singbox", LogLevel: "none",
				CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}
			outbound, checkHop := reloadSOCKSHop(t, cfg)
			rules := []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": outbound.Tag}}
			if source == "custom-file" {
				cfg.CustomConfig = filepath.Join(t.TempDir(), "sing-box.json")
				if err := os.WriteFile(cfg.CustomConfig, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			instance := New(cfg)
			port, target := freeTCPPort(t), newAnyTLSEchoServer(t)
			kept := model.UserSpec{ID: 72, UUID: "00000000-0000-4000-8000-000000000072"}
			removed := model.UserSpec{ID: 73, UUID: "00000000-0000-4000-8000-000000000073"}
			startAnyTLSRemovalKernel(t, instance, port, []model.UserSpec{kept, removed})
			t.Cleanup(instance.Stop)
			idle := idleAnyTLSParent(t, instance, port, removed.UUID, target)
			old, inbound := instance.nodeConfig, anyTLSInbound(t, instance)
			next := *old
			if source == "panel" {
				next.CustomOutbounds = []model.OutboundConfig{outbound}
				next.CustomRoutes = rules
			} else {
				raw, err := json.Marshal(M{"outbounds": []M{outboundConfigToSingbox(outbound)}, "route": M{"rules": rules}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.CustomConfig, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			users := []model.UserSpec{kept}
			err := instance.Reload(&next, users, instance.tls)
			if err == nil || !(strings.Contains(err.Error(), "restart") || strings.Contains(err.Error(), "rebuild")) {
				t.Fatalf("outbound change must require a restart, got %v", err)
			}
			if instance.nodeConfig != old || anyTLSInbound(t, instance) != inbound {
				t.Fatal("reload committed the new configuration before the restart")
			}
			waitPeerClosed(t, "removed user before restart", idle)
			reloadEcho(t, port, kept, target, "old direct route").Close()
			checkHop(0)
			// Service.applyChanges calls Start directly on Reload failure.
			if err := instance.Start(&next, users, instance.tls); err != nil {
				t.Fatalf("restart on the same port: %v", err)
			}
			const payload = "new relay route"
			reloadEcho(t, port, kept, target, payload)
			checkHop(len(payload))
		})
	}
}

func TestSingBoxReloadInvalidRuleRetainsRouteAndRevokesUser(t *testing.T) {
	instance, port, kept := startAnyTLSTestUser(t)
	reset := model.UserSpec{ID: 82, UUID: "00000000-0000-4000-8000-000000000082"}
	if n, err := instance.AddUsers([]model.UserSpec{reset}); err != nil || n != 1 {
		t.Fatalf("AddUsers = (%d, %v)", n, err)
	}
	target := newAnyTLSEchoServer(t)
	idle := idleAnyTLSParent(t, instance, port, reset.UUID, target)
	active := reloadEcho(t, port, reset, target, "before credential reset")
	stream := reloadEcho(t, port, kept, target, "before")
	old, inbound := instance.nodeConfig, anyTLSInbound(t, instance)
	next := *old
	next.CustomRoutes = []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "missing-relay"}}
	renewed := model.UserSpec{ID: reset.ID, UUID: "00000000-0000-4000-8000-000000000083"}
	users := []model.UserSpec{kept, renewed}
	start := time.Now()
	err := instance.Reload(&next, users, instance.tls)
	if err == nil || !strings.Contains(err.Error(), "update rules") || !strings.Contains(err.Error(), "missing-relay") {
		t.Fatalf("missing outbound must fail rule update, got %v", err)
	}
	waitPeerClosed(t, "old credential on failed reload", idle)
	if err := anyTLSCut(active); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("revocation took %v after a failed rule update", elapsed)
	}
	// The service also attempts a full restart. The same invalid rule
	// must fail there without destroying the running listener or old route.
	if err := instance.Start(&next, users, instance.tls); err == nil || !strings.Contains(err.Error(), "missing-relay") {
		t.Fatalf("full start accepted a missing outbound or failed for another reason: %v", err)
	}
	if instance.nodeConfig != old || anyTLSInbound(t, instance) != inbound {
		t.Fatal("failed reload changed the active configuration or listener")
	}
	if err := anyTLSEcho(stream, "kept stream"); err != nil {
		t.Fatal(err)
	}
	reloadEcho(t, port, kept, target, "new stream on old route").Close()

	// A stale credential must be rejected even before a substream reaches
	// the tracker. A valid password would keep waiting for eight padding bytes.
	rejectLateAnyTLS(t, acceptedAnyTLS(t, port), reset.UUID)

	next.CustomRoutes[0]["outbound"] = "direct"
	if err := instance.Reload(&next, users, instance.tls); err != nil {
		t.Fatalf("retry with valid rule: %v", err)
	}
	if instance.nodeConfig != &next {
		t.Fatal("valid retry did not commit its configuration")
	}
	reloadEcho(t, port, renewed, target, "renewed after retry")
}

// Fail after releasing the old TCP listener, rather than during box.New.
// The fallback must rebuild the old listener using the reduced user set.
func TestSingBoxReloadRestartRestoresListenerOnBindError(t *testing.T) {
	instance, port, kept := startAnyTLSTestUser(t)
	removed := model.UserSpec{ID: 48, UUID: "00000000-0000-4000-8000-000000000048"}
	if _, err := instance.AddUsers([]model.UserSpec{removed}); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", net.JoinHostPort("::", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	old, inbound := instance.nodeConfig, anyTLSInbound(t, instance)
	next := &model.NodeSpec{Protocol: "mieru", ServerPort: port, Transport: "UDP", NodeID: old.NodeID,
		CustomOutbounds: []model.OutboundConfig{{Protocol: "direct", Tag: "new-direct"}}}
	users := []model.UserSpec{kept}
	if err := instance.Reload(next, users, instance.tls); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("expected restart, got %v", err)
	}
	if err := instance.Start(next, users, instance.tls); err == nil || !strings.Contains(err.Error(), "bind") {
		t.Fatalf("expected UDP bind error, got %v", err)
	}
	if instance.nodeConfig != old || anyTLSInbound(t, instance) == inbound {
		t.Fatal("old listener was not rebuilt after the bind error")
	}
	rejectLateAnyTLS(t, acceptedAnyTLS(t, port), removed.UUID)
	reloadEcho(t, port, kept, newAnyTLSEchoServer(t), "restored")
}

func occupiedReloadPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().(*net.TCPAddr).Port
}

func checkReloadRetainedUser(t *testing.T, instance *SingBox, kept model.UserSpec) {
	t.Helper()
	if len(instance.users) != 1 || instance.users[0] != kept {
		t.Fatalf("unexpected retained users: %v", instance.users)
	}
	tracker := instance.connTracker
	tracker.usersMu.RLock()
	defer tracker.usersMu.RUnlock()
	if len(tracker.uuidMap) != 1 || tracker.idUUID[kept.ID] != kept.UUID {
		t.Fatalf("unexpected tracker credentials: %v", tracker.idUUID)
	}
}

func TestSingBoxReloadBrokenInbound(t *testing.T) {
	for _, failure := range []string{"occupied-port", "invalid-padding", "same-port-udp"} {
		t.Run(failure, func(t *testing.T) {
			audit := &hysteria2AuditCapture{}
			instance := New(config.KernelConfig{
				Type: "singbox", LogLevel: "none", AuditSink: audit,
				CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			})
			kept := model.UserSpec{ID: 21, UUID: "00000000-0000-4000-8000-000000000021"}
			removed := model.UserSpec{ID: 22, UUID: "00000000-0000-4000-8000-000000000022"}
			added := model.UserSpec{ID: 23, UUID: "00000000-0000-4000-8000-000000000023"}
			port, target := freeTCPPort(t), newAnyTLSEchoServer(t)
			startAnyTLSRemovalKernel(t, instance, port, []model.UserSpec{kept, removed})
			t.Cleanup(instance.Stop)
			idle := idleAnyTLSParent(t, instance, port, removed.UUID, target)
			live := reloadEcho(t, port, kept, target, "before")
			old, cert := instance.nodeConfig, instance.tls
			next := *old
			cause := "bind"
			switch failure {
			case "occupied-port":
				next.ServerPort = occupiedReloadPort(t)
			case "invalid-padding":
				next.PaddingScheme = "stop=invalid\n0=30-30"
				cause = "padding"
			case "same-port-udp":
				udp, err := net.ListenPacket("udp", net.JoinHostPort("::", strconv.Itoa(port)))
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				// Force a bind failure after the candidate has passed validation.
				// A leaked route, audit identity or protocol would be observable.
				next.Protocol, next.Transport, next.NodeID = "mieru", "UDP", old.NodeID+1
				next.CustomRoutes = []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "block"}}
			}
			users := []model.UserSpec{kept, added}
			for _, stage := range []string{"reload", "fallback"} {
				if stage == "reload" {
					if err := instance.Reload(&next, users, cert); err == nil {
						t.Fatal("invalid reload succeeded")
					}
					waitPeerClosed(t, "revoked on failed reload", idle)
				} else if err := instance.Start(&next, users, cert); err == nil || !strings.Contains(strings.ToLower(err.Error()), cause) {
					t.Fatalf("expected %s failure, got %v", cause, err)
				}
				if !instance.IsRunning() || instance.nodeConfig.ServerPort != port || instance.nodeConfig.NodeID != old.NodeID {
					t.Fatalf("%s did not preserve the old node", stage)
				}
				checkReloadRetainedUser(t, instance, kept)
				if failure != "same-port-udp" {
					if err := anyTLSEcho(live, stage); err != nil {
						t.Fatalf("%s interrupted retained stream: %v", stage, err)
					}
				}
				before := len(audit.snapshot())
				reloadEcho(t, port, kept, target, stage).Close()
				rejectLateAnyTLS(t, acceptedAnyTLS(t, port), removed.UUID)
				rejectLateAnyTLS(t, acceptedAnyTLS(t, port), added.UUID)
				events := audit.snapshot()[before:]
				if len(events) != 1 || events[0].UserID != kept.ID || events[0].NodeID != old.NodeID || events[0].Protocol != old.Protocol {
					t.Fatalf("%s changed audit state: %+v", stage, events)
				}
			}
		})
	}
}

func writeReloadCache(t *testing.T, configPath, dbPath string, extra M) {
	t.Helper()
	cache := M{"enabled": true}
	if dbPath != "" {
		cache["path"] = dbPath
	}
	extra["experimental"] = M{"cache_file": cache}
	data, err := json.Marshal(extra)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func checkReloadCache(t *testing.T, instance *SingBox, path string, original os.FileInfo) os.FileInfo {
	t.Helper()
	cache := service.FromContext[adapter.CacheFile](instance.ctx)
	if cache == nil {
		t.Fatal("cache was disabled")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	value := "before"
	if original != nil {
		if !os.SameFile(original, info) || cache.LoadSelected("handoff") != value {
			t.Fatal("cache file or its persisted marker was lost")
		}
		value = "after"
	}
	if err := cache.StoreSelected("handoff", value); err != nil {
		t.Fatal(err)
	}
	if got := cache.LoadSelected("handoff"); got != value {
		t.Fatalf("cache marker = %q, want %q", got, value)
	}
	return info
}

func TestSingBoxReloadSharedCache(t *testing.T) {
	for _, action := range []string{"switch", "rollback"} {
		t.Run(action, func(t *testing.T) {
			cfg := config.KernelConfig{
				Type: "singbox", LogLevel: "none",
				CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}
			outbound, checkHop := reloadSOCKSHop(t, cfg)
			dir := t.TempDir()
			db := filepath.Join(dir, "cache.db")
			cfg.CustomConfig = filepath.Join(dir, "sing-box.json")
			initial := M{}
			rules := []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": outbound.Tag}}
			if action == "rollback" {
				// The file changes in place. Reloading it on rollback instead of
				// restoring the original snapshot would silently bypass the hop.
				initial["outbounds"] = []M{outboundConfigToSingbox(outbound)}
				initial["route"] = M{"rules": rules}
			}
			writeReloadCache(t, cfg.CustomConfig, db, initial)
			instance := New(cfg)
			kept := model.UserSpec{ID: 91, UUID: "00000000-0000-4000-8000-000000000091"}
			removed := model.UserSpec{ID: 92, UUID: "00000000-0000-4000-8000-000000000092"}
			added := model.UserSpec{ID: 93, UUID: "00000000-0000-4000-8000-000000000093"}
			port, target := freeTCPPort(t), newAnyTLSEchoServer(t)
			initialUsers, users := []model.UserSpec{kept}, []model.UserSpec{kept}
			if action == "rollback" {
				initialUsers = append(initialUsers, removed)
				users = append(users, added)
			}
			startAnyTLSRemovalKernel(t, instance, port, initialUsers)
			t.Cleanup(instance.Stop)
			file := checkReloadCache(t, instance, db, nil)
			oldCtx, cert := instance.ctx, instance.tls
			next := *instance.nodeConfig
			reloadEcho(t, port, kept, target, "before").Close()
			total := 0
			if action == "rollback" {
				total = len("before")
				writeReloadCache(t, cfg.CustomConfig, db, M{})
				next.ServerPort = occupiedReloadPort(t)
				next.CustomOutbounds = []model.OutboundConfig{{Protocol: "direct", Tag: "new-direct"}}
			} else {
				next.CustomOutbounds = []model.OutboundConfig{outbound}
				next.CustomRoutes = rules
			}
			checkHop(total)
			if err := instance.Reload(&next, users, cert); err == nil || !strings.Contains(err.Error(), "restart") {
				t.Fatalf("static change should require restart, got %v", err)
			}
			err := instance.Start(&next, users, cert)
			if action == "rollback" {
				if err == nil || !strings.Contains(err.Error(), "bind") {
					t.Fatalf("expected listener bind failure after cache handoff, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if oldCtx.Err() == nil || !instance.IsRunning() || instance.nodeConfig.ServerPort != port {
				t.Fatal("old cache owner not retired or active box unavailable")
			}
			checkReloadCache(t, instance, db, file)
			reloadEcho(t, port, kept, target, "after").Close()
			total += len("after")
			if action == "rollback" {
				checkReloadRetainedUser(t, instance, kept)
				rejectLateAnyTLS(t, acceptedAnyTLS(t, port), removed.UUID)
				rejectLateAnyTLS(t, acceptedAnyTLS(t, port), added.UUID)
			}
			checkHop(total)
		})
	}
}

func TestSingBoxReloadReclaimsDrainingCache(t *testing.T) {
	// A uses the implicit relative cache.db. B must not interrupt A. A
	// third box requests A's file again, this time by absolute path.
	dir := t.TempDir()
	t.Chdir(dir)
	cfg := config.KernelConfig{
		Type: "singbox", LogLevel: "none", CustomConfig: filepath.Join(dir, "sing-box.json"),
		CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	}
	writeReloadCache(t, cfg.CustomConfig, "", M{})
	instance := New(cfg)
	user := model.UserSpec{ID: 94, UUID: "00000000-0000-4000-8000-000000000094"}
	users := []model.UserSpec{user}
	port, target := freeTCPPort(t), newAnyTLSEchoServer(t)
	startAnyTLSRemovalKernel(t, instance, port, users)
	t.Cleanup(instance.Stop)
	db := filepath.Join(dir, "cache.db")
	file := checkReloadCache(t, instance, db, nil)
	originalCtx, tracker := instance.ctx, instance.connTracker
	stream := reloadEcho(t, port, user, target, "original")
	cert := instance.tls
	restart := func(cachePath string) int {
		t.Helper()
		writeReloadCache(t, cfg.CustomConfig, cachePath, M{})
		next := *instance.nodeConfig
		next.ServerPort = freeTCPPort(t)
		if err := instance.Start(&next, users, cert); err != nil {
			t.Fatal(err)
		}
		return next.ServerPort
	}
	started := time.Now()
	secondPort := restart(filepath.Join(dir, "other.db"))
	if !drainingTrackers(instance)[tracker] {
		t.Fatal("old generation did not enter drain")
	}
	if err := anyTLSEcho(stream, "different cache"); err != nil {
		t.Fatal(err)
	}
	second := reloadEcho(t, secondPort, user, target, "second")
	thirdPort := restart(db)
	if elapsed := time.Since(started); elapsed >= drainTimeout || originalCtx.Err() == nil {
		t.Fatalf("did not release the conflicting draining cache promptly: elapsed=%v original=%v", elapsed, originalCtx.Err())
	}
	if err := anyTLSEcho(second, "unrelated drain"); err != nil {
		t.Fatalf("unrelated draining instance was interrupted: %v", err)
	}
	checkReloadCache(t, instance, db, file)
	reloadEcho(t, thirdPort, user, target, "third")
	second.Close()
	waitClosed(t, "old boxes", func() bool { return len(drainingTrackers(instance)) == 0 })
}

func TestSingBoxReloadRulesOnlyKeepsListener(t *testing.T) {
	cfg := config.KernelConfig{
		Type: "singbox", LogLevel: "none",
		CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	}
	outbound, checkHop := reloadSOCKSHop(t, cfg)
	port, target := freeTCPPort(t), newAnyTLSEchoServer(t)
	user := model.UserSpec{ID: 95, UUID: "00000000-0000-4000-8000-000000000095"}
	users := []model.UserSpec{user}
	cfg.CustomOutbound = []M{outboundConfigToSingbox(outbound)}
	instance := New(cfg)
	startAnyTLSRemovalKernel(t, instance, port, users)
	t.Cleanup(instance.Stop)
	before, old := anyTLSInbound(t, instance), instance.nodeConfig
	live := reloadEcho(t, port, user, target, "before")
	next := *old
	next.CustomRoutes = []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "missing"}}
	if err := instance.Reload(&next, users, instance.tls); err == nil || !strings.Contains(err.Error(), "update rules") {
		t.Fatalf("bad rule accepted: %v", err)
	}
	if instance.nodeConfig != old || anyTLSInbound(t, instance) != before {
		t.Fatal("bad rule changed the listener or configuration")
	}
	reloadEcho(t, port, user, target, "still direct").Close()
	checkHop(0)
	next.CustomRoutes[0]["outbound"] = outbound.Tag
	if err := instance.Reload(&next, users, instance.tls); err != nil {
		t.Fatal(err)
	}
	if anyTLSInbound(t, instance) != before {
		t.Fatal("rule-only update replaced the listener")
	}
	if err := anyTLSEcho(live, "prior stream"); err != nil {
		t.Fatal(err)
	}
	reloadEcho(t, port, user, target, "relayed").Close()
	checkHop(len("relayed"))
}

// Another process may acquire the old port while the candidate is starting.
// If the recovery bind also fails, the service must be able to restart us.
func TestSingBoxReloadFailedRestorationStopsBox(t *testing.T) {
	instance, port, user := startAnyTLSTestUser(t)
	ctx, node, cert := instance.ctx, instance.nodeConfig, instance.tls
	if err := instance.box.Inbound().Remove(anyTLSInbound(t, instance).Tag()); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("::", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	instance.mu.Lock()
	err = instance.restoreListenerLocked()
	instance.mu.Unlock()
	if err == nil || instance.IsRunning() || ctx.Err() == nil {
		t.Fatalf("failed restoration left box alive: err=%v running=%v context=%v", err, instance.IsRunning(), ctx.Err())
	}
	listener.Close()
	if err := instance.Start(node, []model.UserSpec{user}, cert); err != nil {
		t.Fatal(err)
	}
	reloadEcho(t, port, user, newAnyTLSEchoServer(t), "restarted")
}
