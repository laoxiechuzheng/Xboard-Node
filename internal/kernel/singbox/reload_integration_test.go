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
)

func reloadEcho(t *testing.T, port int, user model.UserSpec, target net.Addr, payload string) net.Conn {
	t.Helper()
	stream := newAnyTLSRemovalClient(t, port, user.UUID).open(t, target)
	if err := anyTLSEcho(stream, payload); err != nil {
		t.Fatalf("%s: %v", payload, err)
	}
	return stream
}

func TestSingBoxReloadNewOutboundRequiresRestart(t *testing.T) {
	for _, source := range []string{"panel", "custom-file"} {
		t.Run(source, func(t *testing.T) {
			cfg := config.KernelConfig{
				Type: "singbox", LogLevel: "none",
				CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}
			// Count bytes at a real SOCKS hop. A successful echo alone could
			// still have taken the original direct route.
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
			if traffic, _, _ := hop.connTracker.GetUserTraffic(); traffic[proxy.ID] != [2]int64{} {
				t.Fatalf("relay already used before restart: %v", traffic)
			}
			// Service.applyChanges calls Start directly on Reload failure.
			if err := instance.Start(&next, users, instance.tls); err != nil {
				t.Fatalf("restart on the same port: %v", err)
			}
			const payload = "new relay route"
			reloadEcho(t, port, kept, target, payload)
			want := [2]int64{int64(len(payload)), int64(len(payload))}
			deadline := time.Now().Add(2 * time.Second)
			for {
				traffic, _, _ := hop.connTracker.GetUserTraffic()
				if traffic[proxy.ID] == want {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("relay traffic = %v, want %v", traffic, want)
				}
				time.Sleep(5 * time.Millisecond)
			}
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
