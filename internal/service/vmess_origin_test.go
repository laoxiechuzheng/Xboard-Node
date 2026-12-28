package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/gorilla/websocket"
)

func vmessTestOrigin(t *testing.T) (*config.Config, *model.NodeSpec, []model.UserSpec) {
	t.Helper()
	listener := retryListen(t, "127.0.0.1:0")
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	cfg := &config.Config{
		Panel:  config.PanelConfig{NodeID: 7, NodeType: "vmess"},
		Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "none"},
		Cert:   config.CertConfig{CertMode: "none"},
		Node:   config.NodeConfig{TrackInterval: 3600, PushInterval: 3600, PullInterval: 3600, DeviceReportInterval: 3600},
		WS:     config.WSConfig{DiscoveryInterval: 3600},
	}
	spec := &model.NodeSpec{NodeID: 7, Protocol: "vmess", TLS: 1, ListenIP: "127.0.0.1", ServerPort: port, Network: "ws", NetworkSettings: map[string]any{"path": "/origin"}}
	users := []model.UserSpec{{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}}
	return cfg, spec, users
}

// Exercise both panel transports and the actual sing-box listener. WS-mode
// polls return 304 so only the pushed snapshots can start this listener.
func TestVMessExternalTLSOriginBootstrap(t *testing.T) {
	for _, viaWS := range []bool{false, true} {
		t.Run(map[bool]string{false: "REST", true: "WS"}[viaWS], func(t *testing.T) {
			cfg, spec, users := vmessTestOrigin(t)
			node := spec.ToPanel()
			wireUsers := model.UserSpecsToPanel(users)
			cfg.Panel.URL = serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					json.NewEncoder(w).Encode(map[string]any{"websocket": map[string]any{"enabled": viaWS, "ws_url": "ws://" + r.Host + "/push"}})
				case "/push":
					up := websocket.Upgrader{}
					c, err := up.Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer c.Close()
					c.SetReadDeadline(time.Now().Add(12 * time.Second))
					for _, msg := range []map[string]any{
						{"event": "auth.success"},
						{"event": "sync.config", "data": map[string]any{"node_id": 7, "config": node}},
						{"event": "sync.users", "data": map[string]any{"node_id": 7, "users": wireUsers}},
					} {
						if c.WriteJSON(msg) != nil {
							return
						}
					}
					for {
						if _, _, err := c.ReadMessage(); err != nil {
							return
						}
					}
				case "/api/v1/server/UniProxy/config", "/api/v1/server/UniProxy/user":
					if viaWS {
						w.WriteHeader(304)
						return
					}
					if r.URL.Path == "/api/v1/server/UniProxy/config" {
						json.NewEncoder(w).Encode(node)
					} else {
						json.NewEncoder(w).Encode(map[string]any{"users": wireUsers})
					}
				case "/api/v2/server/report":
					w.WriteHeader(200)
				default:
					http.NotFound(w, r)
				}
			})
			s := New(cfg)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			var runErr error
			go func() { defer close(done); runErr = s.Run(ctx) }()
			defer func() {
				cancel()
				select {
				case <-done:
					if runErr != nil {
						t.Errorf("Run: %v", runErr)
					}
				case <-time.After(5 * time.Second):
					t.Error("shutdown stalled")
				}
			}()
			deadline := time.After(6 * time.Second)
			for {
				if running, _ := s.Health(); running {
					break
				}
				select {
				case <-done:
					t.Fatal("exited before starting origin")
				case <-deadline:
					t.Fatal("no VMess origin listener")
				case <-time.After(10 * time.Millisecond):
				}
			}
			dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
			conn, _, err := dialer.Dial(fmt.Sprintf("ws://127.0.0.1:%d/origin", spec.ServerPort), nil)
			if err != nil {
				t.Fatalf("plaintext origin upgrade: %v", err)
			}
			conn.Close()
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("service did not stop")
			}
			if !s.vmessOrigin || s.appliedState.Config == nil || s.appliedState.Config.TLS != 1 || s.cert.HasCert() || !slices.Equal(s.appliedState.Users, users) {
				t.Fatal("origin did not preserve the panel TLS flag and users")
			}
		})
	}
}

func TestVMessLocalTLSNeverDowngradesToOrigin(t *testing.T) {
	cfg, spec, users := vmessTestOrigin(t)
	s := New(cfg)
	withSelfCert(t, s)
	s.wireKernelCallbacks()
	s.lastConfig = spec
	s.updateUserState(users)
	if !s.startKernel(spec, users) {
		t.Fatal("TLS start")
	}
	t.Cleanup(s.stopKernel)
	pem := s.cert.TLSCert().CertPEM
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid certificate")
	}
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "edge.example.test", MinVersion: tls.VersionTLS12}}
	for _, mode := range []string{"downgrade", "", " NONE "} {
		next := spec.Clone()
		next.CertConfig = &config.CertConfig{CertMode: mode, Domain: "edge.example.test"}
		if mode == "downgrade" {
			next.TLS = 0
			next.CertConfig = nil
		}
		s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
		if s.vmessOrigin || (mode != "downgrade" && !s.certRetryPending) || s.appliedState.Config != spec || !slices.Equal(s.cert.TLSCert().CertPEM, pem) {
			t.Fatal("empty candidate displaced local TLS")
		}
		c, _, err := dialer.Dial(fmt.Sprintf("wss://127.0.0.1:%d/origin", spec.ServerPort), nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func TestVMessOriginRequiresAbsenceOfLocalTLS(t *testing.T) {
	cfg, spec, _ := vmessTestOrigin(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Service, *model.NodeSpec)
	}{
		{"explicit none", func(_ *Service, n *model.NodeSpec) { n.CertConfig = &config.CertConfig{CertMode: "none"} }},
		{"explicit empty", func(_ *Service, n *model.NodeSpec) { n.CertConfig = &config.CertConfig{} }},
		{"auto tls", func(_ *Service, n *model.NodeSpec) { n.AutoTLS = true }},
		{"other protocol", func(_ *Service, n *model.NodeSpec) { n.Protocol = "vless" }},
		{"local paths", func(s *Service, _ *model.NodeSpec) { s.cfg.Cert.CertFile = "missing.pem" }},
		{"persisted material", func(s *Service, _ *model.NodeSpec) {
			s.cfg.Cert.CertDir = t.TempDir()
			if err := os.WriteFile(filepath.Join(s.cfg.Cert.CertDir, "cert.pem"), []byte("invalid"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"local inline", func(s *Service, _ *model.NodeSpec) { s.cfg.Cert.KeyContent = "bad" }},
		{"local mode", func(s *Service, _ *model.NodeSpec) { s.cfg.Cert.CertMode = "self" }},
		{"standalone", func(s *Service, _ *model.NodeSpec) { s.cfg.Standalone = &config.StandaloneConfig{Enabled: true} }},
		{"previous local listener", func(s *Service, n *model.NodeSpec) { s.appliedState.Config = n.Clone() }},
		{"previous requested config", func(s *Service, n *model.NodeSpec) { s.lastConfig = n.Clone() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := *cfg
			s := New(&local)
			n := spec.Clone()
			tc.mutate(s, n)
			if err := s.validateServiceConfig(n); err == nil || s.vmessOrigin {
				t.Fatal("unexpected origin fallback")
			}
		})
	}
	s := New(cfg)
	if err := s.validateServiceConfig(spec); err != nil {
		t.Fatal(err)
	}
	s.lastConfig = spec
	candidate := spec.Clone()
	candidate.CertConfig = &config.CertConfig{CertMode: "file", CertFile: "missing.crt", KeyFile: "missing.key"}
	if err := s.validateServiceConfig(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyRemoteOverrides(t.Context(), candidate); err == nil {
		t.Fatal("invalid certificate accepted")
	}
	if err := s.validateServiceConfig(spec.Clone()); err != nil {
		t.Fatalf("same origin retry: %v", err)
	}
}

func TestVMessOriginExplicitNullDoesNotStart(t *testing.T) {
	for _, key := range []string{"cert_config", "CERT_CONFIG"} {
		t.Run(key, func(t *testing.T) {
			cfg, spec, users := vmessTestOrigin(t)
			cfg.Panel.URL = serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprint(w, "{}")
				case "/api/v1/server/UniProxy/config":
					json.NewEncoder(w).Encode(map[string]any{"node_id": 7, "protocol": "vmess", "tls": 1, "listen_ip": "127.0.0.1", "server_port": spec.ServerPort, key: nil})
				case "/api/v1/server/UniProxy/user":
					json.NewEncoder(w).Encode(map[string]any{"users": model.UserSpecsToPanel(users)})
				default:
					http.NotFound(w, r)
				}
			})
			s := New(cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := s.Run(ctx); err == nil || s.vmessOrigin || s.appliedState.Config != nil {
				t.Fatal("explicit null enabled a plaintext listener")
			}
		})
	}
}
