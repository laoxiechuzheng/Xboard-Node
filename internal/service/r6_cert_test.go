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
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/gorilla/websocket"
)

// Simulate a static node upgrading from a release that wrote its certificate
// directly into certs/. The old key must never be adopted without ownership.
func TestManagedContentUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name    string
		success bool
	}{
		{"inline", true}, {"domain", true}, {"legacy-domain", true}, {"missing", false}, {"foreign-domain", false}, {"none", false}, {"plaintext", false}, {"bad-pair", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, spec, users := vmessTestOrigin(t)
			dir := t.TempDir()
			const host = "old.example.test"
			legacy := cert.NewManager(config.CertConfig{CertDir: filepath.Join(dir, "certs"), Domain: host, CertMode: "self"})
			if err := legacy.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer legacy.Stop()
			expected := legacy.TLSCert()
			switch tc.name {
			case "inline", "bad-pair":
				issued := cert.NewManager(config.CertConfig{Domain: host, CertMode: "self"})
				if err := issued.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
				defer issued.Stop()
				expected = issued.TLSCert()
				spec.CertConfig = &config.CertConfig{CertMode: "content", Domain: host, CertContent: string(expected.CertPEM), KeyContent: string(expected.KeyPEM)}
				if tc.name == "bad-pair" {
					spec.CertConfig.KeyContent = string(legacy.TLSCert().KeyPEM)
				}
			case "domain":
				spec.CertConfig = &config.CertConfig{Domain: host}
			case "legacy-domain":
				spec.Domain = host
			case "foreign-domain":
				spec.CertConfig = &config.CertConfig{CertMode: "content", Domain: "other.example.test"}
			case "none":
				spec.CertConfig = &config.CertConfig{CertMode: "none", Domain: host}
			case "plaintext":
				spec.TLS = 0
			}
			var seen atomic.Bool
			base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprint(w, "{}")
				case "/api/v1/server/UniProxy/config":
					seen.Store(true)
					json.NewEncoder(w).Encode(spec.ToPanel())
				case "/api/v1/server/UniProxy/user":
					json.NewEncoder(w).Encode(map[string]any{"users": model.UserSpecsToPanel(users)})
				case "/api/v2/server/report":
					w.WriteHeader(200)
				default:
					http.NotFound(w, r)
				}
			})
			cfg := managedContentConfig(t, dir, base)
			if err := cert.Preflight(cfg.Cert, false); err != nil {
				t.Errorf("managed preflight: %v", err)
			}
			path := filepath.Join(cfg.Cert.PEMDir(), "cert.pem")
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("preflight adopted the unowned pair")
			}
			s := New(cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			done := make(chan struct{})
			started := make(chan struct{})
			var runErr error
			go func() { defer close(done); runErr = s.RunSupervised(ctx, func() { close(started) }) }()
			defer func() {
				cancel()
				select {
				case <-done:
				case <-time.After(4 * time.Second):
					t.Error("shutdown stalled")
				}
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("bootstrap stalled")
			}
			if !seen.Load() {
				t.Fatal("exited before requesting the node configuration")
			}
			addr := fmt.Sprintf("127.0.0.1:%d", spec.ServerPort)
			if !tc.success {
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("did not refuse missing or invalid certificate")
				}
				if runErr == nil || s.appliedState.Config != nil || s.cert.HasCert() || s.vmessOrigin {
					t.Fatal("allowed uncertain or invalid material")
				}
				if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
					conn.Close()
					t.Fatal("listener opened without verified content")
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("unverified legacy material persisted")
				}
				return
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(expected.CertPEM) {
				t.Fatal("invalid fixture")
			}
			dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
			conn, _, err := dialer.Dial("wss://"+addr+"/origin", nil)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if got, err := os.ReadFile(path); err != nil || !slices.Equal(got, expected.CertPEM) {
				t.Fatal("verified material not saved in the node directory")
			}
			if got, err := os.ReadFile(filepath.Join(cfg.Cert.CertDir, "cert.pem")); err != nil || !slices.Equal(got, legacy.TLSCert().CertPEM) {
				t.Fatal("legacy certificate was overwritten")
			}
			if tc.name == "domain" || tc.name == "legacy-domain" {
				cancel()
				select {
				case <-done:
				case <-time.After(4 * time.Second):
					t.Fatal("first generation did not stop")
				}
				restarted := New(managedContentConfig(t, dir, base))
				if err := restarted.cert.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
				defer restarted.cert.Stop()
				defer restarted.stopKernel()
				if !restarted.cert.HasCert() || restarted.cert.AwaitingContent() {
					t.Fatal("migrated certificate not recovered on restart")
				}
				if err := restarted.initialSetup(t.Context()); err != nil {
					t.Fatal(err)
				}
				conn, _, err := dialer.Dial("wss://"+addr+"/origin", nil)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
			}
		})
	}
}

func managedContentConfig(t *testing.T, dir, base string) *config.Config {
	t.Helper()
	path := filepath.Join(dir, "node.yml")
	raw := fmt.Sprintf("panel: {url: %q, token: fixture, node_id: 7, node_type: vmess}\nkernel: {type: singbox, log_level: none}\ncert: {cert_mode: content}\n", base)
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		t.Fatal(err)
	}
	cfg := instances[0].ExpandNodes()[0]
	if cfg.Cert.Domain != "" || cfg.Cert.PEMDir() == cfg.Cert.CertDir {
		t.Fatal("expected scoped directory without local domain")
	}
	return cfg
}

func TestManagedContentWaitsThroughWSAndUserRetries(t *testing.T) {
	_, spec, users := vmessTestOrigin(t)
	dir := t.TempDir()
	const host = "legacy.example.test"
	legacy := cert.NewManager(config.CertConfig{CertDir: filepath.Join(dir, "certs"), Domain: host, CertMode: "self"})
	if err := legacy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer legacy.Stop()
	material := legacy.TLSCert()
	wireUsers := model.UserSpecsToPanel(users)
	missing := spec.ToPanel()
	plain := spec.ToPanel()
	plain.TLS = 0
	invalid := spec.Clone()
	invalid.CertConfig = &config.CertConfig{CertMode: "content", Domain: host, CertContent: "broken", KeyContent: "broken"}
	good := spec.Clone()
	good.CertConfig = &config.CertConfig{CertMode: "content", Domain: host, CertContent: string(material.CertPEM), KeyContent: string(material.KeyPEM)}
	base := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/push"}}`, r.Host)
		case "/push":
			c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(8 * time.Second))
			if c.WriteJSON(map[string]any{"event": "auth.success"}) != nil {
				return
			}
			for _, node := range []any{missing, plain, invalid.ToPanel(), good.ToPanel()} {
				if c.WriteJSON(map[string]any{"event": "sync.config", "data": map[string]any{"node_id": 7, "config": node}}) != nil {
					return
				}
				if c.WriteJSON(map[string]any{"event": "sync.users", "data": map[string]any{"node_id": 7, "users": wireUsers}}) != nil {
					return
				}
			}
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	})
	s := New(managedContentConfig(t, dir, base))
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := s.cert.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer s.cert.Stop()
	if err := s.initialSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if s.wsClient == nil || !s.cert.AwaitingContent() {
		t.Fatal("managed content did not wait for WS material")
	}
	defer s.stopKernel()
	s.startWSClient(ctx)
	defer s.wsCancel()
	addr := fmt.Sprintf("127.0.0.1:%d", spec.ServerPort)
	for i := range 4 {
		for range 2 {
			select {
			case e := <-s.wsEvents:
				s.handleWSEvent(ctx, e)
			case <-ctx.Done():
				t.Fatal("WS stalled")
			}
		}
		if i != 3 {
			if !s.cert.AwaitingContent() || s.cert.HasCert() || s.ensureRunning() || s.kernel.IsRunning() || s.vmessOrigin {
				t.Fatalf("unverified WS batch %d reached the listener", i)
			}
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				t.Fatal("plaintext listener opened")
			}
		}
	}
	if s.cert.AwaitingContent() || !s.kernel.IsRunning() {
		t.Fatal("corrected WS material did not start TLS")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(material.CertPEM)
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, _, err := dialer.Dial("wss://"+addr+"/origin", nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
