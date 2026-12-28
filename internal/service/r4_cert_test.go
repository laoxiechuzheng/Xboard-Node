package service

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/gorilla/websocket"
)

func TestVMessOriginSharedDefaultCertificateDirectory(t *testing.T) {
	testVMessDefaultDir(t, false)
}

func TestVMessOriginAfterLegacySiblingExpiry(t *testing.T) {
	testVMessDefaultDir(t, true)
}

func testVMessDefaultDir(t *testing.T, migrated bool) {
	t.Helper()
	aListener := retryListen(t, "127.0.0.1:0")
	bListener := retryListen(t, "127.0.0.1:0")
	aPort := aListener.Addr().(*net.TCPAddr).Port
	bPort := bListener.Addr().(*net.TCPAddr).Port
	aListener.Close()
	bListener.Close()
	_, a, users := vmessTestOrigin(t)
	a.ServerPort = aPort
	b := a.Clone()
	b.NodeID, b.ServerPort = 8, bPort
	b.CertConfig = &config.CertConfig{CertMode: "self", Domain: "edge.example.test"}
	panelURL := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			fmt.Fprint(w, "{}")
		case "/api/v1/server/UniProxy/config":
			if r.URL.Query().Get("node_id") == "8" {
				json.NewEncoder(w).Encode(b.ToPanel())
			} else {
				json.NewEncoder(w).Encode(a.ToPanel())
			}
		case "/api/v1/server/UniProxy/user":
			json.NewEncoder(w).Encode(map[string]any{"users": model.UserSpecsToPanel(users)})
		default:
			http.NotFound(w, r)
		}
	})
	path := filepath.Join(t.TempDir(), "node.yml")
	const originDomain = "origin.example.test"
	domain := ""
	if migrated {
		domain = originDomain
	}
	base := fmt.Sprintf("kernel: {type: singbox, log_level: none}\ncert: {cert_mode: none, domain: %q}\n", domain)
	panel := fmt.Sprintf("panel: {url: %q, token: fixture}\n", panelURL)
	raw := base + panel + "nodes: [{node_id: 7, node_type: vmess}, {node_id: 8, node_type: vmess}]\n"
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	expand := func() []*config.Config {
		root, err := config.LoadRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		instances, err := root.NormalizeInstances()
		if err != nil {
			t.Fatal(err)
		}
		if err := config.ValidateStartupLayout(instances); err != nil {
			t.Fatal(err)
		}
		return instances[0].ExpandNodes()
	}
	start := func(cfg *config.Config) *Service {
		s := New(cfg)
		if err := s.cert.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.cert.Stop)
		t.Cleanup(s.stopKernel)
		if err := s.initialSetup(t.Context()); err != nil {
			t.Fatal(err)
		}
		return s
	}
	nodes := expand()
	bDir := nodes[1].Cert.PEMDir()
	var legacy *cert.Manager
	if migrated {
		legacy = cert.NewManager(config.CertConfig{CertMode: "self", Domain: b.CertConfig.Domain, CertDir: nodes[1].Cert.CertDir})
		if err := legacy.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(legacy.Stop)
	}
	tlsNode := start(nodes[1])
	material := tlsNode.cert.TLSCert()
	if !material.HasCert() || bDir != tlsNode.cfg.Cert.PEMDir() || !cert.HasLocalPEM(tlsNode.cfg.Cert) {
		t.Fatal("panel reconfigure lost per-node certificate ownership")
	}
	if migrated {
		if string(legacy.TLSCert().CertPEM) != string(material.CertPEM) {
			t.Fatal("migration did not reuse B's certificate")
		}
		// Reissue only the legacy copy with the same identity and key but
		// dates in the past. B's migrated pair remains valid.
		pair, err := tls.X509KeyPair(material.CertPEM, material.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		leaf.NotAfter = time.Now().Add(-time.Minute)
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nodes[1].Cert.CertDir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(material.CertPEM) {
		t.Fatal("invalid local certificate")
	}
	// Re-read the static root after B has persisted its local certificate.
	nodes = expand()
	if nodes[0].Cert.CertDir != nodes[1].Cert.CertDir || nodes[0].Cert.PEMDir() == bDir || nodes[1].Cert.PEMDir() != bDir {
		t.Fatal("default directories lost inheritance or stable ownership")
	}
	origin := start(nodes[0])
	if !origin.vmessOrigin || origin.cert.HasCert() {
		t.Fatal("origin adopted a sibling's certificate")
	}
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: b.CertConfig.Domain, MinVersion: tls.VersionTLS12}}
	for _, addr := range []string{fmt.Sprintf("ws://127.0.0.1:%d/origin", aPort), fmt.Sprintf("wss://127.0.0.1:%d/origin", bPort)} {
		conn, _, err := dialer.Dial(addr, nil)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		conn.Close()
	}
	if migrated {
		return
	}

	// Keep the real TLS listener running while preflighting the new
	// single-node generation with no cert_config from the panel.
	for kind, single := range map[string]string{
		"nodes": base + panel + "nodes: [{node_id: 8, node_type: vmess}]\n",
		"panel": base + fmt.Sprintf("panel: {url: %q, token: fixture, node_id: 8, node_type: vmess}\n", panelURL),
	} {
		t.Run("shrink-"+kind, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(single), 0600); err != nil {
				t.Fatal(err)
			}
			reduced := expand()
			if len(reduced) != 1 || reduced[0].Panel.NodeID != 8 {
				t.Fatal("wrong reduced fixture")
			}
			spec := b.Clone()
			spec.CertConfig = nil
			candidate := New(reduced[0])
			if err := candidate.validateServiceConfig(spec); err == nil || candidate.vmessOrigin || reduced[0].Cert.PEMDir() != bDir {
				t.Fatal("shrink lost node-owned PEM and allowed plaintext")
			}
			conn, _, err := dialer.Dial(fmt.Sprintf("wss://127.0.0.1:%d/origin", bPort), nil)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		})
	}

	// A valid legacy pair in the old shared directory belongs to B's
	// hostname. An incomplete A-specific pair must still block plaintext.
	local := nodes[0].Cert
	for name, data := range map[string][]byte{"cert.pem": material.CertPEM, "key.pem": material.KeyPEM} {
		if err := os.WriteFile(filepath.Join(local.CertDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if !cert.HasLocalPEM(local) || New(nodes[0]).allowVMessOrigin(a) {
		t.Fatal("legacy material was ignored without a local domain")
	}
	nodes[0].Cert.Domain = originDomain
	if !New(nodes[0]).allowVMessOrigin(a) {
		t.Fatal("foreign legacy shared certificate displaced the origin")
	}
	local.Domain = b.CertConfig.Domain
	if !cert.HasLocalPEM(local) {
		t.Fatal("ignored a matching legacy certificate")
	}
	if err := os.MkdirAll(local.PEMDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local.PEMDir(), "key.pem"), []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if New(nodes[0]).allowVMessOrigin(a) {
		t.Fatal("ignored a node-owned partial pair")
	}
}
