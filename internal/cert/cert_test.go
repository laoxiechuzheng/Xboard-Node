package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cedar2025/xboard-node/internal/config"
)

// generateSelfSignedPair returns a fresh self-signed certificate and matching
// private key in PEM form, suitable for storing as a libdns/certmagic site
// resource in tests.
func generateSelfSignedPair(t *testing.T, domain string) (certPEM, keyPEM []byte) {
	t.Helper()
	return generatePairUntil(t, domain, time.Now().Add(24*time.Hour))
}

func generatePairUntil(t *testing.T, domain string, expiry time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expiry,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return
}

// TestLoadPEMFromStorage_RestartScenario simulates the warm-restart bug fix:
// certmagic.ObtainCertSync returns nil without firing cert_obtained when a
// valid cert already exists in storage. The manager must still populate its
// in-memory PEM cache by reading storage explicitly.
func TestLoadPEMFromStorage_RestartScenario(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"

	certPEM, keyPEM := generateSelfSignedPair(t, domain)

	ctx := context.Background()
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certPEM); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyPEM); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if m.HasCert() {
		t.Fatal("manager should start with no cert in memory")
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("loadPEMFromStorage: %v", err)
	}
	if !m.HasCert() {
		t.Fatal("expected HasCert() == true after explicit load")
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certPEM) {
		t.Errorf("certPEM mismatch")
	}
	if string(got.KeyPEM) != string(keyPEM) {
		t.Errorf("keyPEM mismatch")
	}
}

// TestLoadPEMFromStorage_RenewalRefresh confirms that calling load a second
// time with newer bytes on disk swaps the in-memory cache atomically — this
// is the renewal hot-reload path triggered from the cert_obtained event.
func TestLoadPEMFromStorage_RenewalRefresh(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certV1, keyV1 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV1); err != nil {
		t.Fatalf("seed v1 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV1); err != nil {
		t.Fatalf("seed v1 key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	certV2, keyV2 := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certV2); err != nil {
		t.Fatalf("seed v2 cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyV2); err != nil {
		t.Fatalf("seed v2 key: %v", err)
	}

	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		t.Fatalf("refresh load: %v", err)
	}
	got := m.TLSCert()
	if string(got.CertPEM) != string(certV2) {
		t.Error("expected v2 cert after refresh")
	}
	if string(got.KeyPEM) != string(keyV2) {
		t.Error("expected v2 key after refresh")
	}
}

// TestLoadPEMFromStorage_MissingFiles ensures we surface a clear error when
// storage doesn't have the expected keys (defensive — should not happen in
// practice because ObtainCertSync guarantees presence on success).
func TestLoadPEMFromStorage_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(context.Background(), storage, "test-issuer", "example.test")
	if err == nil {
		t.Fatal("expected error when storage is empty")
	}
}

// TestLoadPEMFromStorage_RejectsMismatchedPair guards against silently loading
// a cert and key that do not pair (e.g. partial write or external tampering).
func TestLoadPEMFromStorage_RejectsMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	storage := &certmagic.FileStorage{Path: dir}
	const domain = "example.test"
	const issuerKey = "test-issuer"
	ctx := context.Background()

	certA, _ := generateSelfSignedPair(t, domain)
	_, keyB := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain), certA); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain), keyB); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	m := NewManager(config.CertConfig{})
	err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain)
	if err == nil {
		t.Fatal("expected error for mismatched cert/key pair")
	}
	if m.HasCert() {
		t.Error("manager should not store invalid pair")
	}
	_ = filepath.Join(dir, "stub")
}

// TestACMEFingerprint covers the config-equality logic that decides whether
// Reconfigure must tear down a running certmagic instance.
func TestACMEFingerprint(t *testing.T) {
	base := config.CertConfig{
		CertMode:    "dns",
		Domain:      "a.example.com",
		Email:       "ops@example.com",
		DNSProvider: "cloudflare",
		DNSEnv:      map[string]string{"CLOUDFLARE_API_TOKEN": "tok"},
	}

	cases := []struct {
		name    string
		mutate  func(*config.CertConfig)
		differs bool
	}{
		{"same", func(*config.CertConfig) {}, false},
		{"domain", func(c *config.CertConfig) { c.Domain = "b.example.com" }, true},
		{"mode", func(c *config.CertConfig) { c.CertMode = "http" }, true},
		{"email", func(c *config.CertConfig) { c.Email = "other@example.com" }, true},
		{"provider", func(c *config.CertConfig) { c.DNSProvider = "alidns" }, true},
		{"env_value", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"CLOUDFLARE_API_TOKEN": "other"} }, true},
		{"env_key_only", func(c *config.CertConfig) { c.DNSEnv = map[string]string{"OTHER": "tok"} }, true},
	}

	baseFp := acmeFingerprint(base)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			if tc.mutate != nil {
				// deep-copy DNSEnv before mutation to avoid sharing
				cfg.DNSEnv = map[string]string{}
				for k, v := range base.DNSEnv {
					cfg.DNSEnv[k] = v
				}
				tc.mutate(&cfg)
			}
			got := acmeFingerprint(cfg)
			if (got != baseFp) != tc.differs {
				t.Errorf("differs=%v but got==base=%v", tc.differs, got == baseFp)
			}
		})
	}
}

// TestACMEFingerprintEnvOrderStable ensures map iteration order does not
// affect the fingerprint (must be sorted internally).
func TestACMEFingerprintEnvOrderStable(t *testing.T) {
	a := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"A": "1", "B": "2", "C": "3"},
	}
	b := config.CertConfig{
		CertMode: "dns", Domain: "x", DNSProvider: "p",
		DNSEnv: map[string]string{"C": "3", "A": "1", "B": "2"},
	}
	if acmeFingerprint(a) != acmeFingerprint(b) {
		t.Fatal("fingerprint not order-independent")
	}
}

func TestPersistedPEMDomainAndExpiry(t *testing.T) {
	cfg := config.CertConfig{CertMode: "self", CertDir: t.TempDir(), Domain: "a.example.test"}
	original := NewManager(cfg)
	if err := original.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	restart := NewManager(cfg)
	if !restart.loadPersistedPEM() || !pemEqual(original.TLSCert(), restart.TLSCert()) {
		t.Fatal("valid matching certificate did not survive restart")
	}
	cfg.Domain = "b.example.test"
	other := NewManager(cfg)
	if other.loadPersistedPEM() || other.HasCert() {
		t.Fatal("accepted certificate for another domain")
	}
	if err := other.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	pair := other.TLSCert()
	if err := validatePersistedPair(pair.CertPEM, pair.KeyPEM, cfg.Domain); err != nil {
		t.Fatalf("regenerated pair: %v", err)
	}
	cert, key := generatePairUntil(t, cfg.Domain, time.Now().Add(-time.Minute))
	other.persistPEM(cert, key)
	if NewManager(cfg).loadPersistedPEM() {
		t.Fatal("accepted expired certificate")
	}
}

func TestSharedDirectoryPairAndTempCleanup(t *testing.T) {
	dir := t.TempDir()
	// Leave a pre-existing file at the legacy temporary path: writes must
	// neither truncate nor rename it.
	sentinel := filepath.Join(dir, "cert.pem.tmp")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.CertConfig{CertDir: dir, Domain: "a.example.test"}
	var wg sync.WaitGroup
	for range 8 {
		cert, key := generateSelfSignedPair(t, cfg.Domain)
		wg.Go(func() {
			NewManager(cfg).persistPEM(cert, key)
		})
	}
	wg.Wait()
	if !NewManager(cfg).loadPersistedPEM() {
		t.Fatal("concurrent writers left an invalid pair")
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("legacy temp path changed: %v, %v", data, err)
	}
	if err := atomicWriteFile(dir, []byte("ignored"), 0600); err == nil {
		t.Fatal("cannot replace directory")
	}
	for _, base := range []string{dir, filepath.Dir(dir)} {
		if files, err := filepath.Glob(filepath.Join(base, ".cert-*.tmp")); err != nil || len(files) != 0 {
			t.Fatalf("temporary files left behind: %v, %v", files, err)
		}
	}
}

func TestLegacyPEMOwnership(t *testing.T) {
	const domain = "a.example.test"
	for _, tc := range []struct {
		name, cn string
		san      []string
		want     bool
	}{
		{"unattributed", "", nil, true},
		{"own CN", domain, nil, true},
		{"wildcard CN", "*.example.test", nil, true},
		{"foreign CN", "b.example.test", nil, false},
		{"mixed names", domain, []string{"b.example.test"}, true},
		{"own SAN", "", []string{domain}, true},
		{"foreign SAN", "", []string{"b.example.test"}, false},
	} {
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: tc.cn}, DNSNames: tc.san}
		if legacyMayBelongTo(leaf, domain) != tc.want {
			t.Errorf("%s: wrong legacy ownership", tc.name)
		}
	}
}

func TestLegacyDefaultPEMMigratesOnlyToMatchingNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	const raw = "panel: {url: https://panel.example.test, token: fixture}\nnodes: [{node_id: 1}, {node_id: 2}]\n"
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := root.Cert
	legacy.Domain, legacy.CertMode = "legacy.example.test", "self"
	previous := NewManager(legacy)
	if err := previous.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(previous.Stop)
	nodes := root.ExpandNodes()
	wrong := nodes[0].Cert
	wrong.CertMode, wrong.Domain = "content", "other.example.test"
	if NewManager(wrong).Start(t.Context()) == nil || HasLocalPEM(wrong) {
		t.Fatal("shared restart material adopted for a different domain")
	}
	right := nodes[1].Cert
	right.CertMode, right.Domain = "content", legacy.Domain
	if err := Preflight(right, true); err != nil || hasPEMFiles(right.PEMDir()) {
		t.Fatalf("preflight failed or wrote a migrated copy: %v", err)
	}
	current := NewManager(right)
	if err := current.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(current.Stop)
	if !pemEqual(previous.TLSCert(), current.TLSCert()) || !hasPEMFiles(right.PEMDir()) || hasPEMFiles(wrong.PEMDir()) {
		t.Fatal("unexpected migration or change in material")
	}
	expiredCert, expiredKey := generatePairUntil(t, legacy.Domain, time.Now().Add(-time.Minute))
	previous.persistPEM(expiredCert, expiredKey)
	if HasLocalPEM(wrong) {
		t.Fatal("expiry changed ownership of foreign material")
	}
	own := wrong
	own.Domain = legacy.Domain
	if !HasLocalPEM(own) || NewManager(own).loadPersistedPEM() {
		t.Fatal("expired local material must prevent downgrade without being loaded")
	}
	own.Domain = ""
	if !HasLocalPEM(own) {
		t.Fatal("unknown legacy ownership allowed downgrade")
	}
	if err := os.WriteFile(filepath.Join(legacy.CertDir, "key.pem"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if !HasLocalPEM(wrong) || !NewManager(right).loadPersistedPEM() {
		t.Fatal("ignored damaged legacy material or lost isolated pair")
	}
}

func TestReconfigurePreservesWorkingPairUntilCommit(t *testing.T) {
	cfg := config.CertConfig{CertMode: "self", CertDir: t.TempDir(), Domain: "a.example.test"}
	m := NewManager(cfg)
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := m.TLSCert()
	gen := m.acmeGen
	for _, bad := range []config.CertConfig{
		{CertMode: "file", CertFile: filepath.Join(cfg.CertDir, "missing")},
		{CertMode: "content", CertContent: "partial"},
		{CertMode: "content", CertContent: "wrong", KeyContent: "wrong"},
		{CertMode: "dns", Domain: "b.example.test"},
	} {
		changed, err := m.Reconfigure(t.Context(), bad)
		if err == nil || changed || !pemEqual(before, m.TLSCert()) || m.cfg.Domain != cfg.Domain || m.cfg.CertMode != cfg.CertMode || m.acmeGen != gen {
			t.Fatalf("bad candidate %q leaked: changed=%v err=%v", bad.CertMode, changed, err)
		}
	}
	if changed, err := m.Reconfigure(t.Context(), config.CertConfig{CertMode: "none"}); err != nil || !changed || m.HasCert() || m.mat.Load() != nil || m.cfg.CertDir != cfg.CertDir {
		t.Fatalf("disable TLS: changed=%v err=%v", changed, err)
	}
	if changed, err := m.Reconfigure(t.Context(), config.CertConfig{CertMode: "none"}); err != nil || changed {
		t.Fatalf("repeated disable: changed=%v err=%v", changed, err)
	}
}

func TestACMERollbackRenewalAndStop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const domain = "a.example.test"
	cfg := config.CertConfig{CertMode: "http", Domain: domain, CertDir: t.TempDir()}
	cache := certmagic.NewCache(certmagic.CacheOptions{GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return nil, nil }})
	m := NewManager(cfg)
	m.acmeGen = 4
	m.acmeRuntime = acmeRuntime{acmeCancel: cancel, acmeCache: cache, acmeFingerprint: acmeFingerprint(cfg)}
	defer m.Stop()
	storage := &certmagic.FileStorage{Path: cfg.CertDir}
	issuer := (&certmagic.ACMEIssuer{CA: certmagic.LetsEncryptProductionCA}).IssuerKey()
	cert, key := generateSelfSignedPair(t, domain)
	if err := storage.Store(ctx, certmagic.StorageKeys.SiteCert(issuer, domain), cert); err != nil {
		t.Fatal(err)
	}
	if err := storage.Store(ctx, certmagic.StorageKeys.SitePrivateKey(issuer, domain), key); err != nil {
		t.Fatal(err)
	}
	m.refreshACME(ctx, storage, issuer, domain, 3)
	if m.HasCert() || m.CertRenewed() {
		t.Fatal("superseded generation replaced PEM")
	}
	m.refreshACME(ctx, storage, issuer, domain, 4)
	if !m.HasCert() || !m.CertRenewed() || m.CertRenewed() {
		t.Fatal("current generation failed to signal renewal exactly once")
	}
	before := m.TLSCert()
	// Seed every resource to force a purely local ObtainCertSync cache hit,
	// then fail during candidate pair validation after cache construction.
	broken := cfg
	broken.Domain = "broken.example.test"
	for _, path := range []string{
		certmagic.StorageKeys.SiteCert(issuer, broken.Domain),
		certmagic.StorageKeys.SitePrivateKey(issuer, broken.Domain),
		certmagic.StorageKeys.SiteMeta(issuer, broken.Domain),
	} {
		if err := storage.Store(ctx, path, []byte("invalid")); err != nil {
			t.Fatal(err)
		}
	}
	failedCtx, abort := context.WithCancel(ctx)
	abort()
	changed, err := m.Reconfigure(failedCtx, broken)
	if err == nil || !strings.Contains(err.Error(), "load cert from storage") || changed || m.acmeCache != cache || m.acmeGen != 4 || ctx.Err() != nil || !pemEqual(before, m.TLSCert()) {
		t.Fatalf("failed candidate displaced live ACME: changed=%v err=%v", changed, err)
	}
	if changed, err := m.Reconfigure(ctx, cfg); err != nil || changed || m.acmeCache != cache {
		t.Fatalf("same config replaced cache: changed=%v err=%v", changed, err)
	}
	changed, err = m.Reconfigure(ctx, config.CertConfig{CertMode: "none"})
	if err != nil || !changed || m.acmeCache != nil || m.acmeCancel != nil || ctx.Err() == nil || m.acmeGen <= 4 {
		t.Fatalf("ACME still active: changed=%v err=%v", changed, err)
	}
	m.refreshACME(t.Context(), storage, issuer, domain, 4)
	if m.HasCert() || m.CertRenewed() {
		t.Fatal("old renewal overwrote disabled configuration")
	}
	stopCtx, stopCancel := context.WithCancel(t.Context())
	defer stopCancel()
	m.acmeCache = certmagic.NewCache(certmagic.CacheOptions{GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return nil, nil }})
	m.acmeCancel = stopCancel
	m.Stop()
	m.Stop()
	if m.acmeCache != nil || stopCtx.Err() == nil {
		t.Fatal("Stop did not shut down active cache")
	}
}

func TestRequiredCertificateCandidateRetainsLastValidMaterial(t *testing.T) {
	dir := t.TempDir()
	const name = "valid.example.test"
	goodCert, goodKey := generateSelfSignedPair(t, name)
	expiredCert, expiredKey := generatePairUntil(t, name, time.Now().Add(-time.Minute))
	badFile, badKey := filepath.Join(dir, "expired.crt"), filepath.Join(dir, "expired.key")
	if err := os.WriteFile(badFile, expiredCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badKey, expiredKey, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.CertConfig{CertMode: " CONTENT ", CertContent: string(goodCert), KeyContent: string(goodKey), Domain: name}
	m := NewManager(cfg)
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	before := m.TLSCert()
	if !m.HasCert() || m.cfg.CertMode != "content" {
		t.Fatal("mixed-case mode was not normalized")
	}
	for i, bad := range []config.CertConfig{
		{Domain: name},
		{CertMode: " NONE "},
		{CertMode: "file", CertFile: badFile, KeyFile: badKey, Domain: name},
		{CertMode: "content", CertContent: string(expiredCert), KeyContent: string(expiredKey), Domain: name},
		{CertMode: "content", CertContent: string(goodCert), KeyContent: string(goodKey), Domain: "wrong.example.test"},
	} {
		if err := Preflight(bad, true); err == nil {
			t.Fatalf("preflight accepted candidate %d", i)
		}
		changed, err := m.ReconfigureRequired(t.Context(), bad, true)
		if changed || err == nil || !pemEqual(before, m.TLSCert()) || m.cfg.CertMode != "content" {
			t.Fatalf("bad candidate %d displaced working PEM: changed=%v err=%v", i, changed, err)
		}
	}
}

func TestPreflightDoesNotPersistOrStartACME(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "must-not-exist")
	certificate, key := generateSelfSignedPair(t, "test.example")
	for _, mode := range []string{"content", "self", "http"} {
		cfg := config.CertConfig{CertDir: dst, Domain: "test.example", CertMode: mode, CertContent: string(certificate), KeyContent: string(key)}
		if err := Preflight(cfg, true); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("static validation created the certificate directory")
		}
	}
}

func TestAwaitContentOnlyForEmptyManagedBootstrap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg.yml")
	const raw = "panel: {url: https://example.test, token: fixture, node_id: 7, node_type: vmess}\ncert: {cert_mode: content}\n"
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := config.LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := root.ExpandNodes()[0].Cert
	if err := Preflight(cfg, true); err == nil {
		t.Fatal("standalone TLS may not defer")
	}
	manager := NewManager(cfg)
	if err := manager.Start(t.Context()); err != nil || !manager.AwaitingContent() || manager.HasCert() {
		t.Fatal("fresh managed bootstrap did not wait")
	}
	defer manager.Stop()
	for _, bad := range []config.CertConfig{cfg, {CertMode: "none"}} {
		if _, err := manager.Reconfigure(t.Context(), bad); err == nil || !manager.AwaitingContent() {
			t.Fatal("unverified replacement cleared wait")
		}
	}
	partial := cfg
	partial.KeyContent = "missing partner"
	for _, bad := range []config.CertConfig{partial, {CertMode: "content", CertDir: t.TempDir()}, {CertMode: "content"}} {
		if err := Preflight(bad, false); err == nil {
			t.Fatal("partial or non-managed input passed preflight")
		}
		if err := NewManager(bad).Start(t.Context()); err == nil {
			t.Fatal("partial or non-managed input deferred")
		}
	}
	if err := os.MkdirAll(cfg.PEMDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.PEMDir(), "key.pem"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NewManager(cfg).Start(t.Context()); err == nil {
		t.Fatal("node-owned partial pair deferred")
	}
}
