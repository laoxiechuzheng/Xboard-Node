package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"

	"github.com/cedar2025/xboard-node/internal/cert/dnsproviders"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Manager handles TLS certificate lifecycle.
//
// Supported modes (CertConfig.CertMode):
//   - "http"    — ACME HTTP-01 challenge via certmagic (needs port 80).
//   - "dns"     — ACME DNS-01 challenge via certmagic + libdns provider.
//   - "self"    — Self-signed certificate generated in memory.
//   - "file"    — User-provided certificate and key file paths (CertFile/KeyFile).
//   - "content" — Certificate and key PEM content pushed from the panel.
//   - "none"    — No TLS. The node will handle plain connections.
//
// All modes normalise to in-memory PEM. Kernels never see file paths —
// they always receive PEM bytes via TLSCert().
//
// Priority Logic (when CertMode is empty):
//
//  1. "http" (if auto_tls is true)
//  2. "content" (if both CertContent and KeyContent are provided)
//  3. "file" (if both CertFile and KeyFile paths are provided)
//  4. "none" (default)
type Manager struct {
	// Serializes lifecycle changes and renewal publication. Cache.Stop waits
	// for maintenance goroutines and must never run with this lock held.
	mu  sync.Mutex
	cfg config.CertConfig

	// Atomic so the ACME renewal goroutine can swap without racing readers.
	mat atomic.Pointer[certMaterial]

	renewed         atomic.Bool
	awaitingContent atomic.Bool // managed bootstrap only; never implies usable TLS
	acmeGen         uint64
	lastCandidate   uint64 // never reuse a rejected candidate generation
	acmeRuntime
}

// Detached as one unit before releasing the lifecycle lock.
type acmeRuntime struct {
	acmeCache       *certmagic.Cache
	acmeFingerprint string
	acmeCancel      context.CancelFunc
}

// certMaterial is an immutable snapshot of PEM-encoded cert + key.
type certMaterial struct {
	certPEM  []byte
	keyPEM   []byte
	fromDisk bool
}

// NewManager creates a certificate manager.
func NewManager(cfg config.CertConfig) *Manager {
	return &Manager{cfg: cfg}
}

// Shared CertDir is supported. Serialize the pair within this process so
// concurrent writers cannot leave cert.pem from one node and key.pem from another.
var pemFilesMu sync.Mutex

// persistPEM writes cert/key to cert_dir for restart recovery.
// Errors are logged but not returned — persistence is best-effort.
func (m *Manager) persistPEM(cert, key []byte) {
	dir := m.cfg.PEMDir()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		nlog.Core().Warn("cert: failed to create cert_dir", "dir", dir, "error", err)
		return
	}
	pemFilesMu.Lock()
	defer pemFilesMu.Unlock()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := atomicWriteFile(certPath, cert, 0o644); err != nil {
		nlog.Core().Warn("cert: failed to persist cert", "path", certPath, "error", err)
		return
	}
	if err := atomicWriteFile(keyPath, key, 0o600); err != nil {
		nlog.Core().Warn("cert: failed to persist key", "path", keyPath, "error", err)
	}
}

// atomicWriteFile writes data to a temp file and renames, preventing partial reads.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cert-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(perm)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func hasPEMFiles(dir string) bool {
	if dir == "" {
		return false
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

// HasLocalPEM prevents a plaintext fallback when a node has its own
// material, including incomplete or unreadable files. Old shared defaults
// have no node identity. Only a readable pair with a demonstrably different
// hostname can be ignored. Expiry affects usability, never ownership.
func HasLocalPEM(cfg config.CertConfig) bool {
	pemFilesMu.Lock()
	defer pemFilesMu.Unlock()
	dir := cfg.PEMDir()
	if hasPEMFiles(dir) {
		return true
	}
	if dir == cfg.CertDir || !hasPEMFiles(cfg.CertDir) {
		return false
	}
	crt, err := os.ReadFile(filepath.Join(cfg.CertDir, "cert.pem"))
	if err != nil {
		return true
	}
	key, err := os.ReadFile(filepath.Join(cfg.CertDir, "key.pem"))
	if err != nil {
		return true
	}
	leaf, err := parsePEMPair(crt, key)
	return err != nil || legacyMayBelongTo(leaf, cfg.Domain)
}

// Check legacy common names only for downgrade prevention. Certificates
// actually loaded into a listener still require normal SAN verification.
func legacyMayBelongTo(leaf *x509.Certificate, domain string) bool {
	domain = strings.TrimSpace(domain)
	if domain == "" || leaf.VerifyHostname(domain) == nil {
		return true
	}
	cn := strings.TrimSpace(leaf.Subject.CommonName)
	if cn == "" {
		return len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0
	}
	legacy := x509.Certificate{DNSNames: []string{cn}}
	if ip := net.ParseIP(cn); ip != nil {
		legacy.IPAddresses = []net.IP{ip}
	}
	return legacy.VerifyHostname(domain) == nil
}

// loadPersistedPEM loads previously persisted cert material from cert_dir.
// Returns true if valid material was loaded.
func (m *Manager) loadPersistedPEM() bool {
	dir := m.cfg.PEMDir()
	if dir == "" {
		return false
	}
	pemFilesMu.Lock()
	defer pemFilesMu.Unlock()
	// Migrate legacy shared material only if its hostname can be verified
	// and the node has no local files. Publication persists the scoped copy.
	legacy := dir != m.cfg.CertDir && m.cfg.Domain != "" && !hasPEMFiles(dir)
	if legacy {
		dir = m.cfg.CertDir
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return false
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		return false
	}
	if err := validatePersistedPair(certPEM, keyPEM, m.cfg.Domain); err != nil {
		nlog.Core().Warn("cert: persisted cert invalid, will regenerate", "error", err)
		return false
	}
	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM, fromDisk: !legacy})
	nlog.Core().Info("cert: loaded persisted certificate from disk", "dir", dir)
	return true
}

func parsePEMPair(certPEM, keyPEM []byte) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if pair.Leaf != nil {
		return pair.Leaf, nil
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func validatePersistedPair(certPEM, keyPEM []byte, domain string) error {
	leaf, err := parsePEMPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return fmt.Errorf("certificate is outside its validity period")
	}
	if domain != "" {
		return leaf.VerifyHostname(domain)
	}
	return nil
}

// A managed static node may need its first authenticated panel response to
// establish the identity of legacy certs/ material. The node-scoped PEMDir
// distinguishes these nodes from standalone and explicitly shared storage.
var errAwaitContent = errors.New("content mode awaiting verified panel certificate")

// AwaitingContent blocks listener creation until a verified pair commits.
func (m *Manager) AwaitingContent() bool { return m.awaitingContent.Load() }

// CheckContentDomain reads and verifies a candidate without publishing PEM or
// migrating anything. ReconfigureRequired repeats the check before commit.
func (m *Manager) CheckContentDomain(domain string) (kernel.TLSCert, error) {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	domain = strings.TrimSpace(domain)
	if m.AwaitingContent() && domain != "" && (cfg.Domain == "" || strings.EqualFold(cfg.Domain, domain)) {
		cfg.Domain = domain
		candidate := NewManager(cfg)
		if candidate.loadPersistedPEM() {
			return candidate.TLSCert(), nil
		}
	}
	return kernel.TLSCert{}, errors.New("no valid persisted content for the panel domain")
}

// Preflight checks locally available static material and mode requirements.
// It never persists PEM, creates directories, starts ACME or opens a listener.
func Preflight(cfg config.CertConfig, requireTLS bool) error {
	candidate := NewManager(cfg)
	switch mode := resolveModeFor(cfg); mode {
	case "file":
		return candidate.startFile()
	case "content":
		err := candidate.startContent()
		if !requireTLS && err == errAwaitContent {
			return nil
		}
		return err
	case "none":
		if requireTLS {
			return fmt.Errorf("target protocol requires a certificate")
		}
	case "self":
	case "dns", "http":
		if strings.TrimSpace(cfg.Domain) == "" {
			return fmt.Errorf("cert.domain is required for ACME modes")
		}
		if mode == "dns" {
			if _, ok := dnsproviders.Get(strings.TrimSpace(cfg.DNSProvider)); !ok {
				return fmt.Errorf("unsupported cert.dns_provider")
			}
		}
	default:
		return fmt.Errorf("unknown cert_mode %q", mode)
	}
	return nil
}

// Start initializes the cert manager based on the resolved mode.
func (m *Manager) Start(ctx context.Context) error {
	_, err := m.configure(ctx, nil, false)
	return err
}

// Reconfigure publishes a replacement only after all loading and validation
// succeeds. Returns true if the kernel needs to adopt new PEM material.
func (m *Manager) Reconfigure(ctx context.Context, newCfg config.CertConfig) (bool, error) {
	return m.ReconfigureRequired(ctx, newCfg, false)
}

// ReconfigureRequired validates the candidate against the target protocol.
// An old pair cannot satisfy the new listener's certificate requirement.
func (m *Manager) ReconfigureRequired(ctx context.Context, newCfg config.CertConfig, requireTLS bool) (bool, error) {
	changed, err := m.configure(ctx, &newCfg, requireTLS)
	if err != nil {
		return false, fmt.Errorf("cert reconfigure: %w", err)
	}
	return changed, nil
}

func (m *Manager) configure(ctx context.Context, replacement *config.CertConfig, requireTLS bool) (bool, error) {
	m.mu.Lock()
	var retired acmeRuntime
	defer func() {
		m.mu.Unlock()
		retired.tearDownACME()
	}()

	cfg := m.cfg
	if replacement != nil {
		cfg = *replacement
		if cfg.CertDir == "" || cfg.CertDir == m.cfg.CertDir {
			cfg = cfg.WithStorageFrom(m.cfg)
		}
	}
	mode := resolveModeFor(cfg)
	cfg.CertMode = mode
	if m.AwaitingContent() {
		requireTLS = true
	}
	if requireTLS && mode == "none" {
		return false, fmt.Errorf("target protocol requires a certificate")
	}
	if m.acmeCache != nil && (mode == "http" || mode == "dns") && acmeFingerprint(cfg) == m.acmeFingerprint {
		current := m.TLSCert()
		if err := validatePersistedPair(current.CertPEM, current.KeyPEM, cfg.Domain); err != nil {
			return false, err
		}
		m.cfg = cfg
		return false, nil
	}

	candidate := NewManager(cfg)
	m.lastCandidate = max(m.acmeGen, m.lastCandidate) + 1
	candidate.acmeGen = m.lastCandidate
	if err := candidate.prepare(ctx, m, mode); err != nil {
		retired = candidate.acmeRuntime
		if replacement == nil && err == errAwaitContent && !m.HasCert() {
			m.awaitingContent.Store(true)
			return false, nil
		}
		return false, err
	}

	if requireTLS && !candidate.HasCert() {
		retired = candidate.acmeRuntime
		return false, fmt.Errorf("target protocol requires a certificate")
	}
	changed := !pemEqual(m.TLSCert(), candidate.TLSCert())
	retired = m.acmeRuntime
	m.cfg, m.acmeGen, m.acmeRuntime = cfg, candidate.acmeGen, candidate.acmeRuntime
	material := candidate.mat.Load()
	m.mat.Store(material) // includes nil when switching to "none"
	m.awaitingContent.Store(false)
	if changed || material == nil {
		m.renewed.Store(false)
	}
	if material != nil && !material.fromDisk {
		m.persistPEM(material.certPEM, material.keyPEM)
	}
	return changed, nil
}

func (a acmeRuntime) tearDownACME() {
	if a.acmeCancel != nil {
		a.acmeCancel()
	}
	if a.acmeCache != nil {
		a.acmeCache.Stop()
	}
}

// Stop invalidates renewal callbacks before stopping the cache. A subsequent
// Start can use the same configuration again.
func (m *Manager) Stop() {
	m.mu.Lock()
	retired := m.acmeRuntime
	m.acmeGen++
	m.acmeRuntime = acmeRuntime{}
	m.mu.Unlock()
	retired.tearDownACME()
}

// acmeFingerprint produces a stable string capturing every config field that
// requires re-running ACME when changed.
func acmeFingerprint(cfg config.CertConfig) string {
	keys := make([]string, 0, len(cfg.DNSEnv))
	for k := range cfg.DNSEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(resolveModeFor(cfg))
	fmt.Fprintf(&b, "|%s|%d", cfg.CertDir, cfg.HTTPPort)
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.Domain))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.Email))
	b.WriteByte('|')
	b.WriteString(strings.TrimSpace(cfg.DNSProvider))
	b.WriteByte('|')
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(cfg.DNSEnv[k])
		b.WriteByte(';')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// resolveModeFor handles backward compatibility with auto_tls and implicit modes.
func resolveModeFor(cfg config.CertConfig) string {
	mode := strings.ToLower(strings.TrimSpace(cfg.CertMode))
	if mode != "" {
		return mode
	}
	if cfg.AutoTLS {
		return "http"
	}
	if cfg.CertContent != "" || cfg.KeyContent != "" {
		return "content"
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		return "file"
	}
	return "none"
}

func (m *Manager) HasCert() bool {
	mat := m.mat.Load()
	return mat != nil && len(mat.certPEM) > 0 && len(mat.keyPEM) > 0
}
func (m *Manager) CertRenewed() bool { return m.renewed.Swap(false) }

// TLSCert returns the current PEM material as a kernel.TLSCert.
func (m *Manager) TLSCert() kernel.TLSCert {
	mat := m.mat.Load()
	if mat == nil {
		return kernel.TLSCert{}
	}
	return kernel.TLSCert{CertPEM: mat.certPEM, KeyPEM: mat.keyPEM}
}

// pemEqual reports whether two TLSCert values carry identical PEM content.
func pemEqual(a, b kernel.TLSCert) bool {
	return string(a.CertPEM) == string(b.CertPEM) && string(a.KeyPEM) == string(b.KeyPEM)
}

// prepare operates on an unpublished candidate. Renewal callbacks must
// address the long-lived owner rather than this temporary manager.
func (m *Manager) prepare(ctx context.Context, owner *Manager, mode string) error {
	switch mode {
	case "none", "":
		return nil
	case "file":
		return m.startFile()
	case "self":
		return m.startSelfSigned()
	case "content":
		return m.startContent()
	case "http":
		return m.startACME(ctx, owner, nil)
	case "dns":
		solver, err := m.buildDNSSolver()
		if err != nil {
			return fmt.Errorf("build dns solver: %w", err)
		}
		return m.startACME(ctx, owner, solver)
	default:
		return fmt.Errorf("unknown cert_mode: %q (supported: http, dns, self, file, content, none)", mode)
	}
}

// ─── Mode: file ────────────────────────────────────────────────────────────

func (m *Manager) startFile() error {
	certPEM, err := os.ReadFile(m.cfg.CertFile)
	if err != nil {
		return fmt.Errorf("cert file: %w", err)
	}
	keyPEM, err := os.ReadFile(m.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("key file: %w", err)
	}
	if err := validatePersistedPair(certPEM, keyPEM, m.cfg.Domain); err != nil {
		return fmt.Errorf("invalid certificate pair: %w", err)
	}
	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM})
	nlog.Core().Debug("TLS certificate loaded from files", "cert", m.cfg.CertFile, "key", m.cfg.KeyFile)
	return nil
}

// ─── Mode: self ────────────────────────────────────────────────────────────

func (m *Manager) startSelfSigned() error {
	// Reuse persisted self-signed cert if available and valid.
	if m.loadPersistedPEM() {
		return nil
	}

	domain := m.cfg.Domain
	if domain == "" {
		domain = "localhost"
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// Add SANs
	if ip := net.ParseIP(domain); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{domain}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM})
	nlog.Core().Info("self-signed certificate generated (in-memory)", "domain", domain, "valid_years", 10)
	return nil
}

// ─── Mode: content ────────────────────────────────────────────────────────

// startContent stores panel-supplied PEM strings in memory for inline use.
func (m *Manager) startContent() error {
	if m.cfg.CertContent == "" || m.cfg.KeyContent == "" {
		// Only a completely absent pair may fall back to persisted material.
		if m.cfg.CertContent == "" && m.cfg.KeyContent == "" {
			if m.loadPersistedPEM() {
				return nil
			}
			// Partial or unreadable node-owned files remain explicit failures.
			if dir := m.cfg.PEMDir(); m.cfg.Domain == "" && dir != m.cfg.CertDir && !hasPEMFiles(dir) {
				return errAwaitContent
			}
		}
		return fmt.Errorf("cert_mode 'content' requires both cert_content and key_content")
	}
	certPEM := []byte(m.cfg.CertContent)
	keyPEM := []byte(m.cfg.KeyContent)
	if err := validatePersistedPair(certPEM, keyPEM, m.cfg.Domain); err != nil {
		return fmt.Errorf("invalid certificate content: %w", err)
	}
	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM})
	nlog.Core().Info("TLS certificate loaded from panel content (in-memory)")
	return nil
}

// ─── Mode: http / dns (ACME) ──────────────────────────────────────────────

func (m *Manager) startACME(ctx context.Context, owner *Manager, dnsSolver *certmagic.DNS01Solver) error {
	domain, gen := m.cfg.Domain, m.acmeGen
	if m.cfg.Domain == "" {
		return fmt.Errorf("cert.domain is required for ACME modes (http/dns)")
	}

	if err := os.MkdirAll(m.cfg.CertDir, 0o755); err != nil {
		return fmt.Errorf("create cert dir: %w", err)
	}

	storage := &certmagic.FileStorage{Path: m.cfg.CertDir}

	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(_ certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})

	m.acmeCache = cache
	magic = certmagic.New(cache, certmagic.Config{
		Storage: storage,
		OnEvent: func(evtCtx context.Context, event string, data map[string]any) error {
			// Only react to renewals; initial load happens explicitly after ObtainCertSync.
			if event != "cert_obtained" {
				return nil
			}
			if renewed, _ := data["renewal"].(bool); !renewed {
				return nil
			}
			issuerKey, _ := data["issuer"].(string)
			if issuerKey == "" {
				return nil
			}
			owner.refreshACME(evtCtx, storage, issuerKey, domain, gen)
			return nil
		},
	})

	issuer := certmagic.ACMEIssuer{
		CA:    certmagic.LetsEncryptProductionCA,
		Email: m.cfg.Email,
	}

	if dnsSolver != nil {
		// DNS-01 mode: no HTTP port needed, supports wildcards.
		issuer.DNS01Solver = dnsSolver
		issuer.DisableHTTPChallenge = true
		issuer.DisableTLSALPNChallenge = true
	} else {
		// HTTP-01 mode.
		httpPort := m.cfg.HTTPPort
		if httpPort == 0 {
			httpPort = 80
		}
		issuer.AltHTTPPort = httpPort
		issuer.DisableTLSALPNChallenge = true
	}

	magic.Issuers = []certmagic.Issuer{
		certmagic.NewACMEIssuer(magic, issuer),
	}

	// Derived ctx so Reconfigure can cancel ACME background goroutines.
	acmeCtx, acmeCancel := context.WithCancel(ctx)
	m.acmeCancel = acmeCancel

	if err := magic.ObtainCertSync(acmeCtx, m.cfg.Domain); err != nil {
		return fmt.Errorf("obtain certificate: %w", err)
	}

	issuerKey := magic.Issuers[0].IssuerKey()
	if err := m.loadPEMFromStorage(acmeCtx, storage, issuerKey, m.cfg.Domain); err != nil {
		return fmt.Errorf("load cert from storage: %w", err)
	}

	if err := magic.ManageAsync(acmeCtx, []string{m.cfg.Domain}); err != nil {
		return fmt.Errorf("start cert manager: %w", err)
	}

	m.acmeFingerprint = acmeFingerprint(m.cfg)
	return nil
}

func (m *Manager) refreshACME(ctx context.Context, storage certmagic.Storage, issuerKey, domain string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen != m.acmeGen || m.acmeCache == nil {
		return
	}
	if err := m.loadPEMFromStorage(ctx, storage, issuerKey, domain); err != nil {
		nlog.Core().Error("failed to reload cert after renewal", "error", err)
		return
	}
	mat := m.mat.Load()
	m.persistPEM(mat.certPEM, mat.keyPEM)
	m.renewed.Store(true)
	nlog.Core().Info("TLS certificate reloaded after renewal", "domain", domain)
}

// ─── DNS Provider Factory ──────────────────────────────────────────────────

// buildDNSSolver builds a certmagic DNS01Solver from the configured provider.
func (m *Manager) buildDNSSolver() (*certmagic.DNS01Solver, error) {
	provider, err := m.newDNSProvider()
	if err != nil {
		return nil, err
	}
	return &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{DNSProvider: provider}}, nil
}

func (m *Manager) newDNSProvider() (certmagic.DNSProvider, error) {
	name := strings.TrimSpace(m.cfg.DNSProvider)
	if name == "" {
		return nil, fmt.Errorf("dns_provider is required for cert_mode=dns")
	}
	env := m.cfg.DNSEnv
	if env == nil {
		env = map[string]string{}
	}
	p, ok := dnsproviders.Get(name)
	if !ok {
		return nil, fmt.Errorf("unsupported dns_provider: %q (supported: %s)",
			name, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return p.Build(env)
}

// ─── Helpers ───────────────────────────────────────────────────────────────

// loadPEMFromStorage reads cert + key for domain from certmagic storage into
// the in-memory cache. Single entry point for both initial load and renewal refresh.
func (m *Manager) loadPEMFromStorage(ctx context.Context, storage certmagic.Storage, issuerKey, domain string) error {
	if issuerKey == "" || domain == "" {
		return fmt.Errorf("loadPEMFromStorage: issuerKey and domain are required")
	}
	certKey := certmagic.StorageKeys.SiteCert(issuerKey, domain)
	keyKey := certmagic.StorageKeys.SitePrivateKey(issuerKey, domain)

	certPEM, err := storage.Load(ctx, certKey)
	if err != nil {
		return fmt.Errorf("load cert %q: %w", certKey, err)
	}
	keyPEM, err := storage.Load(ctx, keyKey)
	if err != nil {
		return fmt.Errorf("load key %q: %w", keyKey, err)
	}
	if err := validatePersistedPair(certPEM, keyPEM, domain); err != nil {
		return fmt.Errorf("invalid cert/key pair on disk: %w", err)
	}
	m.mat.Store(&certMaterial{certPEM: certPEM, keyPEM: keyPEM})
	return nil
}
