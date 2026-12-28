package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestParseMemLimitStrictUnitsAndOverflow(t *testing.T) {
	for input, want := range map[string]int64{
		" 7 ": 7, "9B": 9, "3 KiB": 3 << 10, "4mib": 4 << 20, "5GiB": 5 << 30, "6TiB": 6 << 40,
		"700MB": 700e6, "700M": 700e6, "2K": 2e3, "2kb": 2e3, "2g": 2e9, "2GB": 2e9,
		"2T": 2e12, "2tB": 2e12, "9223372036854775807": math.MaxInt64,
	} {
		if got, err := parseMemLimit(input); err != nil || got != want {
			t.Errorf("parseMemLimit(%q) = %d, %v, want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"", "B", "0", "-1MB", "1.5GiB", "1Mi", "4xyzB", "1 2", "3GBjunk", "9223372036854775808", "8388608TiB"} {
		if got, err := parseMemLimit(input); err == nil {
			t.Errorf("accepted invalid %q as %d", input, got)
		}
	}
}

func TestRuntimeResetRestoresProcessDefaults(t *testing.T) {
	defer applyRuntimeConfig(config.RuntimeConfig{})
	applyRuntimeConfig(config.RuntimeConfig{GoGCPercent: 77, GoMemLimit: "700MB"})
	if readGOGC() != 77 || debug.SetMemoryLimit(-1) != 700e6 {
		t.Fatal("runtime settings not applied")
	}
	applyRuntimeConfig(config.RuntimeConfig{})
	if readGOGC() != initialGOGC || debug.SetMemoryLimit(-1) != initialMemLimit {
		t.Fatal("stale runtime settings")
	}
}

func TestHealthRestartAndReadiness(t *testing.T) {
	if got := healthAddress([]*config.Config{{}, {HealthPort: 4567}, {HealthPort: 7654}}); got != ":4567" {
		t.Fatalf("first enabled port = %q", got)
	}
	var reg nodeHealthRegistry
	var h healthListener
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	defer h.replace("", &reg)
	get := func(path string, code int) string {
		t.Helper()
		resp, err := client.Get("http://" + h.listener.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != code {
			t.Fatalf("GET %s: %d, %s, %v", path, resp.StatusCode, body, err)
		}
		return string(body)
	}
	for range 2 {
		if err := h.replace("127.0.0.1:0", &reg); err != nil {
			t.Fatal(err)
		}
		reg.reset(0)
		get("/readyz", 200)
		reg.reset(2)
		reg.set(0, failedProbe)
		reg.set(1, failedProbe)
		get("/readyz", 200)
		reg.mu.Lock()
		reg.startedAt = time.Now().Add(-61 * time.Second)
		reg.mu.Unlock()
		get("/readyz", 503)
		if body := get("/healthz", 200); body != `{"status":"ok"}` {
			t.Fatalf("liveness %q", body)
		}
		reg.set(1, nil)
		get("/readyz", 200)
		reg.set(1, func() (int, int, int, int) { return 2, 1, 0, 1 })
		var got readiness
		if err := json.Unmarshal([]byte(get("/readyz", 200)), &got); err != nil {
			t.Fatal(err)
		}
		if got != (readiness{"degraded", 4, 2, 1, 1, 1}) {
			t.Fatalf("bad summary %+v", got)
		}
		if err := h.replace("", &reg); err != nil || h.server != nil || h.listener != nil {
			t.Fatalf("listener not disabled: %v", err)
		}
	}
}

func TestReloadLatestWinsAndRejectsBadLayout(t *testing.T) {
	queue := make(chan *config.RootConfig, 1)
	old, latest := &config.RootConfig{}, &config.RootConfig{}
	queueReload(queue, old)
	queueReload(queue, latest)
	if <-queue != latest {
		t.Fatal("stale candidate retained")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := config.Config{Panel: config.PanelConfig{URL: "https://panel.example", NodeID: 1}}
	invalid := &config.RootConfig{Instances: []config.Config{cfg, cfg}}
	valid := &config.RootConfig{Config: cfg}
	valid.Panel.NodeID = 2
	result := make(chan []*config.Config, 1)
	go func() { result <- awaitReload(ctx, queue, nil, &healthListener{}, &nodeHealthRegistry{}) }()
	queue <- invalid
	queue <- valid
	select {
	case got := <-result:
		if len(got) != 1 || got[0].Panel.NodeID != 2 || got[0].AgentVersion != version {
			t.Fatalf("invalid candidate triggered reload: %v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("valid replacement lost")
	}
}

func TestSupervisorIsolates39FailuresWithUndrainedErrorChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const count = 40
	var reg nodeHealthRegistry
	reg.reset(count)
	slots := make(chan struct{}, 8)
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	allowInit := make(chan struct{})
	entered := make(chan struct{}, count)
	for i := range count {
		n := nodeSupervisor{&config.Config{}, slots, &reg, i, errCh}
		wg.Go(func() {
			n.run(ctx, func(ctx context.Context, _ *config.Config, init func(healthProbe)) error {
				entered <- struct{}{}
				select {
				case <-allowInit:
				case <-ctx.Done():
					return ctx.Err()
				}
				if i == 0 {
					init(func() (int, int, int, int) { return 1, 0, 0, 1 })
					<-ctx.Done()
					return ctx.Err()
				}
				return errors.New("start kernel: address already in use")
			})
		})
	}
	for range cap(slots) {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("initialization stalled")
		}
	}
	if len(slots) != 8 || len(entered) != 0 {
		t.Fatal("initialization limit exceeded")
	}
	close(allowInit)
	until := time.Now().Add(3 * time.Second)
	for {
		state, code := reg.snapshot()
		if state.Failed == 39 && state.Running == 1 && code == 200 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("not isolated: %+v", state)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked shutdown")
	}
	if len(errCh) != 1 || len(slots) != 0 {
		t.Fatal("bad error queue or leaked initialization slot")
	}
}

func TestSupervisorBackoff(t *testing.T) {
	for base := time.Second; base <= time.Minute; base *= 2 {
		for range 100 {
			delay := retryDelay(errors.New("handshake status 503"), base)
			if delay < base*4/5 || delay > base*6/5 || delay > time.Minute {
				t.Fatalf("base %s, delay %s", base, delay)
			}
		}
	}
	if retryDelay(errors.New("initial setup: start kernel"), time.Second) != time.Minute {
		t.Fatal("port conflict should use slow retry")
	}
}

func TestRejectedLocalInputsKeepGeneration(t *testing.T) {
	dir := t.TempDir()
	crt := filepath.Join(dir, "present.crt")
	if err := os.WriteFile(crt, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Panel: config.PanelConfig{URL: "https://panel.test", NodeID: 7}, Kernel: config.KernelConfig{Type: "singbox"}}
	badKey := cfg
	badKey.Nodes = []config.NodeEntry{{NodeID: 11, Cert: &config.CertConfig{CertMode: "file", CertFile: crt, KeyFile: filepath.Join(dir, "missing.key")}}}
	badContent := cfg
	badContent.Cert = config.CertConfig{CertMode: "content", CertContent: "not a certificate", KeyContent: "not a key"}
	badProtocol := cfg
	badProtocol.Standalone = &config.StandaloneConfig{Enabled: true, Node: config.StandaloneNodeConfig{Protocol: "sokcs", ListenIP: "127.0.0.1", ServerPort: 1080}}
	reality := func(kind string, settings map[string]any) config.Config {
		local := config.Config{Kernel: config.KernelConfig{Type: kind}}
		local.Standalone = &config.StandaloneConfig{
			Enabled: true,
			Node:    config.StandaloneNodeConfig{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: 8443, TLS: 2, TLSSettings: settings},
			Users:   []config.StandaloneUser{{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}},
		}
		return local
	}
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	newReality := func(kind string) config.Config {
		return reality(kind, map[string]any{"server_name": "test.invalid", "private_key": key, "short_id": "ab"})
	}
	duplicate := newReality("xray")
	duplicate.Kernel.SharedReality = &config.SharedRealityConfig{Enabled: true}
	duplicate.Standalone.Node.TLSSettings["short_id"] = []any{"ab", "ab00"}
	proxy := newReality("xray")
	proxy.Kernel.SharedReality = &config.SharedRealityConfig{Enabled: true}
	proxy.Standalone.Node.Network = "tcp"
	proxy.Standalone.Node.AcceptProxyProtocol = true
	badDest := newReality("xray")
	badDest.Standalone.Node.TLSSettings["dest"] = "test.invalid"
	badDefault := newReality("xray")
	badDefault.Standalone.Node.TLSSettings["server_name"] = "example.test:443"
	badCipher := newReality("xray")
	badCipher.Standalone.Node = config.StandaloneNodeConfig{Protocol: "shadowsocks", Cipher: " none ", ListenIP: "127.0.0.1", ServerPort: 8443}
	badPort := newReality("singbox")
	badPort.Standalone.Node.TLSSettings["server_port"] = 65536
	badAuth := newReality("xray")
	const invalidUUID = "j1111111-1111-4111-8111-111111111111"
	badAuth.Standalone.Users[0].UUID = invalidUUID
	var health healthListener
	var reg nodeHealthRegistry
	if err := health.replace("127.0.0.1:0", &reg); err != nil {
		t.Fatal(err)
	}
	defer health.replace("", &reg)
	healthURL := "http://" + health.listener.Addr().String() + "/healthz"
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		cfg  config.Config
		want string
	}{
		{duplicate, "short_id"},
		{proxy, "PROXY protocol"},
		{badDest, "tls_settings.dest"},
		{badDefault, "tls_settings.dest"},
		{badCipher, "cipher"},
		{badPort, "tls_settings.server_port"},
		{badAuth, "standalone.users"},
		{badKey, "key file"},
		{badContent, "invalid certificate"},
		{badProtocol, `protocol "sokcs" is not supported by kernel "singbox"`},
		{reality("singbox", nil), "tls_settings"},
		{reality("singbox", map[string]any{"server_name": "test.invalid", "short_id": "0123456789abcdef"}), "private_key"},
		{reality("singbox", map[string]any{"server_name": "test.invalid", "private_key": key, "short_id": "zz"}), "short_id"},
		{reality("xray", map[string]any{"server_name": "test.invalid", "private_key": key}), "short_id"},
		{reality("xray", map[string]any{"server_name": "test.invalid", "private_key": key, "short_id": "0123456789abcdef01"}), "short_id"},
	} {
		candidate := &config.RootConfig{Config: tc.cfg}
		if _, err := startupLayout(candidate); err != nil {
			t.Fatalf("cold start bypassed per-node isolation: %v", err)
		}
		if _, err := preflight(candidate); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), invalidUUID) || strings.Contains(err.Error(), key) {
			t.Fatalf("wanted %q; got %v", tc.want, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		generation, stop := context.WithCancel(ctx)
		queue := make(chan *config.RootConfig)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if awaitReload(ctx, queue, nil, &health, &reg) != nil {
				stop()
			}
		}()
		queue <- candidate
		// A second unbuffered send proves awaitReload went back to waiting
		// after checking the rejected candidate.
		select {
		case queue <- candidate:
		case <-done:
			t.Fatal("rejected candidate interrupted the running generation")
		case <-time.After(3 * time.Second):
			t.Fatal("preflight stalled")
		}
		if generation.Err() != nil {
			t.Fatal("preflight cancelled the running generation")
		}
		resp, err := client.Get(healthURL)
		if err != nil {
			t.Fatalf("rejected %s shut down old listener: %v", tc.want, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("listener returned %d after rejecting %s", resp.StatusCode, tc.want)
		}
		cancel()
		stop()
		<-done
	}
	for _, kind := range []string{"singbox", "xray"} {
		valid := reality(kind, map[string]any{"server_name": "test.invalid", "private_key": key, "short_id": "0123456789abcdef"})
		if _, err := preflight(&config.RootConfig{Config: valid}); err != nil {
			t.Fatalf("%s: valid standalone REALITY rejected: %v", kind, err)
		}
	}
}

// A failed preflight must also release the watcher digest. Saving the same
// malformed YAML twice proves the first candidate was never acknowledged.
func TestRejectedRealityReloadAllowsIdenticalRetry(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	const good = "00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct{ name, core, extra, settings, user string }{
		{"missing key", "singbox", "", "short_id: 'ab'", good},
		{"padded duplicate", "xray", ", shared_reality: {enabled: true}", "private_key: " + key + ", short_id: ['ab','ab00']", good},
		{"shared proxy", "xray", ", shared_reality: {enabled: true}", "private_key: " + key + ", short_id: 'ab'", good},
		{"invalid destination", "xray", "", "private_key: " + key + ", short_id: 'ab', dest: test.invalid", good},
		{"invalid port", "singbox", "", "private_key: " + key + ", short_id: 'ab', server_port: 65536", good},
		{"no valid users", "xray", "", "private_key: " + key + ", short_id: 'ab'", "j1111111-1111-4111-8111-111111111111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "node.yml")
			data := []byte(fmt.Sprintf(`kernel: {type: %s%s}
standalone:
  enabled: true
  node: {protocol: vless, tls: 2, listen_ip: 127.0.0.1, server_port: 8443, accept_proxy_protocol: %t, tls_settings: {server_name: test.invalid, %s}}
  users: [{id: 1, uuid: "%s"}]
`, tc.core, tc.extra, tc.name == "shared proxy", tc.settings, tc.user))
			assertRejectedReloadCanRetry(t, path, data)
		})
	}
}

func TestRejectedXrayInputsAllowIdenticalRetry(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	for name, node := range map[string]string{
		"implicit destination": "protocol: vless, tls: 2, tls_settings: {server_name: 'example.test:443', private_key: " + key + ", short_id: 'ab'}",
		"padded cipher":        "protocol: shadowsocks, cipher: ' none '",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := fmt.Sprintf(`kernel: {type: xray}
standalone:
  enabled: true
  node: {listen_ip: 127.0.0.1, server_port: 8443, %s}
  users: [{id: 1, uuid: "00000000-0000-4000-8000-000000000001"}]
`, node)
			assertRejectedReloadCanRetry(t, filepath.Join(t.TempDir(), "node.yml"), []byte(data))
		})
	}
}

func assertRejectedReloadCanRetry(t *testing.T, path string, data []byte) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pending := make(chan *config.RootConfig, 2)
	watcher, err := config.WatchConfigRoot(ctx, path, func(next *config.RootConfig) { queueReload(pending, next) })
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Stop()
	queue := make(chan *config.RootConfig)
	result := make(chan []*config.Config, 1)
	go func() { result <- awaitReload(ctx, queue, nil, &healthListener{}, &nodeHealthRegistry{}) }()
	for range 2 {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		select {
		case next := <-pending:
			select {
			case queue <- next:
			case <-result:
				t.Fatal("accepted invalid standalone configuration")
			case <-time.After(3 * time.Second):
				t.Fatal("stalled during preflight")
			}
		case <-result:
			t.Fatal("rejected standalone candidate stopped the generation")
		case <-time.After(5 * time.Second):
			t.Fatal("identical rejected YAML was suppressed")
		}
	}
	cancel()
	if got := <-result; got != nil {
		t.Fatal("invalid standalone candidate replaced the running generation")
	}
}
