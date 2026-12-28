package config

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

func TestIntervalLimits(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	const valid = "panel: {url: https://panel.example, token: test, node_id: 1}\n"
	for _, field := range []string{
		"node.track_interval", "node.device_report_interval", "node.push_interval", "node.pull_interval",
		"ws.discovery_interval", "ws.status_interval", "ws.handshake_timeout", "ws.read_timeout", "ws.backoff_initial", "ws.backoff_max",
	} {
		section, key, _ := strings.Cut(field, ".")
		for _, seconds := range []int{-1, 86401} {
			data := valid + fmt.Sprintf("%s: {%s: %d}\n", section, key, seconds)
			if _, err := parseRootConfig("test.yml", []byte(data)); err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("%s=%d: %v", field, seconds, err)
			}
		}
	}
	root, err := parseRootConfig("test.yml", []byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if root.Node.TrackInterval != 10 || root.Node.DeviceReportInterval != 30 || root.WS != (WSConfig{10, 15, 150, 1, 60, 300}) {
		t.Fatalf("missing defaults %+v %+v", root.Node, root.WS)
	}
	if _, err := parseRootConfig("test.yml", []byte(valid+"ws: {backoff_initial: 2, backoff_max: 1}")); err == nil {
		t.Fatal("accepted reversed backoff bounds")
	}
}

func TestStartupLayoutExpandedCachesAndBindings(t *testing.T) {
	c := &Config{InstanceID: "panel", Panel: PanelConfig{URL: "https://panel.test/", NodeID: 10}, Kernel: KernelConfig{Type: "singbox", ConfigDir: t.TempDir()}}
	other := *c
	other.InstanceID = "second"
	other.Kernel.ConfigDir = t.TempDir()
	other.Panel.URL = "https://panel.test"
	if err := ValidateStartupLayout([]*Config{c, &other}); err == nil || !strings.Contains(err.Error(), "binding") {
		t.Fatalf("trailing slash mismatch: %v", err)
	}
	nodes := []*Config{c}
	c.Nodes = []NodeEntry{{NodeID: 1, Kernel: &KernelOverride{ConfigDir: "same"}}, {NodeID: 2, Kernel: &KernelOverride{ConfigDir: "different/../same"}}}
	if err := ValidateStartupLayout(nodes); err != nil {
		t.Fatalf("node-specific Geo caches in the same directory must not conflict: %v", err)
	}
	c.Kernel.CustomConfig = writeTemp(t, `{"experimental":{"cache_file":{"enabled":false}}}`)
	if err := ValidateStartupLayout(nodes); err != nil {
		t.Fatalf("disabled cache rejected: %v", err)
	}
	c.Nodes[1].Kernel.ConfigDir = "different"
	for _, custom := range []string{`{"experimental":{"cache_file":{"enabled":true,"path":"shared.db"}}}`, "experimental:\n  cache_file:\n    enabled: true\n    path: shared.db\n"} {
		c.Kernel.CustomConfig = writeTemp(t, custom)
		if err := ValidateStartupLayout(nodes); err == nil || !strings.Contains(err.Error(), "cache_file") {
			t.Fatalf("shared custom cache: %v", err)
		}
	}
	c.Kernel.CustomConfig = writeTemp(t, "{}")
	if err := ValidateStartupLayout(nodes); err != nil {
		t.Fatal(err)
	}
	c.Kernel.CustomConfig = writeTemp(t, "{")
	if err := ValidateStartupLayout(nodes); err == nil {
		t.Fatal("accepted malformed custom_config")
	}
}

func TestStandaloneInstancesUseLocalBinding(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	path := writeTemp(t, `instances:
  - standalone:
      enabled: true
      node: {protocol: socks, listen_ip: 127.0.0.1, server_port: 9001}
      users: [{id: 1, uuid: example}]
  - standalone:
      enabled: true
      node: {protocol: socks, listen_ip: 127.0.0.1, server_port: 9002}
      users: [{id: 1, uuid: example}]
`)
	root, err := LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateStartupLayout(instances); err != nil {
		t.Fatal(err)
	}
	instances[1].Standalone.Node.ServerPort = 9001
	if err := ValidateStartupLayout(instances); err == nil {
		t.Fatal("duplicate local binding accepted")
	}
}

func TestStableInstanceID(t *testing.T) {
	c := Config{InstanceID: "group", Kernel: KernelConfig{Type: "singbox"}}
	t.Setenv("XBOARD_INSTANCE_ID", "  edge:1.west-2_3 ")
	if c.StableInstanceID() != "edge:1.west-2_3" {
		t.Fatal("valid override ignored")
	}
	t.Setenv("XBOARD_INSTANCE_ID", "bad value")
	id := c.StableInstanceID()
	if !regexp.MustCompile("^inst_[a-f0-9]{12}$").MatchString(id) {
		t.Fatalf("bad identity %q", id)
	}
	t.Setenv("XBOARD_INSTANCE_ID", strings.Repeat("a", 65))
	c.Panel.Token = "rotated"
	c.Machine = &MachineConfig{Token: "rotated"}
	c.Audit.Secret = "rotated"
	if c.StableInstanceID() != id {
		t.Fatal("identity depends on credentials or invalid override")
	}
	c.Kernel.Type = "xray"
	if c.StableInstanceID() == id {
		t.Fatal("kernel identity collision")
	}
}

func TestWatchRootAtomicReplacementDedupAndStop(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	const first = "panel: {url: https://panel.test, token: test, node_id: 1}\n"
	const second = "panel: {url: https://panel.test, token: test, node_id: 2}\n"
	path := writeTemp(t, first)
	loaded, err := LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan int, 8)
	w, err := WatchConfigRoot(context.Background(), path, func(r *RootConfig) { changed <- r.Panel.NodeID }, loaded)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	if err := os.WriteFile(path+".new", []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-changed:
		if id != 2 {
			t.Fatalf("received %d", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement not observed")
	}
	if err := os.WriteFile(path, []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("same contents reloaded twice")
	case <-time.After(1500 * time.Millisecond):
	}
	w.Stop()
	select {
	case <-w.done:
	default:
		t.Fatal("Stop returned with watcher still active")
	}
}

func TestLegacyOverridesAndImplicitGeoCache(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	raw := "panel: {url: https://panel.test, token: test}\nkernel: {type: singbox}\nnodes:\n  - {node_id: 17, kernel: {log_level: info}}\n  - {node_id: 22, kernel: {log_level: warn}}\n"
	root, err := LoadRoot(writeTemp(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateStartupLayout(instances); err != nil {
		t.Fatal(err)
	}
	parent := instances[0]
	for _, custom := range []string{"", writeTemp(t, "experimental:\n  cache_file:\n    enabled: true\n")} {
		parent.Kernel.CustomConfig = custom
		if err = ValidateStartupLayout(instances); err != nil {
			t.Fatal(err)
		}
		for _, node := range parent.ExpandNodes() {
			if node.Kernel.ConfigDir != parent.Kernel.ConfigDir || node.Cert.CertDir != parent.Cert.CertDir || node.Kernel.InstanceID != parent.InstanceID {
				t.Fatalf("lost inherited paths on node %d", node.Panel.NodeID)
			}
			path, err := startupCachePath(node)
			want := filepath.Join(parent.Kernel.ConfigDir, fmt.Sprintf("cache-node-%d.db", node.Panel.NodeID))
			if err != nil || path != want {
				t.Fatalf("implicit cache path %q, want %q (err %v)", path, want, err)
			}
		}
	}
	if got := SingBoxCachePath("cache", 0, "../escape"); filepath.Dir(got) != "cache" {
		t.Fatalf("unsafe local cache path: %s", got)
	}
}

func TestWatchRootRejectedCandidateCanBeSavedAgain(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	path := writeTemp(t, "panel: {url: https://panel.test, token: test, node_id: 1}\n")
	root, err := LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(t.TempDir(), "custom.json")
	data := []byte(fmt.Sprintf("panel: {url: https://panel.test, token: test, node_id: 2}\nkernel: {custom_config: '%s'}\n", custom))
	changes := make(chan *RootConfig, 8)
	w, err := WatchConfigRoot(t.Context(), path, func(next *RootConfig) { changes <- next }, root)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	for _, accept := range []bool{false, true} {
		if accept {
			if err := os.WriteFile(custom, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		select {
		case next := <-changes:
			instances, err := next.NormalizeInstances()
			if err != nil {
				t.Fatal(err)
			}
			err = ValidateStartupLayout(instances)
			if (err == nil) != accept {
				t.Fatalf("expected accept=%v, got %v", accept, err)
			}
			next.CompleteReload(accept)
			if w.duplicate(next.sourceHash) != accept {
				t.Fatal("deduplication does not reflect preflight")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("missing save callback, accept=%v", accept)
		}
	}
}

func TestOnlyDefaultSharedCertDirectoriesScopePEM(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	const raw = "panel: {url: https://panel.test, token: test}\nnodes: [{node_id: 17, kernel: {log_level: info}}, {node_id: 22, kernel: {log_level: warn}}]\n"
	path := filepath.Join(t.TempDir(), "config.yml")
	for _, explicit := range []bool{false, true} {
		data := raw
		if explicit {
			// Even when the value happens to equal the default it is explicit.
			data += fmt.Sprintf("cert: {cert_dir: %q}\n", filepath.Join(filepath.Dir(path), "certs"))
		}
		root, err := parseRootConfig(path, []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range root.ExpandNodes() {
			want := root.Cert.CertDir
			if !explicit {
				want = filepath.Join(want, fmt.Sprintf("node-%d", node.Panel.NodeID))
			}
			if node.Cert.CertDir != root.Cert.CertDir || node.Cert.PEMDir() != want {
				t.Fatalf("explicit %t: unexpected PEM layout %q", explicit, node.Cert.PEMDir())
			}
		}
	}
}

func TestWatchRootPendingCandidateSupersedesRejection(t *testing.T) {
	w := &Watcher{}
	old, next := &RootConfig{watcher: w}, &RootConfig{watcher: w}
	old.sourceHash[0] = 1
	next.sourceHash[0] = 2
	w.pending = next
	old.CompleteReload(false)
	if !w.duplicate(next.sourceHash) || w.duplicate(old.sourceHash) {
		t.Fatal("late rejection erased the replacement")
	}
	next.CompleteReload(false)
	if w.duplicate(next.sourceHash) {
		t.Fatal("rejected candidate cannot retry")
	}
}

type capturedReloadErrors chan string

func (out capturedReloadErrors) Write(data []byte) (int, error) {
	select {
	case out <- string(data):
	default:
	}
	return len(data), nil
}

func TestDuplicateStandaloneUUIDRedacted(t *testing.T) {
	nodeGroupsValidationClearEnv(t)
	const sentinel = "00000000-0000-4000-8000-000000012345"
	const good = "standalone:\n  enabled: true\n  node: {protocol: vless, listen_ip: 127.0.0.1, server_port: 8443}\n  users:\n    - {id: 42, uuid: " + sentinel + "}\n"
	const invalid = good + "    - {id: 73, uuid: " + sentinel + "}\n"
	path := writeTemp(t, invalid)
	assertSafe := func(message string) {
		t.Helper()
		if strings.Contains(message, sentinel) {
			t.Fatal("standalone credential leaked")
		}
		if !strings.Contains(message, "users[1].uuid") || !strings.Contains(message, "users[0]") {
			t.Fatal("missing conflicting row indexes")
		}
	}
	if _, err := LoadRoot(path); err == nil {
		t.Fatal("duplicate UUID accepted")
	} else {
		assertSafe(err.Error())
	}
	initial, err := parseRootConfig(path, []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	logs := make(capturedReloadErrors, 4)
	nlog.Init(logs, slog.LevelError, false)
	defer nlog.Init(os.Stdout, slog.LevelInfo, true)
	watcher, err := WatchConfigRoot(t.Context(), path, func(*RootConfig) { t.Error("invalid candidate delivered") }, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Stop()
	select {
	case line := <-logs:
		assertSafe(line)
		if !strings.Contains(line, "config reload failed") {
			t.Fatal("unexpected error log")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing reload rejection log")
	}
}
