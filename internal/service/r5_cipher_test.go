package service

import (
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

// Keep the YAML input padded through preflight and build the real Xray
// inbound. Legacy and 2022 methods use different settings layouts.
func TestStandalonePaddedCipherStartsXray(t *testing.T) {
	for _, tc := range []struct {
		method, serverKey string
	}{
		{"aes-128-gcm", ""},
		{"2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(make([]byte, 16))},
	} {
		t.Run(tc.method, func(t *testing.T) {
			ln := retryListen(t, "127.0.0.1:0")
			port := ln.Addr().(*net.TCPAddr).Port
			path := filepath.Join(t.TempDir(), "node.yml")
			raw := fmt.Sprintf(`kernel: {type: xray, log_level: none}
standalone:
  enabled: true
  node: {protocol: shadowsocks, listen_ip: 127.0.0.1, server_port: %d, cipher: " %s ", server_key: %q}
  users: [{id: 1, uuid: "11111111-1111-4111-8111-111111111111"}]
`, port, tc.method, tc.serverKey)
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
			cfg := instances[0]
			spec, err := model.NodeSpecFromStandaloneValidated(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateStandaloneCandidate(spec, cfg.Kernel, model.UserSpecsFromStandalone(cfg)); err != nil {
				t.Fatal(err)
			}
			if spec.Cipher != tc.method {
				t.Errorf("preflight produced cipher %q, want %q", spec.Cipher, tc.method)
			}
			s := New(cfg)
			t.Cleanup(s.stopKernel)
			ln.Close()
			if err := s.initialSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !s.kernel.IsRunning() || s.appliedState.Config.Cipher != tc.method {
				t.Fatal("Xray did not start with the normalized cipher")
			}
		})
	}
}
