package service

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/gorilla/websocket"
)

// Exercise the PHP wire shape through the real panel decoders. The inner
// server_port is the optional handshake port, not the listener port.
func TestManagedRealityPHPNullableInputs(t *testing.T) {
	kcfg := config.KernelConfig{Type: "singbox"}
	for _, tc := range []struct {
		name     string
		port, id any
		invalid  string
	}{
		{"null-port", nil, "abcd", ""}, {"both-null", nil, nil, ""},
		{"null-id", float64(8443), nil, ""}, {"empty-id", nil, "", ""},
		{"zero", float64(0), nil, "server_port"}, {"oversize-port", float64(65536), nil, "server_port"},
		{"odd", nil, "abc", "short_id"}, {"nonhex", nil, "xz", "short_id"},
		{"wide", nil, "0123456789abcdef01", "short_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := map[string]any{"node_id": 7, "protocol": "vless", "tls": 2, "listen_ip": "127.0.0.1", "server_port": 10443,
				"tls_settings": map[string]any{"server_name": "example.test", "private_key": realityValidationSpec().TLSSettings["private_key"], "short_id": tc.id, "server_port": tc.port}}
			url := serveReview(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/server/UniProxy/config", "/api/v2/server/config":
					json.NewEncoder(w).Encode(wire)
				case "/api/v1/server/UniProxy/user", "/api/v2/server/user":
					json.NewEncoder(w).Encode(map[string]any{"users": []any{}})
				case "/push":
					conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer conn.Close()
					conn.SetReadDeadline(time.Now().Add(5 * time.Second))
					if conn.WriteJSON(map[string]any{"event": "auth.success"}) != nil {
						return
					}
					if conn.WriteJSON(map[string]any{"event": "sync.config", "data": map[string]any{"node_id": 7, "config": wire}}) != nil {
						return
					}
					for {
						if _, _, err := conn.ReadMessage(); err != nil {
							return
						}
					}
				default:
					http.NotFound(w, r)
				}
			})
			check := func(source string, spec *model.NodeSpec) {
				t.Helper()
				if spec == nil || spec.ServerPort != 10443 || spec.NodeID != 7 {
					t.Fatalf("%s: lost listener or node", source)
				}
				port, hasPort := spec.TLSSettings["server_port"]
				id, hasID := spec.TLSSettings["short_id"]
				if hasPort != (tc.port != nil) || hasID != (tc.id != nil) || id != tc.id || port != tc.port {
					t.Fatalf("%s: incorrect normalization, port=%v id=%v", source, port, id)
				}
				err := validateStaticNode(spec, kcfg.Type, []string{"vless"}, false)
				if tc.invalid == "" && err != nil || tc.invalid != "" && (err == nil || !strings.Contains(err.Error(), tc.invalid)) {
					t.Fatalf("%s: expected invalid field %q, got %v", source, tc.invalid, err)
				}
			}
			cfg := config.PanelConfig{URL: url, NodeID: 7}
			rest := controlplane.NewPanelControlPlane(cfg, config.WSConfig{}, kcfg)
			cfg.MachineID = 3
			machine := controlplane.NewMachinePanelControlPlane(panel.NewClient(cfg), kcfg, nil, nil)
			for source, p := range map[string]controlplane.ControlPlane{"REST": rest, "machine": machine} {
				snapshot, err := p.Poll(t.Context())
				if err != nil || snapshot.ConfigErr != nil {
					t.Fatalf("%s: poll=%v config=%v", source, err, snapshot.ConfigErr)
				}
				check(source, snapshot.Config)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			events := make(chan panel.WSEvent, 1)
			ws := panel.NewWSClient("ws"+strings.TrimPrefix(url, "http")+"/push", "", 7, panel.WSClientConfig{}, func(e panel.WSEvent) {
				if e.Type == panel.WSEventSyncConfig {
					select {
					case events <- e:
					case <-ctx.Done():
					}
				}
			}, nil, nil)
			done := make(chan struct{})
			go func() { defer close(done); ws.Run(ctx) }()
			defer func() { cancel(); <-done }()
			select {
			case e := <-events:
				event, err := controlplane.TranslateWSEvent(e, kcfg)
				if err != nil {
					t.Fatal(err)
				}
				check("WS", event.Config)
			case <-ctx.Done():
				t.Fatal("no sync.config received")
			}
		})
	}
}
