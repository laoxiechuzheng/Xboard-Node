package machine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// A callback can block reading custom routing data. Its session is still
// current, but its config predates the Initial REST request.
func TestSameSessionTranslationCrossesMachineInitial(t *testing.T) {
	for _, timing := range []string{"beforeSeed", "afterSeed", "replacement"} {
		t.Run(timing, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			o := New(&config.Config{Machine: &config.MachineConfig{MachineID: 1}, Kernel: config.KernelConfig{Type: "xray"}})
			mb := controlplane.NewNodeMailbox()
			o.mailboxes[7] = mb
			entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			frame := panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: 7, Config: &panel.NodeConfig{NodeID: 7, Protocol: "vless", ServerPort: 9443, DeviceLimitPolicy: &panel.DeviceLimitPolicy{Enforce: true, TriggerMode: "fixed", FixedThreshold: 2}}, IsCurrent: func() bool { return true }}
			go func() {
				defer close(done)
				o.routeWSEvent(frame, func(e panel.WSEvent, kcfg config.KernelConfig) (controlplane.Event, error) {
					close(entered)
					select {
					case <-resume:
					case <-ctx.Done():
					}
					return controlplane.TranslateWSEvent(e, kcfg)
				})
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("translation never started")
			}
			finish := func() {
				release()
				select {
				case <-done:
				case <-ctx.Done():
					t.Error("translation never completed")
				}
			}
			if timing == "replacement" {
				o.eventsMu.Lock()
				mb = controlplane.NewNodeMailbox()
				o.mailboxes[7] = mb
				o.eventsMu.Unlock()
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v2/server/handshake":
					fmt.Fprint(w, "{}")
				case "/api/v2/server/config":
					if timing == "beforeSeed" {
						finish()
					}
					fmt.Fprint(w, `{"node_id":7,"protocol":"vless","server_port":8443}`)
				case "/api/v2/server/user":
					fmt.Fprint(w, `{"users":[{"id":1,"uuid":"one"}]}`)
				default:
					http.NotFound(w, r)
				}
			})}
			go server.Serve(ln)
			defer server.Close()
			client := panel.NewClient(config.PanelConfig{URL: "http://" + ln.Addr().String(), MachineID: 1, NodeID: 7})
			cp := controlplane.NewMachinePanelControlPlane(client, o.cfg.Kernel, &machineNodePush{}, func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return mb })
			b, err := cp.Initial(ctx, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if timing != "beforeSeed" {
				finish()
			}
			if b.Config == nil || b.Config.ServerPort != 8443 || b.Config.DeviceLimitPolicy != nil {
				t.Fatal("initial REST rollback overwritten by old config")
			}
			mb.MarkReady()
			if st := mb.DrainIfReady(); st.HasConfig || st.PolicyReceived != 0 || st.Reset != nil {
				t.Fatalf("old config escaped bootstrap: %+v", st)
			}
		})
	}
}
