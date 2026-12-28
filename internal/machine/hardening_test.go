package machine

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestHandleCleanupAndRediscovery(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{MachineID: 1}})
	o.expected = 1
	old := &nodeHandle{}
	current := &nodeHandle{mailbox: controlplane.NewNodeMailbox()}
	status := make(chan controlplane.StatusChange)
	o.nodes[7] = current
	o.mailboxes[7] = current.mailbox
	o.statuses[7] = status
	o.unregisterNode(7, old)
	if o.nodes[7] != current || o.mailboxes[7] != current.mailbox || o.statuses[7] != status {
		t.Fatal("old generation erased replacement")
	}
	o.unregisterNode(7, current)
	if len(o.nodes)+len(o.mailboxes)+len(o.statuses) != 0 {
		t.Fatal("exited node still registered")
	}
	if _, _, failed, _ := o.HealthCounts(); failed != 1 {
		t.Fatalf("failed count %d", failed)
	}
	for range 3 {
		o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncNodes})
	}
	if len(o.rediscoverCh) != 1 {
		t.Fatal("discovery notifications not coalesced")
	}
}

func TestDamagedDiscoveryKeepsLiveNodeAndEmptyArrayRemovesIt(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var body atomic.Value
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) })}
	go srv.Serve(ln)
	defer srv.Close()
	o := New(&config.Config{Machine: &config.MachineConfig{MachineID: 1}, Panel: config.PanelConfig{URL: "http://" + ln.Addr().String()}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	close(done)
	h := &nodeHandle{done: done, cancel: cancel}
	o.nodes[7] = h
	o.expected = 1
	for _, snapshot := range []string{`{"nodes":[{}]}`, `{"nodes":[null]}`, `{"nodes":[{"id":0}]}`, `{"nodes":[{"id":7},{"id":-1}]}`, `{"nodes":[{"id":7,"type":"vless"},{"id":7,"type":"trojan"}]}`} {
		body.Store(snapshot)
		o.rediscover(t.Context())
		if ctx.Err() != nil || o.nodes[7] != h || o.expected != 1 {
			t.Fatalf("damaged discovery removed running node: %s", snapshot)
		}
	}
	body.Store(`{"nodes":[]}`)
	o.rediscover(t.Context())
	if ctx.Err() == nil || o.expected != 0 {
		t.Fatal("valid empty discovery did not remove node")
	}
}

func TestMachineResyncAndRejectedConfigReset(t *testing.T) {
	o := New(&config.Config{Machine: &config.MachineConfig{MachineID: 1}, Kernel: config.KernelConfig{Type: "singbox"}})
	for _, id := range []int{7, 8} {
		mb := controlplane.NewNodeMailbox()
		mb.MarkReady()
		o.mailboxes[id] = mb
	}
	o.onWSStatus(panel.WSStatusChange{NeedsResync: true, NodeID: 7})
	if !o.mailboxes[7].DrainIfReady().NeedsReconcile || o.mailboxes[8].DrainIfReady().NeedsReconcile {
		t.Fatal("bad targeted resync")
	}
	o.onWSStatus(panel.WSStatusChange{NeedsResync: true})
	if !o.mailboxes[7].DrainIfReady().NeedsReconcile || !o.mailboxes[8].DrainIfReady().NeedsReconcile {
		t.Fatal("missing broad resync")
	}
	o.onWSStatus(panel.WSStatusChange{NeedsResync: true, NeedsRediscovery: true})
	if len(o.rediscoverCh) != 1 {
		t.Fatal("discovery retry not requested")
	}
	o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: 7, Config: &panel.NodeConfig{NodeID: 7, Protocol: "vless", Network: "xhttp"}})
	state := o.mailboxes[7].DrainIfReady()
	if state.Reset == nil || state.Reset.Policy != nil || state.HasConfig || !state.NeedsReconcile {
		t.Fatalf("lost rollback: %+v", state)
	}
}
