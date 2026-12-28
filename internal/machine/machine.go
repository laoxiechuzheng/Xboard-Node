// Package machine implements the machine-mode orchestrator that dynamically
// discovers nodes from the panel's machine API and manages their lifecycles.
package machine

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/cedar2025/xboard-node/internal/service"
)

// nodeHandle tracks a running node service.
type nodeHandle struct {
	cancel  context.CancelFunc
	done    chan struct{}
	mailbox *controlplane.NodeMailbox
	svc     *service.Service
}

// Orchestrator manages all nodes bound to a panel machine. It:
//   - discovers nodes via GET /machine/nodes
//   - starts / stops Service instances as nodes are added / removed
//   - maintains a shared WS connection that demuxes events by node_id
//   - reports machine-level load via POST /machine/status
type Orchestrator struct {
	cfg    *config.Config
	client *panel.Client // machine-level client (no node_id)

	discoverMu   sync.Mutex
	rediscoverCh chan struct{}
	mu           sync.Mutex
	expected     int
	nodes        map[int]*nodeHandle // node_id → handle

	// Per-node mailbox keyed by node_id. Shared WS events are aggregated here
	// and each node service drains the latest state when ready.
	eventsMu  sync.RWMutex
	mailboxes map[int]*controlplane.NodeMailbox
	statuses  map[int]chan<- controlplane.StatusChange

	// Shared WS client (nil when WS is disabled).
	ws       *panel.WSClient
	wsCancel context.CancelFunc

	pullInterval time.Duration
	pushInterval time.Duration
}

// New creates a machine orchestrator from the given config.
func New(cfg *config.Config) *Orchestrator {
	panelCfg := config.PanelConfig{
		URL:       cfg.Panel.URL,
		Token:     cfg.Machine.Token,
		MachineID: cfg.Machine.MachineID,
	}
	return &Orchestrator{
		cfg:          cfg,
		rediscoverCh: make(chan struct{}, 1),
		client:       panel.NewClient(panelCfg),
		nodes:        make(map[int]*nodeHandle),
		mailboxes:    make(map[int]*controlplane.NodeMailbox),
		statuses:     make(map[int]chan<- controlplane.StatusChange),
	}
}

// Run is the main loop. It blocks until ctx is cancelled.
func (o *Orchestrator) Run(ctx context.Context) error {
	nodesResp, err := o.client.GetMachineNodesContext(ctx)
	if err != nil {
		return fmt.Errorf("initial node discovery: %w", err)
	}

	if err := panel.ValidateMachineNodes(nodesResp.Nodes); err != nil {
		return fmt.Errorf("initial node discovery: %w", err)
	}
	o.applyIntervals(nodesResp.BaseConfig)
	o.mu.Lock()
	o.expected = len(nodesResp.Nodes)
	o.mu.Unlock()
	nlog.Core().Info(fmt.Sprintf("machine %d: discovered %d nodes",
		o.cfg.Machine.MachineID, len(nodesResp.Nodes)))

	// Start machine-level WS as early as possible so sync.nodes can reach an
	// empty machine before the first node is attached.
	o.tryStartWS(ctx)

	// Start initial nodes.
	for _, n := range nodesResp.Nodes {
		o.startNode(ctx, n)
	}

	discoveryTicker := time.NewTicker(o.pullInterval)
	statusTicker := time.NewTicker(o.pushInterval)
	defer discoveryTicker.Stop()
	defer statusTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			o.stopAll()
			return nil

		case <-o.rediscoverCh:
			o.rediscover(ctx)
		case <-discoveryTicker.C:
			o.rediscover(ctx)

		case <-statusTicker.C:
			o.reportMachineStatus(ctx)
		}
	}
}

// ─── Node lifecycle ──────────────────────────────────────────────────────

func (o *Orchestrator) startNode(ctx context.Context, mn panel.MachineNode) {
	o.mu.Lock()
	if _, exists := o.nodes[mn.ID]; exists || mn.ID <= 0 || ctx.Err() != nil {
		o.mu.Unlock()
		return
	}

	nodeCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mb := controlplane.NewNodeMailbox()
	h := &nodeHandle{cancel: cancel, done: done, mailbox: mb}
	o.nodes[mn.ID] = h

	o.eventsMu.Lock()
	o.mailboxes[mn.ID] = mb
	o.eventsMu.Unlock()
	o.mu.Unlock()

	nodeCfg := o.cfg.ExpandMachineNode(mn.ID, mn.Type)

	perNodeClient := o.client.ForNode(mn.ID)

	// Pre-fetch node config to detect transport-based kernel requirements.
	// If the transport (e.g. xhttp) is incompatible with the configured kernel
	// (e.g. singbox), auto-switch to the required kernel for this node.
	if cfgSnapshot, err := perNodeClient.GetConfigContext(nodeCtx); err == nil && cfgSnapshot != nil {
		if resolved := model.ResolveKernelForTransport(cfgSnapshot.Network, nodeCfg.Kernel.Type); resolved != nodeCfg.Kernel.Type {
			nlog.Core().Info(fmt.Sprintf("machine: auto-switching kernel for node %d (%s→%s, transport=%s)",
				mn.ID, nodeCfg.Kernel.Type, resolved, cfgSnapshot.Network))
			nodeCfg.Kernel.Type = resolved
		}
	}
	// Reset cached ETag so the subsequent GetConfig in Initial() gets a full response.
	perNodeClient.ResetConfigETag()

	var push controlplane.PushClient
	if o.ws != nil {
		push = &machineNodePush{
			nodeID: mn.ID,
			ws:     o.ws,
		}
	}

	// The registerFn is called by MachinePanelControlPlane.Initial() to expose
	// the node mailbox + status channel to the Service.
	nodeID := mn.ID
	registerFn := func(st chan<- controlplane.StatusChange) *controlplane.NodeMailbox {
		o.mu.Lock()
		if o.nodes[nodeID] == h {
			o.eventsMu.Lock()
			o.statuses[nodeID] = st
			o.eventsMu.Unlock()
		}
		o.mu.Unlock()
		return mb
	}

	cp := controlplane.NewMachinePanelControlPlane(perNodeClient, nodeCfg.Kernel, push, registerFn)
	svc := service.NewWithControlPlane(nodeCfg, cp)
	o.mu.Lock()
	h.svc = svc
	o.mu.Unlock()

	nlog.Core().Info(fmt.Sprintf("machine: starting node %d (%s/%s)",
		mn.ID, mn.Type, mn.Name))

	go func() {
		defer close(done)
		defer o.unregisterNode(mn.ID, h)
		defer cancel()
		if err := svc.Run(nodeCtx); err != nil {
			nlog.Core().Error("machine node exited with error",
				"node_id", mn.ID, "error", err)
		}
	}()
}

func (o *Orchestrator) stopNode(nodeID int) {
	o.mu.Lock()
	h, ok := o.nodes[nodeID]
	if !ok {
		o.mu.Unlock()
		return
	}
	o.mu.Unlock()
	nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", nodeID))
	h.cancel()
	<-h.done
}

func (o *Orchestrator) stopAll() {
	o.discoverMu.Lock()
	defer o.discoverMu.Unlock()
	o.mu.Lock()
	handles := make(map[int]*nodeHandle, len(o.nodes))
	for id, h := range o.nodes {
		handles[id] = h
	}
	o.mu.Unlock()

	for id, h := range handles {
		nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", id))
		h.cancel()
	}
	for _, h := range handles {
		<-h.done
	}

	if o.wsCancel != nil {
		o.wsCancel()
	}
}

// ─── Node discovery ──────────────────────────────────────────────────────

func (o *Orchestrator) rediscover(ctx context.Context) {
	o.discoverMu.Lock()
	defer o.discoverMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	nodesResp, err := o.client.GetMachineNodesContext(ctx)
	if err != nil {
		nlog.Core().Warn("machine node discovery failed", "error", err)
		return
	}

	if err := panel.ValidateMachineNodes(nodesResp.Nodes); err != nil {
		nlog.Core().Warn("machine: invalid discovery snapshot, retaining existing nodes")
		return
	}
	wanted := make(map[int]panel.MachineNode, len(nodesResp.Nodes))
	for _, n := range nodesResp.Nodes {
		wanted[n.ID] = n
	}

	o.mu.Lock()
	o.expected = len(wanted)
	var toRemove []int
	for id := range o.nodes {
		if _, ok := wanted[id]; !ok {
			toRemove = append(toRemove, id)
		}
	}
	o.mu.Unlock()

	for _, id := range toRemove {
		o.stopNode(id)
	}

	for _, n := range nodesResp.Nodes {
		o.startNode(ctx, n) // no-op if already running
	}
}

// ─── Machine status reporting ────────────────────────────────────────────

func (o *Orchestrator) reportMachineStatus(ctx context.Context) {
	s := monitor.Collect()
	if err := o.client.ReportMachineStatusContext(ctx,
		s.CPU,
		[2]uint64{s.MemTotal, s.MemUsed},
		[2]uint64{s.SwapTotal, s.SwapUsed},
		[2]uint64{s.DiskTotal, s.DiskUsed},
		s.NetInSpeed, s.NetOutSpeed,
	); err != nil {
		nlog.Core().Warn("machine status report failed", "error", err)
	}
}

// ─── WS mux ─────────────────────────────────────────────────────────────

func (o *Orchestrator) tryStartWS(ctx context.Context) {
	hs, err := o.client.HandshakeContext(ctx)
	if err != nil {
		nlog.Core().Warn("machine ws handshake failed, REST only", "error", err)
		return
	}
	if !hs.WebSocket.Enabled || hs.WebSocket.WSURL == "" {
		nlog.Core().Info("machine: ws disabled by panel, REST only")
		return
	}

	hostname, _ := os.Hostname()
	wsCfg := panel.WSClientConfig{
		InstanceID:       o.cfg.StableInstanceID(),
		Hostname:         hostname,
		AgentVersion:     o.cfg.AgentVersion,
		CoreType:         o.cfg.Kernel.Type,
		CoreVersion:      service.ConfiguredCoreVersion(o.cfg.Kernel.Type),
		StatusInterval:   time.Duration(o.cfg.WS.StatusInterval) * time.Second,
		HandshakeTimeout: time.Duration(o.cfg.WS.HandshakeTimeout) * time.Second,
		ReadTimeout:      time.Duration(o.cfg.WS.ReadTimeout) * time.Second,
		BackoffInitial:   time.Duration(o.cfg.WS.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(o.cfg.WS.BackoffMax) * time.Second,
		MachineID:        o.cfg.Machine.MachineID,
	}

	o.ws = panel.NewWSClient(
		hs.WebSocket.WSURL,
		o.cfg.Machine.Token,
		0, // no single node_id
		wsCfg,
		o.onWSEvent,
		o.onWSStatus,
		nil, // per-node status is sent via machineNodePush
	)

	wsCtx, wsCancel := context.WithCancel(ctx)
	o.wsCancel = wsCancel
	go o.ws.Run(wsCtx)

	nlog.Core().Info("machine: ws mux started")
}

// onWSEvent routes a WS event to the correct node's channel.
// sync.nodes is a machine-level event that triggers immediate rediscovery.
func (o *Orchestrator) onWSEvent(event panel.WSEvent) {
	o.routeWSEvent(event, controlplane.TranslateWSEvent)
}

func (o *Orchestrator) routeWSEvent(event panel.WSEvent, translate func(panel.WSEvent, config.KernelConfig) (controlplane.Event, error)) {
	// sync.nodes is a machine-level event, not per-node
	if event.Type == panel.WSEventSyncNodes {
		nlog.Core().Info("machine received sync.nodes, triggering immediate rediscovery")
		select {
		case o.rediscoverCh <- struct{}{}:
		default:
		}
		return
	}

	nodeID := event.NodeID
	if nodeID == 0 {
		nlog.Core().Debug("machine ws event missing node_id, dropping", "type", event.Type)
		return
	}

	// Bind the receipt to this node generation before translation can block
	// on custom configuration I/O. A replacement never inherits old callbacks.
	o.eventsMu.RLock()
	mailbox, ok := o.mailboxes[nodeID]
	o.eventsMu.RUnlock()
	if !ok {
		nlog.Core().Debug("machine ws event for unknown node", "node_id", nodeID, "type", event.Type)
		return
	}
	seq := mailbox.Reserve(controlplane.EventType(event.Type))
	translated, err := translate(event, o.cfg.Kernel)
	translated.Received = seq
	if event.Type != panel.WSEventSyncUserKick && event.IsCurrent != nil && !event.IsCurrent() {
		return
	}
	if err != nil {
		nlog.Core().Warn("machine ws event translation failed",
			"type", event.Type, "node_id", nodeID)
	}

	if err != nil && translated.Reset == nil {
		mailbox.RequestReconcile()
		return
	}
	mailbox.Apply(translated)
}

// onWSStatus broadcasts WS connectivity changes to all registered nodes.
func (o *Orchestrator) onWSStatus(status panel.WSStatusChange) {
	if status.NeedsRediscovery {
		select {
		case o.rediscoverCh <- struct{}{}:
		default:
		}
		return
	}
	if status.NeedsResync {
		o.eventsMu.RLock()
		for id, mb := range o.mailboxes {
			if status.NodeID == 0 || id == status.NodeID {
				mb.RequestReconcile()
			}
		}
		o.eventsMu.RUnlock()
		return
	}
	change := controlplane.StatusChange{Connected: status.Connected}
	o.eventsMu.RLock()
	defer o.eventsMu.RUnlock()
	for _, ch := range o.statuses {
		select {
		case ch <- change:
		default:
			nlog.Core().Debug("machine ws status channel full, dropping status change", "connected", status.Connected)
		}
	}
}

func (o *Orchestrator) unregisterNode(nodeID int, h *nodeHandle) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.nodes[nodeID] != h {
		return
	}
	delete(o.nodes, nodeID)
	o.eventsMu.Lock()
	delete(o.mailboxes, nodeID)
	delete(o.statuses, nodeID)
	o.eventsMu.Unlock()
}

func (o *Orchestrator) applyIntervals(bc panel.MachineBaseConfig) {
	o.pullInterval = time.Duration(min(max(bc.PullInterval, 0), 86400)) * time.Second
	if o.pullInterval < 30*time.Second {
		o.pullInterval = 60 * time.Second
	}
	o.pushInterval = time.Duration(min(max(bc.PushInterval, 0), 86400)) * time.Second
	if o.pushInterval < 10*time.Second {
		o.pushInterval = 60 * time.Second
	}
}

// ─── Virtual PushClient ─────────────────────────────────────────────────

// machineNodePush implements controlplane.PushClient for a single node
// backed by the shared machine WS connection. Events are routed by the
// WS mux directly to the Service's channels; this adapter only provides
// connectivity status and send capabilities.
type machineNodePush struct {
	nodeID int
	ws     *panel.WSClient
}

func (p *machineNodePush) Run(ctx context.Context) {
	// The shared WS mux pushes events into our channels; we just wait.
	<-ctx.Done()
}

func (p *machineNodePush) IsConnected() bool {
	return p.ws != nil && p.ws.IsConnected()
}

func (p *machineNodePush) SendDeviceReport(devices map[int][]string) {
	if p.ws == nil {
		return
	}
	// Route through the WS client's pending-report path so machine-mode
	// reports get the same coalescing and retry guarantees as single-node mode.
	p.ws.SendDeviceReportForNode(p.nodeID, devices)
}

func (p *machineNodePush) TrySendDeviceReport(devices map[int][]string) bool {
	return p.ws != nil && p.ws.TrySendDeviceReportForNode(p.nodeID, devices)
}

// HealthCounts includes failed starts that have already released their handle
// and will be recreated by the next successful discovery.
func (o *Orchestrator) HealthCounts() (running, waiting, failed, wsConnected int) {
	o.mu.Lock()
	services := make([]*service.Service, 0, len(o.nodes))
	for _, h := range o.nodes {
		services = append(services, h.svc)
	}
	failed = max(0, o.expected-len(services))
	o.mu.Unlock()
	for _, svc := range services {
		if svc == nil {
			waiting++
			continue
		}
		started, ws := svc.Health()
		if ws {
			wsConnected++
		}
		if started {
			running++
		} else if svc.Degraded() {
			failed++
		} else {
			waiting++
		}
	}
	return
}
