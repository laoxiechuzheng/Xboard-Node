package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/gorilla/websocket"
)

// WSEvent types
const (
	WSEventSyncUserKick  = "sync.user.kick"
	WSEventSyncConfig    = "sync.config"
	WSEventSyncUsers     = "sync.users"
	WSEventSyncUserDelta = "sync.user.delta"
	WSEventSyncDevices   = "sync.devices"   // panel → node: global device state
	WSEventSyncNodes     = "sync.nodes"     // panel → machine: node list changed
	WSEventReportDevices = "report.devices" // node → panel: report device snapshot
)

// WSEvent is a parsed data event delivered to the service layer.
type WSEvent struct {
	ConfigErr *ConfigDecodeError
	// IsCurrent is captured per connection and checked again after translation.
	// Manual kicks are ordered commands and carry no snapshot guard.
	IsCurrent   func() bool
	Type        string
	UserID      int
	UUID        string
	Config      *NodeConfig
	Users       []User
	DeltaAction string // "add" or "remove" (only for sync.user.delta)
	DeltaUsers  []User // users affected by the delta

	// Device sync fields
	DeviceUsers map[int][]string // userID -> IPs (for sync.devices)
	NodeID      int

	// Machine node discovery fields (for sync.nodes)
	Nodes []MachineNode
}

// WSStatusChange notifies the service when WS connectivity changes.
type WSStatusChange struct {
	NeedsResync      bool
	NeedsRediscovery bool
	NodeID           int
	Connected        bool
}

// wsMessage is the JSON envelope for all WS messages.
type wsMessage struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp,omitempty"`
}

// Payload structures for data events.
type syncConfigPayload struct {
	Config    NodeConfig `json:"config"`
	Timestamp int64      `json:"timestamp"`
	NodeID    int        `json:"node_id"`
}

type syncUsersPayload struct {
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

type syncUserDeltaPayload struct {
	Action    string `json:"action"`
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncDevicesPayload carries global device state from panel.
type syncDevicesPayload struct {
	Users     map[int][]string `json:"users"`
	Timestamp int64            `json:"timestamp"`
	NodeID    int              `json:"node_id"`
}

// syncNodesPayload carries the updated node list for a machine.
type syncNodesPayload struct {
	Nodes []MachineNode `json:"nodes"`
}

// WSClientConfig holds WebSocket client tuning options.
type WSClientConfig struct {
	InstanceID       string
	Hostname         string
	AgentVersion     string
	CoreType         string
	CoreVersion      string
	StatusInterval   time.Duration
	HandshakeTimeout time.Duration
	ReadTimeout      time.Duration
	BackoffInitial   time.Duration
	BackoffMax       time.Duration
	MachineID        int
}

// A session is published only after authentication. Its channel is never
// closed: concurrent senders may still hold the previous session.
type wsSession struct {
	writeCh chan wsMessage
}

// WSClient connects to the panel's Workerman WS server using native WebSocket.
// Authentication is done via query parameters (token + node_id) during the
// WebSocket handshake — no separate auth step needed.
type WSClient struct {
	wsURL       string // base WS URL, e.g. ws://panel.example.com:8076
	token       string
	nodeID      int
	onEvent     func(WSEvent)
	onStatus    func(WSStatusChange)
	onPing      func() map[string]interface{}
	onStatusAck func(uint64)
	sampling    atomic.Bool

	cfg WSClientConfig

	session   atomic.Pointer[wsSession]
	activeGen atomic.Uint64

	// Device reports are coalesced per node (latest wins) instead of being
	// dropped when the write path is busy. The connect loop drains pending
	// reports and retries them on the next connection if a write fails.
	devMu      sync.Mutex
	devPending map[int]*pendingDevice
	devWake    chan struct{}
}

// pendingDevice is one unsent report.devices message, keyed by node_id.
// nodeID == 0 is the legacy single-node mode.
type pendingDevice struct {
	nodeID int
	msg    *wsMessage
}

// NewWSClient creates a new WebSocket client.
// wsURL is the base WebSocket URL (e.g. "ws://panel.example.com:8076").
// token and nodeID are used for authentication via query parameters.
func NewWSClient(wsURL string, token string, nodeID int, cfg WSClientConfig, onEvent func(WSEvent), onStatus func(WSStatusChange), onPing func() map[string]interface{}) *WSClient {
	// Apply defaults
	if cfg.StatusInterval <= 0 {
		cfg.StatusInterval = 10 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.ReadTimeout <= 0 {
		// The panel pings every ~55s. Two missed pings means the read side is
		// half-open and should be torn down for reconnect.
		cfg.ReadTimeout = 150 * time.Second
	}
	if cfg.BackoffInitial <= 0 {
		cfg.BackoffInitial = time.Second
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = 60 * time.Second
	}
	const maxInterval = 24 * time.Hour
	cfg.StatusInterval = min(maxInterval, max(cfg.StatusInterval, time.Second))
	cfg.HandshakeTimeout = min(cfg.HandshakeTimeout, maxInterval)
	cfg.ReadTimeout = min(cfg.ReadTimeout, maxInterval)
	cfg.BackoffMax = min(cfg.BackoffMax, maxInterval)
	cfg.BackoffInitial = min(cfg.BackoffInitial, cfg.BackoffMax)
	return &WSClient{
		wsURL:    wsURL,
		token:    token,
		nodeID:   nodeID,
		cfg:      cfg,
		onEvent:  onEvent,
		onStatus: onStatus,
		onPing:   onPing,
	}
}

func (w *WSClient) IsConnected() bool { return w.session.Load() != nil }

// SetStatusAck installs a confirmation callback before Run. A status sample
// only advances the rejection cursor after a successful wire write.
func (w *WSClient) SetStatusAck(fn func(uint64)) { w.onStatusAck = fn }

// SetIdentity is called before Run starts, once the kernel is available.
func (w *WSClient) SetIdentity(instanceID, hostname, agentVersion, coreType, coreVersion string) {
	w.cfg.InstanceID, w.cfg.Hostname, w.cfg.AgentVersion = instanceID, hostname, agentVersion
	w.cfg.CoreType, w.cfg.CoreVersion = coreType, coreVersion
}

func redactURLString(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Opaque != "" {
		return "[REDACTED]"
	}
	u.User, u.Fragment = nil, ""
	q := u.Query()
	for key := range q {
		if sensitiveQueryKey(key) {
			q.Set(key, "[REDACTED]")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (w *WSClient) notifyStatus(connected bool) {
	if w.onStatus != nil {
		w.onStatus(WSStatusChange{Connected: connected})
	}
}

// Run connects and reconnects until ctx is cancelled.
func (w *WSClient) Run(ctx context.Context) {
	backoff := w.cfg.BackoffInitial
	for {
		start := time.Now()
		err := w.connect(ctx)

		wasConnected := w.session.Swap(nil) != nil
		if wasConnected {
			w.notifyStatus(false)
		}

		if err != nil {
			nlog.Core().Warn("ws disconnected", "error", err)
			if !wasConnected {
				w.notifyStatus(false)
			}
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		// Reset backoff if the connection was up for a meaningful duration.
		if time.Since(start) > 2*time.Minute {
			backoff = w.cfg.BackoffInitial
		}

		// Apply exponential backoff with jitter to prevent thundering herd.
		var jitter time.Duration
		if bound := int64(backoff / 5); bound > 0 {
			jitter = time.Duration(rand.Int63n(bound))
		}
		wait := backoff + jitter

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < w.cfg.BackoffMax {
			backoff = min(backoff*2, w.cfg.BackoffMax)
		}
	}
}

func (w *WSClient) connect(ctx context.Context) error {
	u, err := url.Parse(w.wsURL)
	if err != nil {
		return fmt.Errorf("parse ws url: %w", sanitizeHTTPError(err))
	}
	q := u.Query()
	q.Set("token", w.token)
	if w.cfg.MachineID > 0 {
		q.Set("machine_id", strconv.Itoa(w.cfg.MachineID))
	} else {
		q.Set("node_id", strconv.Itoa(w.nodeID))
	}
	q.Set("instance_id", w.cfg.InstanceID)
	hostname := []rune(w.cfg.Hostname)
	q.Set("hostname", string(hostname[:min(len(hostname), 64)]))
	q.Set("ver", w.cfg.AgentVersion)
	q.Set("core", w.cfg.CoreType)
	q.Set("core_ver", w.cfg.CoreVersion)
	u.RawQuery = q.Encode()

	nlog.Core().Debug("ws connecting", "url", redactURLString(u.String()))

	// Gorilla uses DialContext for TCP but reads the Upgrade response with
	// a deadline. Bind cancellation to the parent context until DialContext
	// returns; its internal handshake timeout context is cancelled on success.
	var stopUpgrade func() bool
	dialer := websocket.Dialer{
		HandshakeTimeout: w.cfg.HandshakeTimeout,
		NetDialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(dialCtx, network, addr)
			if err == nil {
				stopUpgrade = context.AfterFunc(ctx, func() { raw.Close() })
			}
			return raw, err
		},
	}
	conn, _, err := dialer.DialContext(ctx, u.String(), nil)
	if stopUpgrade != nil {
		stopUpgrade()
	}
	if err != nil {
		return fmt.Errorf("dial: %w", sanitizeHTTPError(err))
	}
	defer conn.Close()

	// Also cover cancellation while reading auth or blocked in a write.
	// WriteControl and net.Conn deadline changes are safe concurrently with
	// the synchronous reader. Do not race gorilla's regular writer methods.
	finished := make(chan struct{})
	defer close(finished)
	stopClose := context.AfterFunc(ctx, func() {
		timeout := time.NewTimer(2 * time.Second)
		defer timeout.Stop()
		conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(500*time.Millisecond))
		conn.UnderlyingConn().SetReadDeadline(time.Now().Add(time.Second))
		select {
		case <-timeout.C:
			conn.Close()
		case <-finished:
		}
	})
	defer stopClose()

	conn.SetReadLimit(10 << 20) // 10MB max message size

	// Create the device-report wake channel and adopt any pending reports
	// BEFORE marking the connection as connected: the service reacts to the
	// connected notification by forcing a device snapshot, and that report
	// must have somewhere to land.
	devWake := make(chan struct{}, 1)
	w.devMu.Lock()
	w.devWake = devWake
	if len(w.devPending) > 0 {
		select {
		case devWake <- struct{}{}:
		default:
		}
	}
	w.devMu.Unlock()
	defer func() {
		w.devMu.Lock()
		w.devWake = nil
		w.devMu.Unlock()
	}()

	// Bound the auth handshake read so a silent server cannot block startup
	// forever.
	if err := conn.SetReadDeadline(time.Now().Add(w.cfg.HandshakeTimeout)); err != nil {
		return fmt.Errorf("set auth read deadline: %w", err)
	}

	// Read first message — expect auth.success or error
	var firstMsg wsMessage
	if err := conn.ReadJSON(&firstMsg); err != nil {
		return fmt.Errorf("read auth response: %w", sanitizeHTTPError(err))
	}
	nlog.Core().Debug("ws recv", "event", firstMsg.Event, "node_id", w.nodeID, "bytes", len(firstMsg.Data))

	if firstMsg.Event == "error" {
		// Auth errors may echo credentials.
		return fmt.Errorf("ws authentication failed")
	}

	// A failed writer can leave its synchronous reader in a slow callback.
	// Fence the session before reconnecting, including events already queued.
	connGen := w.activeGen.Add(1)
	defer w.activeGen.CompareAndSwap(connGen, connGen+1)
	current := func() bool { return ctx.Err() == nil && w.activeGen.Load() == connGen }
	writeCh := make(chan wsMessage, 16)
	w.session.Store(&wsSession{writeCh: writeCh})
	w.notifyStatus(true)
	if firstMsg.Event != "auth.success" {
		// Legacy panels may send a data event before auth.success.
		w.handleSessionMessage(firstMsg, current)
	}
	reportTicker := time.NewTicker(max(w.cfg.StatusInterval, time.Second))
	defer reportTicker.Stop()
	var pendingStatus <-chan map[string]any

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			// Reset the read deadline on every iteration: any message (including
			// the panel's periodic ping) proves the read side is alive. If no
			// message arrives for ReadTimeout the connection is treated as
			// half-open and torn down so Run() can reconnect.
			conn.SetReadDeadline(time.Now().Add(w.cfg.ReadTimeout))
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			nlog.Core().Debug("ws recv", "event", msg.Event, "node_id", w.nodeID, "bytes", len(msg.Data))
			w.handleSessionMessage(msg, current)
			if msg.Event == "ping" {
				select {
				case writeCh <- wsMessage{Event: "pong"}:
				default:
					nlog.Core().Warn("ws write channel full, skipping pong")
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				conn.Close()
			}
			return nil

		case err := <-errCh:
			return fmt.Errorf("read: %w", sanitizeHTTPError(err))

		case <-reportTicker.C:
			// At most one pending sample. Slow collection cannot hold the socket
			// open on shutdown or enqueue a second frame against the same cursor.
			if pendingStatus == nil && w.onPing != nil && w.sampling.CompareAndSwap(false, true) {
				ready := make(chan map[string]any, 1)
				pendingStatus = ready
				go func() {
					defer w.sampling.Store(false)
					ready <- w.onPing()
				}()
			}
		case stats := <-pendingStatus:
			pendingStatus = nil
			if ctx.Err() != nil || stats == nil {
				continue
			}
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := w.writeStatus(stats, conn.WriteJSON); err != nil {
				return fmt.Errorf("write status: %w", sanitizeHTTPError(err))
			}

		case msg := <-writeCh:
			// Perform the actual network write asynchronously in this loop.
			nlog.Core().Debug("ws send", "event", msg.Event, "node_id", w.nodeID, "bytes", len(msg.Data))
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(msg); err != nil {
				return fmt.Errorf("write: %w", sanitizeHTTPError(err))
			}

		case <-devWake:
			// Drain all pending device reports. Pending reports are the
			// reliability-critical path: they are coalesced per node and never
			// silently dropped. A failed write restores the report so the next
			// connection retries it.
			for {
				pd := w.takePendingDevice()
				if pd == nil {
					break
				}
				nlog.Core().Debug("ws send", "event", pd.msg.Event, "node_id", w.nodeID, "bytes", len(pd.msg.Data))
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteJSON(pd.msg); err != nil {
					w.restorePendingDevice(pd)
					return fmt.Errorf("write device report: %w", sanitizeHTTPError(err))
				}
			}
		}
	}
}

func (w *WSClient) writeStatus(stats map[string]any, write func(any) error) error {
	data, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	msg := wsMessage{Event: "node.status", Data: data, Timestamp: time.Now().Unix()}
	nlog.Core().Debug("ws send", "event", msg.Event, "node_id", w.nodeID, "bytes", len(msg.Data))
	if err := write(msg); err != nil {
		return err
	}
	if total, ok := stats["policy_rejected_total"].(uint64); ok && w.onStatusAck != nil {
		w.onStatusAck(total)
	}
	return nil
}

func (w *WSClient) handleMessage(msg wsMessage) {
	w.handleSessionMessage(msg, nil)
}

func (w *WSClient) handleSessionMessage(msg wsMessage, current func() bool) {
	switch msg.Event {
	case "ping":
		nlog.Core().Debug("ws received ping")
	case "auth.success":
		nlog.Core().Debug("ws auth confirmed")
	case WSEventSyncUserKick:
		w.handleDataEvent(msg, nil)
	case WSEventSyncConfig, WSEventSyncUsers, WSEventSyncUserDelta, WSEventSyncDevices, WSEventSyncNodes:
		w.handleDataEvent(msg, current)
	default:
		nlog.Core().Debug("ws unknown event", "event", msg.Event)
	}
}

// A malformed snapshot needs a new pull, not an empty authorization list.
// The service coalesces these notifications without blocking the reader.
func (w *WSClient) requestResync(nodeID int, rediscover bool) {
	if w.onStatus != nil {
		w.onStatus(WSStatusChange{Connected: w.IsConnected(), NeedsResync: true, NeedsRediscovery: rediscover, NodeID: nodeID})
	}
}

// Keep numeric strings from legacy WS panels, but reject booleans, fractional
// IDs and malformed rows before weak decoding can coerce them into users.
func validRowFields(raw map[string]any, field string, requireUUID bool) bool {
	rows, ok := raw[field].([]any)
	if !ok {
		return false
	}
	for _, value := range rows {
		row, _ := value.(map[string]any)
		if !normalizeWireID(row, "id") {
			return false
		}
		if requireUUID {
			if uuid, ok := row["uuid"].(string); !ok || strings.TrimSpace(uuid) == "" {
				return false
			}
		}
	}
	return true
}

func (w *WSClient) handleDataEvent(msg wsMessage, current func() bool) {
	event := WSEvent{Type: msg.Event, IsCurrent: current}

	// Helper to unmarshal and decode with weak Typing
	decodeData := func(data []byte, target interface{}) error {
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		if !normalizeWireID(raw, "node_id") {
			return fmt.Errorf("invalid node ID")
		}
		switch target.(type) {
		case *syncUsersPayload, *syncUserDeltaPayload:
			// Keep the destination for a targeted retry even when a bad row
			// prevents the full decoder from filling out its result.
			switch id := raw["node_id"].(type) {
			case float64:
				event.NodeID = int(id)
			case int:
				event.NodeID = id
			}
			if !validRowFields(raw, "users", msg.Event == WSEventSyncUsers || raw["action"] != "remove") {
				return fmt.Errorf("invalid users")
			}
		case *syncNodesPayload:
			if !validRowFields(raw, "nodes", false) {
				return fmt.Errorf("invalid nodes")
			}
		}
		return decodeWeakRaw(raw, target)
	}

	switch msg.Event {
	case WSEventSyncUserKick:
		var p struct {
			UUID   string          `json:"uuid"`
			UserID int             `json:"user_id"`
			NodeID json.RawMessage `json:"node_id"`
		}
		if err := json.Unmarshal(msg.Data, &p); err != nil || p.UserID <= 0 || strings.TrimSpace(p.UUID) == "" {
			nlog.Core().Warn("ws: invalid kick payload")
			return
		}
		if len(p.NodeID) > 0 {
			if err := json.Unmarshal(p.NodeID, &event.NodeID); err != nil || event.NodeID <= 0 {
				return
			}
		} else if w.cfg.MachineID > 0 {
			return
		} else {
			event.NodeID = w.nodeID
		}
		if w.cfg.MachineID <= 0 && w.nodeID > 0 && event.NodeID != w.nodeID {
			return
		}
		event.UserID, event.UUID = p.UserID, strings.TrimSpace(p.UUID)

	case WSEventSyncConfig:
		nlog.Core().Debug("ws sync config event received")
		var envelope map[string]any
		if json.Unmarshal(msg.Data, &envelope) != nil {
			return
		}
		outerID, ok := configNodeID(envelope)
		if !ok {
			return
		}
		raw, _ := envelope["config"].(map[string]any)
		boundID := w.nodeID
		if w.cfg.MachineID > 0 {
			boundID = 0
		}
		cfg, err := decodeNodeConfig(raw, outerID, boundID)
		if err != nil {
			var decodeErr *ConfigDecodeError
			if !errors.As(err, &decodeErr) || decodeErr.NodeID <= 0 {
				return
			}
			if p := decodeErr.Policy; p != nil && (p.Invalid || p.Enforce) {
				w.requestResync(decodeErr.NodeID, false)
				return
			}
			event.NodeID, event.ConfigErr = decodeErr.NodeID, decodeErr
		} else {
			event.NodeID, event.Config = cfg.NodeID, cfg
		}

	case WSEventSyncUsers:
		nlog.Core().Debug("ws sync users event received")
		var p syncUsersPayload
		if err := decodeData(msg.Data, &p); err != nil {
			w.requestResync(event.NodeID, false)
			return
		}
		users, err := normalizeUsers(p.Users, false)
		if err != nil {
			w.requestResync(event.NodeID, false)
			return
		}
		event.Users = users
		event.NodeID = p.NodeID

	case WSEventSyncUserDelta:
		var p syncUserDeltaPayload
		if err := decodeData(msg.Data, &p); err != nil || (p.Action != "remove" && p.Action != "add") || len(p.Users) == 0 {
			w.requestResync(event.NodeID, false)
			return
		}
		users, err := normalizeUsers(p.Users, p.Action == "remove")
		if err != nil {
			w.requestResync(event.NodeID, false)
			return
		}
		event.DeltaAction = p.Action
		event.DeltaUsers = users
		event.NodeID = p.NodeID

	case WSEventSyncDevices:
		nlog.Core().Debug("ws sync devices event received")
		var p syncDevicesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload")
			return
		}
		event.DeviceUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncNodes:
		nlog.Core().Info("ws sync nodes event received (machine node list changed)")
		var p syncNodesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			w.requestResync(0, true)
			return
		}
		nodes, err := normalizeMachineNodes(p.Nodes)
		if err != nil {
			w.requestResync(0, true)
			return
		}
		event.Nodes = nodes
	}

	if current == nil || current() {
		w.onEvent(event)
	}
}

// SendDeviceReport sends local device snapshot to panel via WS.
func (w *WSClient) SendDeviceReport(devices map[int][]string) {
	w.SendDeviceReportForNode(0, devices)
}

// SendDeviceReportForNode sends a device report tagged with a specific node_id.
// nodeID == 0 omits the field (legacy single-node mode).
func (w *WSClient) SendDeviceReportForNode(nodeID int, devices map[int][]string) {
	w.TrySendDeviceReportForNode(nodeID, devices)
}

func (w *WSClient) TrySendDeviceReport(devices map[int][]string) bool {
	return w.TrySendDeviceReportForNode(0, devices)
}

// A successful enqueue hands retry responsibility to the coalescing queue.
func (w *WSClient) TrySendDeviceReportForNode(nodeID int, devices map[int][]string) bool {
	if !w.IsConnected() {
		return false
	}

	var payload interface{}
	if nodeID > 0 {
		payload = map[string]interface{}{"node_id": nodeID, "devices": devices}
	} else {
		payload = devices
	}

	d, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	msg := wsMessage{
		Event:     WSEventReportDevices,
		Data:      d,
		Timestamp: time.Now().Unix(),
	}

	// Coalesce (latest wins) and let the connect loop retry instead of
	// silently dropping the report under write backpressure.
	w.enqueueDeviceReport(nodeID, &msg)
	return true
}

// enqueueDeviceReport stores the latest pending report for a node and wakes
// the connect write loop. Reports are coalesced per node: only the newest
// snapshot for each node survives, which is correct because the panel treats
// report.devices as a full-state replacement.
func (w *WSClient) enqueueDeviceReport(nodeID int, msg *wsMessage) {
	w.devMu.Lock()
	defer w.devMu.Unlock()
	if w.devPending == nil {
		w.devPending = make(map[int]*pendingDevice)
	}
	w.devPending[nodeID] = &pendingDevice{nodeID: nodeID, msg: msg}
	if w.devWake != nil {
		select {
		case w.devWake <- struct{}{}:
		default:
		}
	}
}

// takePendingDevice removes and returns one pending report, or nil when none
// are queued.
func (w *WSClient) takePendingDevice() *pendingDevice {
	w.devMu.Lock()
	defer w.devMu.Unlock()
	for nodeID, pd := range w.devPending {
		delete(w.devPending, nodeID)
		return pd
	}
	return nil
}

// restorePendingDevice puts a failed report back so it is retried on the next
// connection. A newer report for the same node (if any) is kept.
func (w *WSClient) restorePendingDevice(pd *pendingDevice) {
	if pd == nil {
		return
	}
	w.devMu.Lock()
	defer w.devMu.Unlock()
	if w.devPending == nil {
		w.devPending = make(map[int]*pendingDevice)
	}
	if _, exists := w.devPending[pd.nodeID]; !exists {
		w.devPending[pd.nodeID] = pd
	}
}

// SendNodeStatus sends a node.status event with the given node_id (machine mode).
func (w *WSClient) SendNodeStatus(nodeID int, stats map[string]interface{}) {
	session := w.session.Load()
	if session == nil || stats == nil {
		return
	}
	if nodeID > 0 {
		stats = maps.Clone(stats)
		stats["node_id"] = nodeID
	}
	data, _ := json.Marshal(stats)
	msg := wsMessage{
		Event:     "node.status",
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
	select {
	case session.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping node status")
	}
}

// SendRaw sends a raw message to the panel via WebSocket.
func (w *WSClient) SendRaw(event string, data json.RawMessage) {
	session := w.session.Load()
	if session == nil {
		return
	}

	msg := wsMessage{
		Event:     event,
		Data:      bytes.Clone(data),
		Timestamp: time.Now().Unix(),
	}

	select {
	case session.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping raw message", "event", event)
	}
}
