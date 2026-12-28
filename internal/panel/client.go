package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/go-viper/mapstructure/v2"
)

var (
	// ErrInvalidConfig marks local response errors. User revocations still
	// need to be polled when a panel returns a malformed config.
	ErrInvalidConfig = errors.New("invalid config")
	sharedTransport  = &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	trafficMapPool = sync.Pool{New: func() interface{} { return make(map[string][2]int64) }}
	aliveMapPool   = sync.Pool{New: func() interface{} { return make(map[string][]string) }}
	onlineMapPool  = sync.Pool{New: func() interface{} { return make(map[string]int) }}
)

// Client communicates with the Xboard panel API.
// When machineID > 0 the client uses machine-level authentication
// (machine_id + token) instead of the legacy (token + node_type) scheme.
type Client struct {
	baseURL    string
	token      string
	nodeID     int
	nodeType   string
	machineID  int
	httpClient *http.Client

	// etagMu guards the cached ETags: the service invalidates the users ETag
	// from its event loop while a pull goroutine reads and updates it.
	etagMu     sync.Mutex
	configETag string
	userETag   string

	apiSuccess atomic.Uint64
	apiFailure atomic.Uint64
}

// NewClient creates a new panel API client.
func NewClient(cfg config.PanelConfig) *Client {
	return &Client{
		baseURL:   strings.TrimRight(cfg.URL, "/"),
		token:     cfg.Token,
		nodeID:    cfg.NodeID,
		nodeType:  cfg.NodeType,
		machineID: cfg.MachineID,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: sharedTransport,
		},
	}
}

// ForNode returns a new client bound to a specific node_id, sharing the
// same base URL, auth and HTTP transport. ETags and metric counters start fresh.
func (c *Client) ForNode(nodeID int) *Client {
	return &Client{
		baseURL:    c.baseURL,
		token:      c.token,
		nodeID:     nodeID,
		nodeType:   c.nodeType,
		machineID:  c.machineID,
		httpClient: c.httpClient,
	}
}

// ResetConfigETag clears the cached config ETag so the next GetConfig call
// returns a full response instead of 304. Used by machine mode after a
// pre-fetch to probe the transport type.
func (c *Client) ResetConfigETag() {
	c.etagMu.Lock()
	c.configETag = ""
	c.etagMu.Unlock()
}

// ResetUserETag clears the cached users ETag so the next GetUsers call
// returns the full list instead of 304. The service calls it after applying a
// WS user event: the local user set then no longer matches the snapshot the
// ETag describes, and the panel set may return to that snapshot (ABA).
func (c *Client) ResetUserETag() {
	c.etagMu.Lock()
	c.userETag = ""
	c.etagMu.Unlock()
}

func (c *Client) cachedETag(etag *string) string {
	c.etagMu.Lock()
	defer c.etagMu.Unlock()
	return *etag
}

func (c *Client) storeETag(etag *string, value string) {
	if value == "" {
		return
	}
	c.etagMu.Lock()
	*etag = value
	c.etagMu.Unlock()
}

// Handshake calls the new v2 API to get WS config + initial data in one shot.
func (c *Client) Handshake() (*HandshakeResponse, error) {
	return c.HandshakeContext(context.Background())
}

func (c *Client) HandshakeContext(ctx context.Context) (*HandshakeResponse, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v2/server/handshake", nil, "")
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("handshake status %d", resp.StatusCode)
	}

	var hs HandshakeResponse
	if err := readBoundedJSON(resp.Body, 4<<20, &hs); err != nil {
		return nil, fmt.Errorf("decode handshake: %w", err)
	}
	return &hs, nil
}

// Report sends consolidated traffic + alive + status data to the panel.
// The optional metrics map allows the node to submit richer telemetry
// (active connections, per-core CPU, GC stats, limiter hits, etc.)
// without changing the core schema of status.
func (c *Client) Report(traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	return c.ReportContext(context.Background(), traffic, alive, online, cpu, mem, swap, disk, metrics)
}

func (c *Client) ReportContext(ctx context.Context, traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
) error {
	payload := make(map[string]interface{})

	if len(traffic) > 0 {
		t := trafficMapPool.Get().(map[string][2]int64)
		for uid, d := range traffic {
			t[strconv.Itoa(uid)] = d
		}
		payload["traffic"] = t
		defer func() {
			for k := range t {
				delete(t, k)
			}
			trafficMapPool.Put(t)
		}()
	}

	if alive != nil {
		a := aliveMapPool.Get().(map[string][]string)
		for uid, ips := range alive {
			a[strconv.Itoa(uid)] = ips
		}
		payload["alive"] = a
		defer func() {
			for k := range a {
				delete(a, k)
			}
			aliveMapPool.Put(a)
		}()
	}

	if len(online) > 0 {
		o := onlineMapPool.Get().(map[string]int)
		for uid, count := range online {
			o[strconv.Itoa(uid)] = count
		}
		payload["online"] = o
		defer func() {
			for k := range o {
				delete(o, k)
			}
			onlineMapPool.Put(o)
		}()
	}

	status := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	payload["status"] = status

	if len(metrics) > 0 {
		payload["metrics"] = metrics
		if id, ok := metrics["instance_id"].(string); ok && id != "" {
			payload["instance_id"] = id
		}
	}

	return c.postJSON(ctx, "/api/v2/server/report", payload)
}

// extractDevicePolicy runs before legacy weak conversion on REST and WS.
// It removes the field so mapstructure can never coerce strings into "true"
// or truncate a fractional threshold.
func extractDevicePolicy(raw map[string]any) *DeviceLimitPolicy {
	value, present := raw["device_limit_policy"]
	for key := range raw {
		if strings.EqualFold(key, "device_limit_policy") {
			delete(raw, key)
		}
	}
	if !present {
		return nil
	}
	obj, _ := value.(map[string]any)
	enforce, validEnforce := obj["enforce"].(bool)
	apply, validApply := obj["apply_to_unlimited"].(bool)
	mode, _ := obj["trigger_mode"].(string)
	hash, _ := obj["policy_hash"].(string)
	integer := func(key string, low, high int) (int, bool) {
		n, ok := obj[key].(float64)
		return int(n), ok && n >= float64(low) && n <= float64(high) && n == float64(int(n))
	}
	grace, validGrace := integer("grace", 0, 100)
	minimum, validMin := integer("min_trigger", 0, 1000)
	fixed, validFixed := integer("fixed_threshold", 1, 1000)
	policy := &DeviceLimitPolicy{Enforce: enforce, TriggerMode: mode, Grace: grace, MinTrigger: minimum,
		FixedThreshold: fixed, ApplyToUnlimited: apply, PolicyHash: hash}
	if !validEnforce || !validApply || !validGrace || !validMin || !validFixed ||
		(mode != "plan_grace" && mode != "fixed") || hash != policy.CanonicalHash() {
		if validEnforce && !enforce {
			nlog.Core().Warn("malformed device policy, honoring explicit disable")
			return &DeviceLimitPolicy{}
		}
		nlog.Core().Warn("malformed device limit policy, retaining previous policy")
		return &DeviceLimitPolicy{Invalid: true}
	}
	return policy
}

// Routing must not silently coerce a boolean or a fractional ID into
// another node's identifier. Keep decimal strings from older panels.
func normalizeWireID(raw map[string]any, key string) bool {
	v, present := raw[key]
	if !present {
		return true
	}
	switch id := v.(type) {
	case float64:
		return id == float64(int(id))
	case string:
		n, err := strconv.Atoi(id)
		if err != nil {
			return false
		}
		raw[key] = n
		return true
	default:
		return false
	}
}

// ConfigDecodeError is returned only after validating the complete envelope
// and routing identity. The core failed conversion, but callers can still
// honor an explicit disable or a missing-policy rollback.
type ConfigDecodeError struct {
	NodeID int
	Policy *DeviceLimitPolicy
}

func (*ConfigDecodeError) Error() string { return "invalid config: invalid field type" }
func (*ConfigDecodeError) Unwrap() error { return ErrInvalidConfig }

// Resolve raw IDs before weak conversion. A case-variant field would also
// be matched by mapstructure and must not bypass identity validation.
func configNodeID(raw map[string]any) (int, bool) {
	for key := range raw {
		if key != "node_id" && strings.EqualFold(key, "node_id") {
			return 0, false
		}
	}
	if !normalizeWireID(raw, "node_id") {
		return 0, false
	}
	switch id := raw["node_id"].(type) {
	case float64:
		return int(id), id >= 0
	case int:
		return id, id >= 0
	default:
		return 0, true // omitted by legacy panels
	}
}

func decodeNodeConfig(raw map[string]any, outerID, boundID int) (*NodeConfig, error) {
	proto, ok := raw["protocol"].(string)
	id, valid := configNodeID(raw)
	if !ok || strings.TrimSpace(proto) == "" || !valid || outerID < 0 || id > 0 && outerID > 0 && id != outerID {
		return nil, fmt.Errorf("%w: invalid protocol or node ID", ErrInvalidConfig)
	}
	if id == 0 {
		id = outerID
	}
	if boundID > 0 && id > 0 && boundID != id {
		return nil, fmt.Errorf("%w: wrong node ID", ErrInvalidConfig)
	}
	if id == 0 {
		id = boundID
	}
	policy := extractDevicePolicy(raw)
	// An omitted certificate object can identify an external TLS terminator.
	// Explicit null (including a case variant matched by the weak decoder)
	// is an invalid candidate, never permission to start a plaintext origin.
	certProvided := false
	for key, v := range raw {
		if strings.EqualFold(key, "cert_config") {
			if v == nil || certProvided {
				return nil, &ConfigDecodeError{NodeID: id, Policy: policy}
			}
			certProvided = true
		}
	}
	var cfg NodeConfig
	if err := decodeWeakRaw(raw, &cfg); err != nil || (certProvided && cfg.CertConfig == nil) {
		return nil, &ConfigDecodeError{NodeID: id, Policy: policy}
	}
	cfg.NodeID = id
	cfg.DeviceLimitPolicy = policy
	return &cfg, nil
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, _ := mapstructure.NewDecoder(config)
	return decoder.Decode(input)
}

// configPath returns the API path for config fetching.
// Machine mode uses the v2 endpoint; legacy mode uses the v1 UniProxy endpoint.
func (c *Client) configPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/config"
	}
	return "/api/v1/server/UniProxy/config"
}

// userPath returns the API path for user fetching.
func (c *Client) userPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/user"
	}
	return "/api/v1/server/UniProxy/user"
}

// GetConfig fetches node configuration. Returns nil if not modified (304).
func (c *Client) GetConfig() (*NodeConfig, error) {
	return c.GetConfigContext(context.Background())
}

func (c *Client) GetConfigContext(ctx context.Context) (*NodeConfig, error) {
	resp, err := c.doRequest(ctx, "GET", c.configPath(), nil, c.cachedETag(&c.configETag))
	if err != nil {
		return nil, fmt.Errorf("get config: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var raw map[string]interface{}
	if err := readBoundedJSON(resp.Body, 8<<20, &raw); err != nil {
		if errors.Is(err, errInvalidJSON) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		return nil, fmt.Errorf("read config: %w", err)
	}

	cfg, err := decodeNodeConfig(raw, 0, c.nodeID)
	if err != nil {
		return nil, err
	}
	c.storeETag(&c.configETag, resp.Header.Get("ETag"))
	return cfg, nil
}

// GetUsers fetches available users. Returns nil if not modified (304).
func (c *Client) GetUsers() ([]User, error) {
	return c.GetUsersContext(context.Background())
}

func (c *Client) GetUsersContext(ctx context.Context) ([]User, error) {
	resp, err := c.doRequest(ctx, "GET", c.userPath(), nil, c.cachedETag(&c.userETag))
	if err != nil {
		return nil, fmt.Errorf("get users: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var usersResp UsersResponse
	if err := readBoundedJSON(resp.Body, 64<<20, &usersResp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	usersResp.Users, err = normalizeUsers(usersResp.Users, false)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	c.storeETag(&c.userETag, resp.Header.Get("ETag"))
	return usersResp.Users, nil
}

// PushTraffic submits per-user traffic data
func (c *Client) PushTraffic(data map[int][2]int64) error {
	return c.PushTrafficContext(context.Background(), data)
}

func (c *Client) PushTrafficContext(ctx context.Context, data map[int][2]int64) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, traffic := range data {
		payload[strconv.Itoa(uid)] = traffic
	}
	return c.postJSON(ctx, "/api/v1/server/UniProxy/push", payload)
}

// PushAlive submits online user IPs
func (c *Client) PushAlive(data map[int][]string) error {
	return c.PushAliveContext(context.Background(), data)
}

func (c *Client) PushAliveContext(ctx context.Context, data map[int][]string) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, ips := range data {
		payload[strconv.Itoa(uid)] = ips
	}
	return c.postJSON(ctx, "/api/v1/server/UniProxy/alive", payload)
}

// PushStatus submits system status to the panel
func (c *Client) PushStatus(cpu float64, mem, swap, disk [2]uint64) error {
	return c.PushStatusContext(context.Background(), cpu, mem, swap, disk)
}

func (c *Client) PushStatusContext(ctx context.Context, cpu float64, mem, swap, disk [2]uint64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	return c.postJSON(ctx, "/api/v1/server/UniProxy/status", payload)
}

// ResetETags clears cached ETags, forcing full responses
func (c *Client) ResetETags() {
	c.etagMu.Lock()
	c.configETag = ""
	c.userETag = ""
	c.etagMu.Unlock()
}

// GetMachineNodes fetches the list of active nodes bound to this machine.
func (c *Client) GetMachineNodes() (*MachineNodesResponse, error) {
	return c.GetMachineNodesContext(context.Background())
}

func (c *Client) GetMachineNodesContext(ctx context.Context) (*MachineNodesResponse, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v2/server/machine/nodes", nil, "")
	if err != nil {
		return nil, fmt.Errorf("get machine nodes: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("machine nodes status %d", resp.StatusCode)
	}

	var out MachineNodesResponse
	if err := readBoundedJSON(resp.Body, 4<<20, &out); err != nil {
		return nil, fmt.Errorf("decode machine nodes: %w", err)
	}
	out.Nodes, err = normalizeMachineNodes(out.Nodes)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &out, nil
}

// ReportMachineStatus sends machine-level load metrics to the panel.
// netIn/netOut are bytes/sec; negative values mean "unavailable" (first sample).
func (c *Client) ReportMachineStatus(cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64) error {
	return c.ReportMachineStatusContext(context.Background(), cpu, mem, swap, disk, netIn, netOut)
}

func (c *Client) ReportMachineStatusContext(ctx context.Context, cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	if netIn >= 0 && netOut >= 0 {
		payload["net"] = map[string]interface{}{"in_speed": netIn, "out_speed": netOut}
	}
	return c.postJSON(ctx, "/api/v2/server/machine/status", payload)
}

// injectAuth writes authentication fields into a payload map.
func (c *Client) injectAuth(m map[string]interface{}) {
	m["token"] = c.token
	if c.machineID > 0 {
		m["machine_id"] = c.machineID
		if c.nodeID > 0 {
			m["node_id"] = c.nodeID
		}
	} else {
		m["node_id"] = c.nodeID
		if c.nodeType != "" {
			m["node_type"] = c.nodeType
		}
	}
}

// authQuery builds URL query parameters for GET requests.
func (c *Client) authQuery() url.Values {
	q := url.Values{}
	q.Set("token", c.token)
	if c.machineID > 0 {
		q.Set("machine_id", strconv.Itoa(c.machineID))
		if c.nodeID > 0 {
			q.Set("node_id", strconv.Itoa(c.nodeID))
		}
	} else {
		q.Set("node_id", strconv.Itoa(c.nodeID))
		if c.nodeType != "" {
			q.Set("node_type", c.nodeType)
		}
	}
	return q
}

// postJSON marshals a map payload (with auth fields injected) and POSTs it.
func (c *Client) postJSON(ctx context.Context, path string, payload map[string]interface{}) error {
	c.injectAuth(payload)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", path, body, "")
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	fullURL := c.baseURL + path

	var bodyReader io.Reader
	if method == "GET" {
		fullURL += "?" + c.authQuery().Encode()
	} else if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		authOnly := make(map[string]interface{})
		c.injectAuth(authOnly)
		merged, _ := json.Marshal(authOnly)
		bodyReader = bytes.NewReader(merged)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	nlog.Core().Debug("panel request", "method", method, "path", path)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return nil, sanitizeHTTPError(err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.apiSuccess.Add(1)
	} else {
		c.apiFailure.Add(1)
	}

	nlog.Core().Debug("panel response", "method", method, "path", path, "status", resp.StatusCode)
	return resp, nil
}

var errInvalidJSON = errors.New("invalid JSON response")

// Read at most limit+1 decompressed bytes. Unmarshal also rejects trailing
// junk and additional documents. A read error is a transport failure.
func readBoundedJSON(r io.Reader, limit int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return sanitizeHTTPError(err)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("%w: exceeds %d byte limit", errInvalidJSON, limit)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%w (%T)", errInvalidJSON, err)
	}
	return nil
}

// Advertise the failure class without formatting a raw URL, redirect
// response, proxy error or server-controlled text into a log message.
type transportError struct {
	cause error
}

func (e *transportError) Unwrap() error { return e.cause }
func (e *transportError) Timeout() bool {
	var timeout interface{ Timeout() bool }
	return errors.As(e.cause, &timeout) && timeout.Timeout()
}
func (e *transportError) Error() string {
	switch {
	case errors.Is(e.cause, context.Canceled):
		return context.Canceled.Error()
	case errors.Is(e.cause, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	}
	return fmt.Sprintf("transport error (%T)", e.cause)
}

func sensitiveQueryKey(key string) bool {
	switch strings.ToLower(key) {
	case "token", "secret", "key", "password":
		return true
	}
	return false
}

func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		clean := *ue
		clean.URL = ""
		if u, parseErr := url.Parse(ue.URL); parseErr == nil && u.Opaque == "" {
			u.User, u.Fragment = nil, ""
			query := u.Query()
			for key := range query {
				if sensitiveQueryKey(key) {
					query.Del(key)
				}
			}
			u.RawQuery = query.Encode()
			clean.URL = u.String()
		}
		clean.Err = &transportError{cause: ue.Err}
		return &clean
	}
	return &transportError{cause: err}
}

// drainAndClose reads any remaining bytes (up to 512B) and closes the body.
// This allows the HTTP transport to reuse the underlying TCP connection.
func drainAndClose(body io.ReadCloser) {
	io.CopyN(io.Discard, body, 512)
	body.Close()
}

// APIMetrics holds aggregated API call statistics.
type APIMetrics struct {
	Success uint64
	Failure uint64
}

// SnapshotMetrics returns a snapshot of API metrics.
func (c *Client) SnapshotMetrics() APIMetrics {
	return APIMetrics{
		Success: c.apiSuccess.Load(),
		Failure: c.apiFailure.Load(),
	}
}
