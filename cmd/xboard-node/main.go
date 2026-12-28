package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cedar2025/xboard-node/internal/audit"
	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/machine"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/service"
)

var (
	version         = "dev"
	buildTime       = "unknown"
	initialGOGC     = readGOGC()
	initialMemLimit = debug.SetMemoryLimit(-1)
)

// debug.SetGCPercent returns the previous value. Restore it immediately.
func readGOGC() int {
	old := debug.SetGCPercent(-1)
	debug.SetGCPercent(old)
	return old
}

func main() {
	configPath := flag.String("c", "config.yml", "config file path")
	showVersion := flag.Bool("v", false, "show version")
	flag.Parse()
	if *showVersion {
		fmt.Printf("xboard-node %s (built %s)\n", version, buildTime)
		return
	}
	audit.Version = version
	root, err := config.LoadRoot(*configPath)
	if err == nil {
		err = runWithReload(root, *configPath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "startup failed: %v\n", err)
		os.Exit(1)
	}
}

type healthProbe func() (running, waiting, failed, wsConnected int)

type nodeHealthRegistry struct {
	mu        sync.RWMutex
	startedAt time.Time
	probes    []healthProbe
}

func (r *nodeHealthRegistry) reset(count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.startedAt = time.Now()
	r.probes = make([]healthProbe, count)
}

func (r *nodeHealthRegistry) set(index int, probe healthProbe) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probes[index] = probe
}

type readiness struct {
	Status    string `json:"status"`
	Total     int    `json:"total_nodes"`
	Running   int    `json:"running_nodes"`
	Waiting   int    `json:"waiting_nodes"`
	Failed    int    `json:"failed_nodes"`
	Connected int    `json:"ws_connected_nodes"`
}

func (r *nodeHealthRegistry) snapshot() (readiness, int) {
	r.mu.RLock()
	probes := append([]healthProbe(nil), r.probes...)
	started := r.startedAt
	r.mu.RUnlock()
	s := readiness{Status: "ready"}
	for _, probe := range probes {
		if probe == nil {
			s.Waiting++
			continue
		}
		running, waiting, failed, connected := probe()
		s.Running += running
		s.Waiting += waiting
		s.Failed += failed
		s.Connected += connected
	}
	s.Total = s.Running + s.Waiting + s.Failed
	if s.Failed != 0 {
		s.Status = "degraded"
		if s.Total == s.Failed && time.Since(started) > time.Minute {
			return s, http.StatusServiceUnavailable
		}
	}
	return s, http.StatusOK
}

func newHealthServer(listenAddr string, reg *nodeHealthRegistry) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		state, code := reg.snapshot()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(state)
	})
	return &http.Server{Addr: listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

type healthListener struct {
	server   *http.Server
	listener net.Listener
}

// Bind first so a bad reload cannot take down the existing health endpoint.
// The empty address disables it, including the remembered address.
func (h *healthListener) replace(addr string, reg *nodeHealthRegistry) error {
	if h.server != nil && h.server.Addr == addr {
		return nil
	}
	var next healthListener
	if addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("health check listener: %w", err)
		}
		srv := newHealthServer(addr, reg)
		next = healthListener{server: srv, listener: ln}
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				nlog.Core().Warn("health check server stopped", "error", err)
			}
		}()
	}
	if h.server != nil {
		h.server.Close()
		// Close also when Serve hasn't registered the listener yet.
		h.listener.Close()
	}
	*h = next
	return nil
}

func healthAddress(instances []*config.Config) string {
	for _, c := range instances {
		if c.HealthPort > 0 {
			return fmt.Sprintf(":%d", c.HealthPort)
		}
	}
	return ""
}

// Cold starts leave per-node failures to the supervisor. Only a replacement
// must pass every local node check before stopping an existing generation.
func startupLayout(root *config.RootConfig) ([]*config.Config, error) {
	instances, err := root.NormalizeInstances()
	if err != nil {
		return nil, err
	}
	if err := config.ValidateStartupLayout(instances); err != nil {
		return nil, err
	}
	if limit := instances[0].Runtime.GoMemLimit; limit != "" {
		if _, err := parseMemLimit(limit); err != nil {
			return nil, err
		}
	}
	for _, cfg := range instances {
		cfg.AgentVersion = version
	}
	return instances, nil
}

func preflight(root *config.RootConfig) ([]*config.Config, error) {
	instances, err := startupLayout(root)
	if err != nil {
		return nil, err
	}
	for _, cfg := range instances {
		for _, node := range cfg.ExpandNodes() {
			if err := preflightNode(node); err != nil {
				return nil, fmt.Errorf("instance %s node %d: %w", cfg.InstanceID, node.Panel.NodeID, err)
			}
		}
	}
	return instances, nil
}

// Inspect only local inputs. The panel determines the protocol later for
// managed nodes, so only a standalone listener can require TLS here.
func preflightNode(node *config.Config) error {
	requireTLS := false
	if node.IsStandalone() {
		spec, err := model.NodeSpecFromStandaloneValidated(node)
		if err != nil {
			return err
		}
		if err := service.ValidateStandaloneCandidate(spec, node.Kernel, model.UserSpecsFromStandalone(node)); err != nil {
			return err
		}
		requireTLS = service.RequiresCertificate(spec)
	}
	return cert.Preflight(node.Cert, requireTLS)
}

// A single watcher producer publishes the newest configuration even while
// teardown of the previous generation is still in progress.
func queueReload(ch chan *config.RootConfig, root *config.RootConfig) {
	select {
	case ch <- root:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	ch <- root
}

func runWithReload(root *config.RootConfig, path string) error {
	instances, err := startupLayout(root)
	if err != nil {
		return err
	}
	var health healthListener
	reg := &nodeHealthRegistry{}
	if err := health.replace(healthAddress(instances), reg); err != nil {
		return err
	}
	defer health.replace("", reg)

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		select {
		case <-ctx.Done():
			return
		case sig := <-signals:
			nlog.Core().Info("shutting down", "signal", sig)
			stop()
		}
		select {
		case <-signals:
			nlog.Core().Warn("second signal, forcing exit")
			os.Exit(1)
		case <-time.After(15 * time.Second):
			nlog.Core().Error("shutdown timed out after 15s, forcing exit")
			os.Exit(2)
		}
	}()

	reloadCh := make(chan *config.RootConfig, 1)
	watcher, err := config.WatchConfigRoot(ctx, path, func(next *config.RootConfig) {
		queueReload(reloadCh, next)
	}, root)
	if err != nil {
		nlog.Core().Warn("config watcher unavailable, hot-reload disabled", "error", err)
	} else {
		defer watcher.Stop()
	}

	for ctx.Err() == nil {
		config.InitLogger(instances[0].Log)
		applyRuntimeConfig(instances[0].Runtime)
		generation, cancel := context.WithCancel(ctx)
		errCh := make(chan error, 1)
		done := startGeneration(generation, instances, reg, errCh)
		instances = awaitReload(ctx, reloadCh, errCh, &health, reg)
		cancel()
		<-done
	}
	nlog.Core().Info("stopped")
	return nil
}

// A rejected candidate leaves the generation and its health listener intact.
func awaitReload(ctx context.Context, reloadCh <-chan *config.RootConfig, errCh <-chan error, health *healthListener, reg *nodeHealthRegistry) []*config.Config {
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			nlog.Core().Error("node failed, retry scheduled", "error", err)
		case candidate := <-reloadCh:
			next, err := preflight(candidate)
			if err == nil {
				err = health.replace(healthAddress(next), reg)
			}
			candidate.CompleteReload(err == nil)
			if err != nil {
				nlog.Core().Error("reload rejected, keeping current services", "error", err)
				continue
			}
			nlog.Core().Info("config changed, restarting services")
			return next
		}
	}
}

type runAttempt func(context.Context, *config.Config, func(healthProbe)) error

func runNode(ctx context.Context, cfg *config.Config, initialized func(healthProbe)) error {
	if cfg.IsMachineMode() {
		orch := machine.New(cfg)
		initialized(orch.HealthCounts)
		return orch.Run(ctx)
	}
	svc := service.New(cfg)
	return svc.RunSupervised(ctx, func() {
		initialized(func() (running, waiting, failed, connected int) {
			up, ws := svc.Health()
			switch {
			case up:
				running = 1
			case svc.Degraded():
				failed = 1
			default:
				waiting = 1
			}
			if ws {
				connected = 1
			}
			return
		})
	})
}

type nodeSupervisor struct {
	cfg      *config.Config
	slots    chan struct{}
	registry *nodeHealthRegistry
	index    int
	errCh    chan<- error
}

func startGeneration(ctx context.Context, instances []*config.Config, reg *nodeHealthRegistry, errCh chan<- error) <-chan struct{} {
	var wg sync.WaitGroup
	var nodes []nodeSupervisor
	var delays []time.Duration
	for i, instance := range instances {
		slots := make(chan struct{}, 8)
		for j, node := range instance.ExpandNodes() {
			nodes = append(nodes, nodeSupervisor{node, slots, reg, len(nodes), errCh})
			// Stagger the phases of periodic tasks across instances and nodes.
			delay := min(time.Duration(i)*800*time.Millisecond, 3*time.Second) +
				min(time.Duration(j)*250*time.Millisecond, 2*time.Second)
			delays = append(delays, delay)
		}
	}
	reg.reset(len(nodes))
	for i, n := range nodes {
		wg.Go(func() {
			if delays[i] > 0 {
				select {
				case <-time.After(delays[i]):
				case <-ctx.Done():
					return
				}
			}
			n.run(ctx, runNode)
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	return done
}

func failedProbe() (int, int, int, int) { return 0, 0, 1, 0 }

func (n nodeSupervisor) run(ctx context.Context, attempt runAttempt) {
	backoff := time.Second
	for ctx.Err() == nil {
		select {
		case n.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		// Never hold a semaphore slot for the entire lifetime of a healthy
		// service. A failure before initialization must also return its slot.
		release := sync.OnceFunc(func() { <-n.slots })
		cfg := *n.cfg
		child, cancel := context.WithCancel(ctx)
		err := attempt(child, &cfg, func(probe healthProbe) {
			n.registry.set(n.index, probe)
			release()
		})
		cancel()
		release()
		if ctx.Err() != nil {
			return
		}
		n.registry.set(n.index, failedProbe)
		if err == nil {
			err = errors.New("unexpected service exit")
		}
		delay := retryDelay(err, backoff)
		backoff = min(backoff*2, time.Minute)
		failure := fmt.Errorf("instance=%s node_id=%d retry=%s: %w", cfg.InstanceID, cfg.Panel.NodeID, delay, err)
		select {
		case n.errCh <- failure:
		default:
			nlog.Core().Error("node failed, retry scheduled", "error", failure)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func retryDelay(err error, base time.Duration) time.Duration {
	// Startup errors from service and panel retain their stage prefix.
	msg := strings.ToLower(err.Error())
	for _, permanent := range []string{"start kernel", "address already in use", "cert manager:", "cert_config", "requires tls", "reality tls requires", "not supported by kernel", "status 401", "status 403"} {
		if strings.Contains(msg, permanent) {
			return time.Minute
		}
	}
	jitter := time.Duration((rand.Float64()*0.4 - 0.2) * float64(base))
	return min(base+jitter, time.Minute)
}

// Unset tuning fields restore the process defaults, including environment
// variables applied by the Go runtime before main.
func applyRuntimeConfig(rt config.RuntimeConfig) {
	gc := initialGOGC
	if rt.GoGCPercent > 0 {
		gc = rt.GoGCPercent
	}
	limit := initialMemLimit
	if rt.GoMemLimit != "" {
		parsed, err := parseMemLimit(rt.GoMemLimit)
		if err != nil {
			nlog.Core().Warn("invalid gomemlimit", "error", err)
			return
		}
		limit = parsed
	}
	debug.SetGCPercent(gc)
	debug.SetMemoryLimit(limit)
	nlog.Core().Info("runtime memory tuning", "gogc", gc, "gomemlimit", limit)
}

func parseMemLimit(value string) (int64, error) {
	s := strings.TrimSpace(value)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	mult, ok := map[string]int64{
		"TIB": 1 << 40, "GIB": 1 << 30, "MIB": 1 << 20, "KIB": 1 << 10,
		"TB": 1e12, "T": 1e12, "GB": 1e9, "G": 1e9,
		"MB": 1e6, "M": 1e6, "KB": 1e3, "K": 1e3, "B": 1, "": 1,
	}[strings.ToUpper(strings.TrimSpace(s[i:]))]
	if !ok {
		return 0, fmt.Errorf("unknown gomemlimit suffix in %q", value)
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil || n <= 0 || n > math.MaxInt64/mult {
		return 0, fmt.Errorf("gomemlimit %q must be a positive size within int64 bytes", value)
	}
	return n * mult, nil
}
