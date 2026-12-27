package singbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// A rollback must not re-read a custom file which may have been edited in
// place, or restore a credential from an earlier user list. Keep the exact
// rendered core configuration separate from the users of this listener.
type boxConfig struct {
	core             []byte
	static, listener [sha256.Size]byte
	resources        boxResources
	port             int
}

func (s *SingBox) renderConfig(node *model.NodeSpec, tls kernel.TLSCert) (boxConfig, error) {
	custom, err := kernel.LoadCustomConfig(s.cfg.CustomConfig)
	if err != nil {
		return boxConfig{}, err
	}
	cfg := buildConfig(s.cfg, node, nil, tls)
	mergeCustomSingbox(cfg, custom)
	if cfg["inbounds"] == nil {
		return boxConfig{}, fmt.Errorf("unsupported sing-box inbound %q", node.Protocol)
	}
	// Flow is rendered per VLESS user, so the userless template alone
	// cannot detect a switch to/from Vision.
	listener, err := json.Marshal([]any{node.NodeID, node.Flow, cfg["inbounds"]})
	if err != nil {
		return boxConfig{}, fmt.Errorf("marshal listener: %w", err)
	}
	delete(cfg, "inbounds")
	static, err := json.Marshal([]any{s.cfg.CustomConfig, custom, cfg["outbounds"], cfg["experimental"]})
	if err != nil {
		return boxConfig{}, fmt.Errorf("marshal static config: %w", err)
	}
	core, err := json.Marshal(cfg)
	if err != nil {
		return boxConfig{}, fmt.Errorf("marshal config: %w", err)
	}
	return boxConfig{core: core, static: sha256.Sum256(static), listener: sha256.Sum256(listener), port: node.ServerPort}, nil
}

func (s *SingBox) inboundOptions(ctx context.Context, node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) (option.Inbound, error) {
	data, err := json.Marshal(buildInbound(node, users, tls, s.cfg))
	if err != nil {
		return option.Inbound{}, fmt.Errorf("marshal inbound: %w", err)
	}
	return singJSON.UnmarshalExtendedContext[option.Inbound](ctx, data)
}

// Use the same default and file manager as sing-box's cachefile.New.
func cacheFilePath(ctx context.Context, opts option.Options) (string, error) {
	if opts.Experimental == nil || opts.Experimental.CacheFile == nil || !opts.Experimental.CacheFile.Enabled {
		return "", nil
	}
	path := opts.Experimental.CacheFile.Path
	if path == "" {
		path = "cache.db"
	}
	path, err := filepath.Abs(filemanager.BasePath(ctx, path))
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	}
	return path, nil
}

func sameCacheFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	// Includes hard links, case aliases and symlinked parent directories
	// where the file did not exist on the first call to cacheFilePath.
	one, err := os.Stat(a)
	if err != nil {
		return false
	}
	two, err := os.Stat(b)
	return err == nil && os.SameFile(one, two)
}

// Only these resources require closing the whole incumbent box. A business
// listener alone can be detached while its authenticated connections drain.
type boxResources struct {
	cachePath  string
	controller netip.AddrPort
}

func (r *boxResources) resolve(ctx context.Context, opts option.Options) error {
	if r.cachePath == "" {
		path, err := cacheFilePath(ctx, opts)
		if err != nil {
			return fmt.Errorf("resolve cache: %w", err)
		}
		r.cachePath = path
	}
	if r.cachePath != "" {
		opts.Experimental.CacheFile.Path = r.cachePath
	}
	if opts.Experimental == nil || opts.Experimental.ClashAPI == nil {
		return nil
	}
	api := opts.Experimental.ClashAPI
	if api.ExternalController == "" {
		return nil
	}
	if !r.controller.IsValid() {
		addr, err := net.ResolveTCPAddr("tcp", api.ExternalController)
		if err != nil {
			return fmt.Errorf("resolve Clash controller: %w", err)
		}
		ip := addr.AddrPort().Addr().Unmap()
		if !ip.IsValid() {
			ip = netip.IPv6Unspecified()
		}
		r.controller = netip.AddrPortFrom(ip, uint16(addr.Port))
	}
	// Bind the exact address compared above, even if a hostname resolves
	// differently by the time Start runs or the old box is restored.
	api.ExternalController = r.controller.String()
	return nil
}

func (r boxResources) conflicts(other boxResources) bool {
	if sameCacheFile(r.cachePath, other.cachePath) {
		return true
	}
	a, b := r.controller, other.controller
	if a.Port() == 0 || a.Port() != b.Port() {
		return false
	}
	// The Clash server uses tcp4 for 0.0.0.0 and dual-stack tcp for [::].
	x, y := a.Addr(), b.Addr()
	return x == y || x == netip.IPv6Unspecified() || y == netip.IPv6Unspecified() ||
		(x.Is4() && y.Is4() && (x.IsUnspecified() || y.IsUnspecified()))
}

type preparedBox struct {
	instance *box.Box
	ctx      context.Context
	cancel   context.CancelFunc
	tracker  *ConnTracker
	inbound  option.Inbound
	config   boxConfig
}

// box.New constructs the inbound (including AnyTLS padding validation) and
// validates the route targets. Neither the listener nor cache is open yet.
func (s *SingBox) prepareBox(cfg boxConfig, node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) (*preparedBox, error) {
	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, cfg.core)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("parse sing-box options: %w", err)
	}
	inb, err := s.inboundOptions(ctx, node, users, tls)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("parse inbound: %w", err)
	}
	opts.Inbounds = []option.Inbound{inb}
	if err := cfg.resources.resolve(ctx, opts); err != nil {
		cancel()
		return nil, err
	}
	tracker := newConnTracker(idleTimeoutFromConfig(s.cfg), s.accounts)
	// Inbounds start accepting before late services (notably Clash) start.
	// Include restored boxes in the same admission barrier.
	tracker.suspended.Store(true)
	tracker.SetUserMap(buildUserMap(users))
	tracker.SetAuditSink(s.cfg.AuditSink, node.NodeID, inboundProtocol(node))
	if s.speedLimitFunc != nil {
		tracker.SetSpeedLimitFunc(s.speedLimitFunc)
	}
	if s.deviceLimitFunc != nil {
		tracker.SetDeviceLimitFunc(s.deviceLimitFunc)
	}
	ctx = service.ContextWith[adapter.InboundRegistry](ctx, anyTLSOwnerRegistry{
		InboundRegistry: service.FromContext[adapter.InboundRegistry](ctx), tracker: tracker,
	})
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create sing-box instance: %w", err)
	}
	instance.Router().AppendTracker(tracker)
	return &preparedBox{instance: instance, ctx: ctx, cancel: cancel, tracker: tracker, inbound: inb, config: cfg}, nil
}

func (s *SingBox) installBoxLocked(next *preparedBox, node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) {
	s.box, s.ctx, s.cancel = next.instance, next.ctx, next.cancel
	s.connTracker, s.runningConfig = next.tracker, next.config
	s.nodeConfig, s.users, s.tls = node, slices.Clone(users), tls
	s.resetSlotsLocked(next.inbound)
	next.tracker.suspended.Store(false)
	go next.tracker.runIdleJanitor(next.ctx)
}

func (s *SingBox) resetSlotsLocked(inb option.Inbound) {
	s.hysteria2Users, s.tuicUsers = nil, nil
	switch opts := inb.Options.(type) {
	case *option.Hysteria2InboundOptions:
		s.hysteria2Users = slices.Clone(opts.Users)
	case *option.TUICInboundOptions:
		s.tuicUsers = slices.Clone(opts.Users)
	}
}

func (s *SingBox) Start(node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.box != nil {
		s.restrictUsersLocked(users)
	}
	cfg, err := s.renderConfig(node, tls)
	if err != nil {
		return err
	}
	return s.replaceBoxLocked(cfg, node, users, tls)
}

// Rebuild from the committed snapshot, never the candidate's disk file.
// Preserve the shared ledger, but only grant the already narrowed user set.
func (s *SingBox) restoreBoxLocked() error {
	restored, err := s.prepareBox(s.runningConfig, s.nodeConfig, s.users, s.tls)
	if err != nil {
		return err
	}
	if err := restored.instance.Start(); err != nil {
		restored.cancel()
		return err
	}
	s.installBoxLocked(restored, s.nodeConfig, s.users, s.tls)
	return nil
}

// replaceBoxLocked publishes nothing from the candidate until Start succeeds.
// A shared bbolt cache or Clash controller requires an exclusive handoff.
// With independent resources the existing sessions may drain.
func (s *SingBox) replaceBoxLocked(cfg boxConfig, node *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	next, err := s.prepareBox(cfg, node, users, tls)
	if err != nil {
		return err
	}
	if err = s.releaseDrainingResourcesLocked(next.config.resources); err != nil {
		next.instance.Close()
		next.cancel()
		return fmt.Errorf("release draining resources: %w", err)
	}

	oldBox, oldCtx, oldCancel, oldTracker := s.box, s.ctx, s.cancel, s.connTracker
	oldConfig := s.runningConfig
	oldClosers := collectUserSessionClosers(oldCtx)
	shared := oldBox != nil && oldConfig.resources.conflicts(next.config.resources)
	rebind := oldBox != nil && oldConfig.port == cfg.port
	switch {
	case shared:
		err = s.closeCurrentLocked()
	case rebind:
		for _, existing := range oldBox.Inbound().Inbounds() {
			if err = oldBox.Inbound().Remove(existing.Tag()); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = next.instance.Start()
	}
	if err != nil {
		next.instance.Close()
		next.cancel()
		var restoreErr error
		switch {
		case shared:
			restoreErr = s.restoreBoxLocked()
		case rebind:
			// Detached parents have no remaining manager. The old box's
			// routes, tracker, audit identity and cache are still intact.
			for _, closer := range oldClosers {
				if old, ok := closer.(adapter.UpdatableInbound[option.AnyTLSUser]); ok {
					_ = old.UpdateUsers(nil)
				}
			}
			restoreErr = s.restoreListenerLocked()
		}
		if restoreErr != nil {
			return fmt.Errorf("start sing-box: %w, restore previous configuration: %w", err, restoreErr)
		}
		return fmt.Errorf("start sing-box: %w", err)
	}

	s.installBoxLocked(next, node, users, tls)
	if oldBox != nil && !shared {
		if s.draining == nil {
			s.draining = make(map[*ConnTracker]*drainingBox)
		}
		d := &drainingBox{
			tracker: oldTracker, closers: oldClosers, resources: oldConfig.resources,
			retire: make(chan struct{}), closed: make(chan struct{}),
		}
		s.draining[oldTracker] = d
		go s.recycleOldBox(d, oldBox, oldCtx, oldCancel)
	}
	s.restrictDrainingLocked(buildUserMap(users))
	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// Close the full scope so the cache flusher finishes before bbolt releases
// its lock. Never advertise a running box if a restoration itself fails.
func (s *SingBox) closeCurrentLocked() error {
	s.connTracker.suspended.Store(true)
	err := s.box.Close()
	s.cancel()
	s.connTracker.SetUserMap(nil)
	s.box, s.ctx, s.cancel = nil, nil, nil
	return err
}

func (s *SingBox) restoreListenerLocked() error {
	inb, err := s.inboundOptions(s.ctx, s.nodeConfig, s.users, s.tls)
	if err == nil {
		logger := singLog.NewNOPFactory().NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, inb.Tag))
		err = s.box.Inbound().Create(s.ctx, s.box.Router(), logger, inb.Tag, inb.Type, inb.Options)
	}
	if err != nil {
		_ = s.closeCurrentLocked()
		return err
	}
	s.resetSlotsLocked(inb)
	return nil
}

type drainingBox struct {
	tracker   *ConnTracker
	closers   []adapter.UserSessionCloser
	resources boxResources
	retire    chan struct{}
	closed    chan struct{}
	closeErr  error
}

// A→B→A may need A's resources before its normal drain timeout. The recycler
// alone owns Close. It signals completion before taking s.mu to unregister.
func (s *SingBox) releaseDrainingResourcesLocked(resources boxResources) error {
	for tracker, d := range s.draining {
		if !resources.conflicts(d.resources) {
			continue
		}
		close(d.retire)
		<-d.closed
		delete(s.draining, tracker)
		if d.closeErr != nil {
			return d.closeErr
		}
	}
	return nil
}

func (s *SingBox) recycleOldBox(d *drainingBox, oldBox *box.Box, oldCtx context.Context, oldCancel context.CancelFunc) {
	if im := service.FromContext[adapter.InboundManager](oldCtx); im != nil {
		_ = im.Close()
	}
	deadline := time.Now().Add(drainTimeout)
drain:
	for d.tracker.ActiveCount() > 0 && time.Now().Before(deadline) {
		select {
		case <-d.retire:
			break drain
		case <-time.After(100 * time.Millisecond):
		}
	}
	d.tracker.suspended.Store(true)
	d.closeErr = oldBox.Close()
	oldCancel()
	d.tracker.SetUserMap(nil)
	close(d.closed)
	s.mu.Lock()
	delete(s.draining, d.tracker)
	s.mu.Unlock()
	nlog.Core().Debug("sing-box: old instance recycled", "error", d.closeErr)
}
