package singbox

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"
)

// A full restart leaves the old box draining for up to drainTimeout. These
// tests cover revokes that arrive after the restart: they must reach the
// draining box too, and it must never regain a credential.

type drainingConn struct {
	conn    *closeFlagConn
	wrapped net.Conn
}

// routeOn injects a live connection of uuid into tracker, the way a stream
// of an authenticated AnyTLS session reaches it.
func routeOn(t *testing.T, tracker *ConnTracker, uuid string) drainingConn {
	t.Helper()
	conn := &closeFlagConn{}
	wrapped := tracker.RoutedConnection(context.Background(), conn, removalMetadata("anytls", uuid), nil, nil)
	// Let the old box finish draining once the test is done.
	t.Cleanup(func() { wrapped.Close() })
	return drainingConn{conn: conn, wrapped: wrapped}
}

// refusedOn reports whether tracker refuses a new stream of uuid. A served
// probe is closed again so it does not hold up the drain or Stop.
func refusedOn(t *testing.T, tracker *ConnTracker, uuid string) bool {
	t.Helper()
	conn := &closeFlagConn{}
	wrapped := tracker.RoutedConnection(context.Background(), conn, removalMetadata("anytls", uuid), nil, nil)
	refused := conn.closed.Load()
	wrapped.Close()
	return refused
}

func drainingTrackers(s *SingBox) map[*ConnTracker]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[*ConnTracker]bool, len(s.draining))
	for tracker := range s.draining {
		out[tracker] = true
	}
	return out
}

// restartKeepingUsers starts an AnyTLS kernel, puts one live connection per
// user on its tracker, and restarts with the same users, so nothing is cut on
// the now draining box.
func restartKeepingUsers(t *testing.T, users []model.UserSpec) (*SingBox, *ConnTracker, map[int]drainingConn) {
	t.Helper()
	instance := New(config.KernelConfig{Type: "singbox", LogLevel: "none"})
	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), users)
	t.Cleanup(instance.Stop)

	oldTracker := instance.connTracker
	conns := make(map[int]drainingConn, len(users))
	for _, u := range users {
		conns[u.ID] = routeOn(t, oldTracker, u.UUID)
	}

	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), users)
	if instance.connTracker == oldTracker {
		t.Fatal("restart did not replace the tracker")
	}
	if !drainingTrackers(instance)[oldTracker] {
		t.Fatal("old tracker is not registered as draining")
	}
	for _, c := range conns {
		stayOpen(t, "kept user's connection on the draining box", c.conn.closed.Load)
	}
	return instance, oldTracker, conns
}

func TestSingBoxDrainingBoxGetsLaterRemoval(t *testing.T) {
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000041"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000042"}
	instance, oldTracker, conns := restartKeepingUsers(t, []model.UserSpec{u, k})

	if n, err := instance.RemoveUsers([]model.UserSpec{u}); err != nil || n != 1 {
		t.Fatalf("RemoveUsers = (%d, %v), want (1, nil)", n, err)
	}
	waitClosed(t, "removed user's connection on the draining box", conns[u.ID].conn.closed.Load)
	stayOpen(t, "kept user's connection on the draining box", conns[k.ID].conn.closed.Load)
	if !refusedOn(t, oldTracker, u.UUID) {
		t.Fatal("draining box served a new stream of a user removed after the restart")
	}
	if refusedOn(t, oldTracker, k.UUID) {
		t.Fatal("draining box refused a kept user")
	}
}

func TestSingBoxDrainingBoxGetsLaterUUIDReset(t *testing.T) {
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000043"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000044"}
	instance, oldTracker, conns := restartKeepingUsers(t, []model.UserSpec{u, k})

	reset := model.UserSpec{ID: u.ID, UUID: "00000000-0000-4000-8000-000000000045"}
	if _, _, err := instance.UpdateUsers([]model.UserSpec{reset, k}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	waitClosed(t, "old-UUID connection on the draining box", conns[u.ID].conn.closed.Load)
	stayOpen(t, "kept user's connection on the draining box", conns[k.ID].conn.closed.Load)
	// The draining box never knew the new UUID: it must not learn it now.
	if !refusedOn(t, oldTracker, u.UUID) || !refusedOn(t, oldTracker, reset.UUID) {
		t.Fatal("draining box served the old or the new UUID of a user reset after the restart")
	}
}

func TestSingBoxDrainingBoxGetsForcedCloses(t *testing.T) {
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000046"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000047"}
	instance, _, conns := restartKeepingUsers(t, []model.UserSpec{u, k})

	if err := instance.CloseUserConnections(context.Background(), u.UUID); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "force-closed user's connection on the draining box", conns[u.ID].conn.closed.Load)
	stayOpen(t, "other user's connection on the draining box", conns[k.ID].conn.closed.Load)

	tracked, ok := conns[k.ID].wrapped.(*trackedConn)
	if !ok {
		t.Fatalf("kept user's connection was not tracked: %T", conns[k.ID].wrapped)
	}
	if err := instance.CloseConnection(context.Background(), tracked.connID); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "connection closed by ID on the draining box", conns[k.ID].conn.closed.Load)
}

// A user removed and re-added after the restart is valid again on the new
// box, but the draining box must not take it back.
func TestSingBoxDrainingBoxDoesNotReadmitReaddedUser(t *testing.T) {
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000048"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000049"}
	instance, oldTracker, conns := restartKeepingUsers(t, []model.UserSpec{u, k})

	if _, err := instance.RemoveUsers([]model.UserSpec{u}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "removed user's connection on the draining box", conns[u.ID].conn.closed.Load)
	if n, err := instance.AddUsers([]model.UserSpec{u}); err != nil || n != 1 {
		t.Fatalf("AddUsers = (%d, %v), want (1, nil)", n, err)
	}
	if !refusedOn(t, oldTracker, u.UUID) {
		t.Fatal("draining box re-admitted a user re-added after the restart")
	}
	if refusedOn(t, instance.connTracker, u.UUID) {
		t.Fatal("current box refused the re-added user")
	}

	// A UUID moved to another user ID is a new credential, too.
	moved := model.UserSpec{ID: 3, UUID: k.UUID}
	if _, _, err := instance.UpdateUsers([]model.UserSpec{u, moved}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	waitClosed(t, "moved UUID's connection on the draining box", conns[k.ID].conn.closed.Load)
	if !refusedOn(t, oldTracker, k.UUID) {
		t.Fatal("draining box served a UUID that moved to another user after the restart")
	}
}

// Restarts in a row leave several boxes draining; a revoke reaches all of
// them, and each leaves the set once it is recycled.
func TestSingBoxRevokesReachEveryDrainingBoxUntilRecycled(t *testing.T) {
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-00000000004a"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-00000000004b"}
	users := []model.UserSpec{u, k}
	instance, first, firstConns := restartKeepingUsers(t, users)
	second := instance.connTracker
	secondConns := map[int]drainingConn{u.ID: routeOn(t, second, u.UUID), k.ID: routeOn(t, second, k.UUID)}
	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), users)
	if draining := drainingTrackers(instance); !draining[first] || !draining[second] || len(draining) != 2 {
		t.Fatalf("draining set = %v, want both replaced trackers", draining)
	}

	if _, err := instance.RemoveUsers([]model.UserSpec{u}); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "removed user's connection on the first draining box", firstConns[u.ID].conn.closed.Load)
	waitClosed(t, "removed user's connection on the second draining box", secondConns[u.ID].conn.closed.Load)
	stayOpen(t, "kept user's connection on the first draining box", firstConns[k.ID].conn.closed.Load)
	stayOpen(t, "kept user's connection on the second draining box", secondConns[k.ID].conn.closed.Load)

	// Once their last connections end, both boxes are recycled and dropped.
	firstConns[k.ID].wrapped.Close()
	secondConns[k.ID].wrapped.Close()
	deadline := time.Now().Add(drainTimeout + 2*time.Second)
	for len(drainingTrackers(instance)) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("draining set still holds %d trackers after recycling", len(drainingTrackers(instance)))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A real AnyTLS session on the draining box: removing its user after the
// restart must cut the stream and the session well before the drain ends.
func TestSingBoxDrainingAnyTLSSessionLosesLaterRemovedUser(t *testing.T) {
	echo := newAnyTLSEchoServer(t)

	instance := New(config.KernelConfig{
		Type: "singbox", LogLevel: "none",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	u := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-00000000004c"}
	k := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-00000000004d"}
	oldPort := freeTCPPort(t)
	startAnyTLSRemovalKernel(t, instance, oldPort, []model.UserSpec{u, k})
	t.Cleanup(instance.Stop)

	client := newAnyTLSRemovalClient(t, oldPort, u.UUID)
	stream := client.open(t, echo)
	if err := anyTLSEcho(stream, "a1"); err != nil {
		t.Fatalf("before restart: %v", err)
	}
	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), []model.UserSpec{u, k})
	if err := anyTLSEcho(stream, "a2"); err != nil {
		t.Fatalf("kept user's stream on the draining box after restart: %v", err)
	}

	removedAt := time.Now()
	if n, err := instance.RemoveUsers([]model.UserSpec{u}); err != nil || n != 1 {
		t.Fatalf("RemoveUsers = (%d, %v), want (1, nil)", n, err)
	}
	if err := anyTLSCut(stream); err != nil {
		t.Fatalf("removed user's stream on the draining box: %v", err)
	}
	waitPeerClosed(t, "removed user's session on the draining box", client.firstConn(t))
	if elapsed := time.Since(removedAt); elapsed >= 2*time.Second {
		t.Fatalf("draining box cut the removed user only after %v", elapsed)
	}
}

func idleAnyTLSParent(t *testing.T, instance *SingBox, port int, uuid string, echo net.Addr) *peerClosedConn {
	t.Helper()
	client := newAnyTLSRemovalClient(t, port, uuid)
	stream := client.open(t, echo)
	if err := anyTLSEcho(stream, "before"); err != nil {
		t.Fatal(err)
	}
	stream.Close()
	// Only this listener must be idle. A different generation may still
	// hold the stream that prevents the old box from being recycled.
	waitClosed(t, "current listener streams", func() bool { return instance.connTracker.ActiveCount() == 0 })
	parent := client.firstConn(t)
	requireParentOpen(t, parent)
	return parent
}

func requireParentOpen(t *testing.T, parent *peerClosedConn) {
	t.Helper()
	select {
	case <-parent.closed:
		t.Fatal("idle parent closed before revocation or end of drain")
	default:
	}
}

// A separate stream holds the old box open. Neither a stream kick nor early
// recycling can then masquerade as revocation of an idle TLS parent.
func TestSingBoxDrainingAnyTLSIdleParents(t *testing.T) {
	for _, action := range []string{"Start", "RemoveUsers", "CloseUserConnections"} {
		t.Run(action, func(t *testing.T) {
			echo := newAnyTLSEchoServer(t)
			instance, port, user := startAnyTLSTestUser(t)
			kept := model.UserSpec{ID: 8, UUID: "00000000-0000-4000-8000-000000000008"}
			if n, err := instance.AddUsers([]model.UserSpec{kept}); err != nil || n != 1 {
				t.Fatalf("AddUsers = (%d, %v)", n, err)
			}
			oldCtx, oldTracker := instance.ctx, instance.connTracker
			im := service.FromContext[adapter.InboundManager](oldCtx)
			target := idleAnyTLSParent(t, instance, port, user.UUID, echo)
			survivor := idleAnyTLSParent(t, instance, port, kept.UUID, echo)
			hold := routeOn(t, oldTracker, kept.UUID)
			next := []model.UserSpec{kept}
			if action != "Start" {
				next = append(next, user)
			}
			currentPort := freeTCPPort(t)
			since := time.Now()
			startAnyTLSRemovalKernel(t, instance, currentPort, next)
			// A later revoke must work even after im.Close erased its list.
			waitClosed(t, "old listeners", func() bool { return len(im.Inbounds()) == 0 })
			if action != "Start" {
				current := idleAnyTLSParent(t, instance, currentPort, user.UUID, echo)
				waitAnyTLSStreams(t, instance, 1)
				if oldTracker.ActiveCount() != 1 {
					t.Fatal("only the stream holding the old generation should remain active")
				}
				requireParentOpen(t, target)
				since = time.Now()
				if action == "RemoveUsers" {
					if n, err := instance.RemoveUsers([]model.UserSpec{user}); err != nil || n != 1 {
						t.Fatalf("RemoveUsers = (%d, %v)", n, err)
					}
				} else if err := instance.CloseUserConnections(t.Context(), user.UUID); err != nil {
					t.Fatal(err)
				}
				waitPeerClosed(t, "current idle session", current)
			}
			waitPeerClosed(t, "draining idle session", target)
			elapsed := time.Since(since)
			t.Logf("idle parent revocation took %v", elapsed)
			if elapsed >= 2*time.Second || oldCtx.Err() != nil || !drainingTrackers(instance)[oldTracker] {
				t.Fatalf("expected revocation before recycling, elapsed=%v oldCtx=%v", elapsed, oldCtx.Err())
			}
			if action == "CloseUserConnections" {
				fresh := newAnyTLSRemovalClient(t, currentPort, user.UUID).open(t, echo)
				if err := anyTLSEcho(fresh, "after kick"); err != nil {
					t.Fatal(err)
				}
			}
			requireParentOpen(t, survivor)
			hold.wrapped.Close()
			waitClosed(t, "old box", func() bool { return oldCtx.Err() != nil && !drainingTrackers(instance)[oldTracker] })
			waitPeerClosed(t, "retained idle parent at end of drain", survivor)
		})
	}
}

func TestAnyTLSReloadAndOwnerChange(t *testing.T) {
	echo := newAnyTLSEchoServer(t)
	instance, port, user := startAnyTLSTestUser(t)
	parent := idleAnyTLSParent(t, instance, port, user.UUID, echo)
	moved := model.UserSpec{ID: user.ID + 1, UUID: user.UUID}
	if _, _, err := instance.UpdateUsers([]model.UserSpec{moved}); err != nil {
		t.Fatal(err)
	}
	waitPeerClosed(t, "previous UUID owner", parent)
	parent = idleAnyTLSParent(t, instance, port, moved.UUID, echo)
	before := anyTLSInbound(t, instance)
	dropped := model.UserSpec{ID: 9, UUID: "00000000-0000-4000-8000-000000000010"}
	if _, err := instance.AddUsers([]model.UserSpec{dropped}); err != nil {
		t.Fatal(err)
	}
	removed := idleAnyTLSParent(t, instance, port, dropped.UUID, echo)
	if err := instance.Reload(instance.nodeConfig, []model.UserSpec{moved}, instance.tls); err != nil {
		t.Fatal(err)
	}
	waitPeerClosed(t, "user removed by hot reload", removed)
	if anyTLSInbound(t, instance) != before {
		t.Fatal("user-only reload unnecessarily replaced the inbound")
	}
	requireParentOpen(t, parent)

	node := *instance.nodeConfig
	node.ServerPort = freeTCPPort(t)
	reset := model.UserSpec{ID: moved.ID, UUID: "00000000-0000-4000-8000-000000000009"}
	if err := instance.Reload(&node, []model.UserSpec{reset}, instance.tls); err != nil {
		t.Fatal(err)
	}
	waitPeerClosed(t, "old idle parent after inbound replacement", parent)
	if anyTLSInbound(t, instance) == before {
		t.Fatal("changed listener was not replaced")
	}
	requireAnyTLSRejected(t, node.ServerPort, moved.UUID)
	fresh := newAnyTLSRemovalClient(t, node.ServerPort, reset.UUID).open(t, echo)
	if err := anyTLSEcho(fresh, "new listener"); err != nil {
		t.Fatal(err)
	}
}

func TestAnyTLSReloadProtocolChange(t *testing.T) {
	echo := newAnyTLSEchoServer(t)
	instance, port, old := startAnyTLSTestUser(t)
	parent := idleAnyTLSParent(t, instance, port, old.UUID, echo)
	node := *instance.nodeConfig
	node.Protocol, node.TLS = "socks", 0
	next := model.UserSpec{ID: old.ID, UUID: "00000000-0000-4000-8000-000000000011"}
	if err := instance.Reload(&node, []model.UserSpec{next}, instance.tls); err != nil {
		t.Fatal(err)
	}
	waitPeerClosed(t, "old protocol's idle session", parent)
	conn, err := socks5Dial(port, echo.(*net.TCPAddr), next.UUID, next.UUID)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := tunnelEcho(conn, "replacement protocol"); err != nil {
		t.Fatal(err)
	}
}

// Gate the real manager so the transport keeps serving while publication
// is paused. No test hook is needed in the kernel.
type gatedAnyTLSManager struct {
	adapter.InboundManager
	inbound     *gatedAnyTLSInbound
	beforeClose func()
}

func (m *gatedAnyTLSManager) Inbounds() []adapter.Inbound {
	if m.inbound != nil {
		return []adapter.Inbound{m.inbound}
	}
	return m.InboundManager.Inbounds()
}

func (m *gatedAnyTLSManager) Get(tag string) (adapter.Inbound, bool) {
	if m.inbound != nil && tag == m.inbound.Tag() {
		return m.inbound, true
	}
	return m.InboundManager.Get(tag)
}

func (m *gatedAnyTLSManager) Close() error {
	if m.beforeClose != nil {
		m.beforeClose()
	}
	return m.InboundManager.Close()
}

type gatedAnyTLSInbound struct {
	adapter.UpdatableInbound[option.AnyTLSUser]
	adapter.UserSessionCloser
	afterRevoke, beforeUpdate func()
	pausedUUID                string
}

func (in *gatedAnyTLSInbound) RevokeUsers(users ...string) int {
	n := in.UserSessionCloser.RevokeUsers(users...)
	in.afterRevoke()
	return n
}

func (in *gatedAnyTLSInbound) UpdateUsers(users []option.AnyTLSUser) error {
	for _, user := range users {
		if user.Name == in.pausedUUID {
			in.beforeUpdate()
			break
		}
	}
	return in.UpdatableInbound.UpdateUsers(users)
}

func anyTLSBarrier(t *testing.T) (pause, wait, release func()) {
	t.Helper()
	reached, resume := make(chan struct{}, 1), make(chan struct{})
	release = sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	pause = func() {
		select {
		case reached <- struct{}{}:
		case <-resume:
		}
		<-resume
	}
	wait = func() {
		t.Helper()
		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("AnyTLS operation did not reach barrier")
		}
	}
	return
}

func acceptedAnyTLS(t *testing.T, port int) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := anyTLSWhitelistDial(ctx, port, "anytls.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// A correctly authenticated partial prologue waits for padding indefinitely.
// The only acceptable response here is a prompt rejection with no payload.
func rejectLateAnyTLS(t *testing.T, conn net.Conn, uuid string) {
	t.Helper()
	start := time.Now()
	conn.SetDeadline(start.Add(2 * time.Second))
	password := sha256.Sum256([]byte(uuid))
	if _, err := conn.Write(append(password[:], 0, 8)); err != nil {
		t.Fatalf("write delayed prologue: %v", err)
	}
	n, err := conn.Read(make([]byte, 1))
	if n != 0 || err != io.EOF || time.Since(start) >= 2*time.Second {
		t.Fatalf("late prologue was not rejected promptly: n=%d err=%v elapsed=%v", n, err, time.Since(start))
	}
}

func TestAnyTLSGrantLifetime(t *testing.T) {
	tracker := NewConnTracker(0)
	users := map[string]int{"same": 7}
	tracker.SetUserMap(users)
	first := tracker.uuidMap["same"]
	if first.generation == 0 {
		t.Fatal("zero is not a valid generation")
	}
	tracker.SetUserMap(map[string]int{"same": 7, "other": 8})
	tracker.RestrictUserMap(users)
	if tracker.uuidMap["same"] != first {
		t.Fatal("a continuous grant changed on publication or restriction")
	}
	tracker.SetUserMap(nil)
	tracker.SetUserMap(users)
	renewed := tracker.uuidMap["same"]
	replacement := NewConnTracker(0)
	replacement.SetUserMap(users)
	if renewed.generation <= first.generation || replacement.uuidMap["same"].generation <= renewed.generation {
		t.Fatal("reused an old generation on regrant or replacement")
	}

	for _, name := range []string{"7:same", "7:0:same", "7:-1:same", "7:18446744073709551616:same", "0:1:same", "7:1:"} {
		metadata := removalMetadata("anytls", name)
		if withAnyTLSOwner(t.Context(), &metadata) != nil {
			t.Fatalf("accepted malformed identity %q", name)
		}
	}
}

func TestAnyTLSOwnerChangePublicationBarrier(t *testing.T) {
	t.Run("new-owner", func(t *testing.T) { testAnyTLSOwnerChangePublicationBarrier(t, false) })
	t.Run("same-owner-regrant", func(t *testing.T) { testAnyTLSOwnerChangePublicationBarrier(t, true) })
}

func testAnyTLSOwnerChangePublicationBarrier(t *testing.T, regrant bool) {
	instance, port, original := startAnyTLSTestUser(t)
	moved := model.UserSpec{ID: 80, UUID: original.UUID}
	if regrant {
		moved = original
	}
	kept := model.UserSpec{ID: 81, UUID: "00000000-0000-4000-8000-000000000081"}
	if _, err := instance.AddUsers([]model.UserSpec{kept}); err != nil {
		t.Fatal(err)
	}
	capture := &hysteria2AuditCapture{}
	instance.cfg.AuditSink = capture
	tracker := instance.connTracker
	tracker.SetAuditSink(capture, 9, "anytls")
	target := newRecordingEchoServer(t)
	survivor := newAnyTLSRemovalClient(t, port, kept.UUID).open(t, newAnyTLSEchoServer(t))
	keptEcho := func() {
		t.Helper()
		if err := anyTLSEcho(survivor, "still live"); err != nil {
			t.Fatal(err)
		}
	}
	keptEcho()
	// Hold both paths between resolution and registration. Let them finish
	// only after the next grant is current, then check billing and audit.
	pauseStreams, waitStream, releaseStreams := anyTLSBarrier(t)
	instance.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid == original.UUID {
			pauseStreams()
		}
		return nil
	})
	tcp := newAnyTLSRemovalClient(t, port, original.UUID)
	conn := tcp.open(t, target.addr)
	if _, err := conn.Write([]byte("old TCP")); err != nil {
		t.Fatal(err)
	}
	waitStream()
	udp := newAnyTLSRemovalClient(t, port, original.UUID)
	stream := udp.open(t, uot.RequestDestination(uot.Version))
	packets, err := (&uot.Client{Version: uot.Version}).DialEarlyConn(stream, true, singM.SocksaddrFromNet(target.addr))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := packets.WriteTo([]byte("old UoT"), target.addr); err != nil {
		t.Fatal(err)
	}
	waitStream()
	late := acceptedAnyTLS(t, port)
	// Simulate streams already dequeued by sing-anytls with A's authenticated
	// identity, but still waiting for route selection when the grant changes.
	inbound := anyTLSInbound(t, instance).(*ownedAnyTLS)
	names := func() []string {
		inbound.mu.Lock()
		defer inbound.mu.Unlock()
		bound := inbound.resolve([]string{original.UUID, kept.UUID})
		if len(bound) != 2 {
			t.Fatalf("unexpected grant names: %v", bound)
		}
		return bound
	}
	previous := names()
	queued := removalMetadata("anytls", previous[0])
	queuedCtx := withAnyTLSOwner(t.Context(), &queued)
	if queuedCtx == nil || queued.User != original.UUID {
		t.Fatal("route selection must see the original UUID")
	}
	afterRevoke, waitRevoke, releaseRevoke := anyTLSBarrier(t)
	beforeUpdate, waitUpdate, releaseUpdate := anyTLSBarrier(t)
	manager := &gatedAnyTLSManager{InboundManager: instance.box.Inbound(), inbound: &gatedAnyTLSInbound{
		UpdatableInbound:  inbound,
		UserSessionCloser: inbound,
		pausedUUID:        original.UUID,
		afterRevoke:       afterRevoke, beforeUpdate: beforeUpdate,
	}}
	instance.ctx = service.ContextWith[adapter.InboundManager](service.ExtendContext(instance.ctx), manager)
	done := make(chan error, 1)
	go func() {
		if regrant {
			if _, err := instance.RemoveUsers([]model.UserSpec{original}); err != nil {
				done <- err
				return
			}
			_, err := instance.AddUsers([]model.UserSpec{original})
			done <- err
			return
		}
		_, _, err := instance.UpdateUsers([]model.UserSpec{kept, moved})
		done <- err
	}()
	requireOwner := func(id int) {
		t.Helper()
		tracker.usersMu.RLock()
		got := tracker.uuidMap[original.UUID].id
		tracker.usersMu.RUnlock()
		if got != id {
			t.Fatalf("owner at barrier = %d, want %d", got, id)
		}
	}
	waitRevoke()
	requireOwner(original.ID)
	rejectLateAnyTLS(t, late, original.UUID)
	waitPeerClosed(t, "old TCP parent", tcp.firstConn(t))
	waitPeerClosed(t, "old UoT parent", udp.firstConn(t))
	keptEcho()
	releaseRevoke()
	waitUpdate()
	requireOwner(moved.ID)
	rejectLateAnyTLS(t, acceptedAnyTLS(t, port), original.UUID)
	keptEcho()
	releaseUpdate()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	current := names()
	if current[0] == previous[0] || current[1] != previous[1] {
		t.Errorf("wrong grant transition: previous=%v current=%v", previous, current)
	}
	releaseStreams()
	waitClosed(t, "old streams", func() bool { return tracker.ActiveCount() == 1 })
	delayedTCP, delayedUoT := &closeFlagConn{}, &closeFlagPacketConn{}
	delayedStream := tracker.RoutedConnection(queuedCtx, delayedTCP, queued, nil, nil)
	delayedPackets := tracker.RoutedPacketConnection(queuedCtx, delayedUoT, queued, nil, nil)
	if !delayedTCP.closed.Load() || !delayedUoT.closed.Load() {
		delayedStream.Close()
		delayedPackets.Close()
		t.Error("an old queued stream was registered under the new grant")
	}
	keptEcho()
	traffic, _, _ := tracker.GetUserTraffic()
	if traffic[original.ID] != [2]int64{} || traffic[moved.ID] != [2]int64{} || target.payload() != "" {
		t.Fatalf("old streams transferred data: traffic=%v target=%q", traffic, target.payload())
	}
	for _, event := range capture.snapshot() {
		if event.UserID != kept.ID {
			t.Fatalf("stale audit event: %+v", event)
		}
	}
	fresh := newAnyTLSRemovalClient(t, port, moved.UUID).open(t, target.addr)
	if err := anyTLSEcho(fresh, "B"); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "fresh transfer", func() bool {
		traffic, _, _ := tracker.GetUserTraffic()
		return traffic[moved.ID] == [2]int64{1, 1} && (regrant || traffic[original.ID] == [2]int64{})
	})
	events := capture.snapshot()
	if len(events) != 2 || events[1].UserID != moved.ID || events[1].UUID != moved.UUID {
		t.Fatalf("owner audit mismatch: %+v", events)
	}
}

func TestSingBoxDrainingAnyTLSRejectsLatePrologue(t *testing.T) {
	for _, action := range []string{"Start", "RemoveUsers", "ResetUUID"} {
		t.Run(action, func(t *testing.T) {
			instance, port, user := startAnyTLSTestUser(t)
			kept := model.UserSpec{ID: 81, UUID: "00000000-0000-4000-8000-000000000081"}
			if _, err := instance.AddUsers([]model.UserSpec{kept}); err != nil {
				t.Fatal(err)
			}
			target := newAnyTLSEchoServer(t)
			survivor := newAnyTLSRemovalClient(t, port, kept.UUID).open(t, target)
			if err := anyTLSEcho(survivor, "before"); err != nil {
				t.Fatal(err)
			}
			late, readded := acceptedAnyTLS(t, port), acceptedAnyTLS(t, port)
			// Keep the old listener from cancelling unauthenticated accepts:
			// this isolates revocation of the old credential table itself.
			pause, wait, release := anyTLSBarrier(t)
			manager := &gatedAnyTLSManager{InboundManager: instance.box.Inbound(), beforeClose: pause}
			instance.ctx = service.ContextWith[adapter.InboundManager](service.ExtendContext(instance.ctx), manager)
			oldCtx, oldTracker := instance.ctx, instance.connTracker
			currentPort := freeTCPPort(t)
			next := []model.UserSpec{kept}
			if action != "Start" {
				next = append(next, user)
			}
			startAnyTLSRemovalKernel(t, instance, currentPort, next)
			wait()
			switch action {
			case "RemoveUsers":
				if n, err := instance.RemoveUsers([]model.UserSpec{user}); err != nil || n != 1 {
					t.Fatalf("RemoveUsers = (%d, %v)", n, err)
				}
			case "ResetUUID":
				reset := model.UserSpec{ID: user.ID, UUID: "00000000-0000-4000-8000-000000000082"}
				if _, _, err := instance.UpdateUsers([]model.UserSpec{kept, reset}); err != nil {
					t.Fatal(err)
				}
			}
			rejectLateAnyTLS(t, late, user.UUID)
			if _, _, err := instance.UpdateUsers([]model.UserSpec{kept, user}); err != nil {
				t.Fatal(err)
			}
			rejectLateAnyTLS(t, readded, user.UUID)
			if oldCtx.Err() != nil || !drainingTrackers(instance)[oldTracker] {
				t.Fatal("old box retired before rejection")
			}
			if err := anyTLSEcho(survivor, "during drain"); err != nil {
				t.Fatal(err)
			}
			release()
			fresh := newAnyTLSRemovalClient(t, currentPort, user.UUID).open(t, target)
			if err := anyTLSEcho(fresh, "current only"); err != nil {
				t.Fatal(err)
			}
			survivor.Close()
			waitClosed(t, "old box", func() bool { return oldCtx.Err() != nil && !drainingTrackers(instance)[oldTracker] })
		})
	}
}
