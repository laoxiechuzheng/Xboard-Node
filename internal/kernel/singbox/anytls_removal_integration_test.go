package singbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	coreTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
)

// peerClosedConn records when the server closes the client's TCP connection.
type peerClosedConn struct {
	net.Conn
	once    sync.Once
	closed  chan struct{}
	readErr error // first TLS read failure, published by closing closed
	readAt  time.Time
}

func (c *peerClosedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.once.Do(func() {
			c.readErr, c.readAt = err, time.Now()
			close(c.closed)
		})
	}
	return n, err
}

type anyTLSRemovalClient struct {
	client *anytls.Client
	mu     sync.Mutex
	dialed []*peerClosedConn
}

func (c *anyTLSRemovalClient) firstConn(t *testing.T) *peerClosedConn {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dialed) == 0 {
		t.Fatal("client never dialed")
	}
	return c.dialed[0]
}

func newAnyTLSRemovalClient(t *testing.T, port int, password string) *anyTLSRemovalClient {
	t.Helper()
	c := &anyTLSRemovalClient{}
	client, err := anytls.NewClient(anytls.ClientOptions{
		Password: password,
		Logger:   log.NewNOPFactory().Logger(),
		DialOut: func(ctx context.Context) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				return nil, err
			}
			secure := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "anytls.test"})
			if err = secure.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			// Watch the TLS layer: a server close arrives as close_notify,
			// which the TLS reader reports as EOF.
			watched := &peerClosedConn{Conn: secure, closed: make(chan struct{})}
			c.mu.Lock()
			c.dialed = append(c.dialed, watched)
			c.mu.Unlock()
			return watched, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.client = client
	t.Cleanup(func() { client.Close() })
	return c
}

func (c *anyTLSRemovalClient) open(t *testing.T, target net.Addr) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := c.client.DialContext(ctx, singM.SocksaddrFromNet(target))
	if err != nil {
		t.Fatalf("open AnyTLS stream: %v", err)
	}
	t.Cleanup(func() { stream.Close() })
	return stream
}

func anyTLSEcho(stream net.Conn, payload string) error {
	return tunnelEcho(stream, payload)
}

// anyTLSCut reports whether the server cut stream, without writing to it.
func anyTLSCut(stream net.Conn) error {
	stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer stream.SetReadDeadline(time.Time{})
	n, err := stream.Read(make([]byte, 16))
	if n > 0 {
		return errors.New("stream still delivers data")
	}
	if err == nil {
		return errors.New("read returned neither data nor an error")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		return fmt.Errorf("stream is still served: %w", err)
	}
	return nil
}

func waitPeerClosed(t *testing.T, what string, conn *peerClosedConn) {
	t.Helper()
	select {
	case <-conn.closed:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: server kept the authenticated AnyTLS session open", what)
	}
}

func newAnyTLSEchoServer(t *testing.T) net.Addr {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				io.Copy(conn, conn)
			}()
		}
	}()
	return echo.Addr()
}

func anyTLSPeerClose(err error, write bool) bool {
	// Windows syscall.ECONNRESET is distinct from Winsock's WSAECONNRESET.
	// WSAECONNABORTED (10053) and WSAESHUTDOWN (10058) can be local.
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
		(runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054))) {
		return true
	}
	if write {
		return errors.Is(err, syscall.EPIPE)
	}
	var alert tls.AlertError
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &alert)
}

func TestAnyTLSPeerCloseEvidence(t *testing.T) {
	for _, tc := range []struct {
		err         error
		read, write bool
	}{
		{io.EOF, true, true},
		{io.ErrUnexpectedEOF, true, false},
		{tls.AlertError(40), true, false},
		{syscall.ECONNRESET, true, true},
		{syscall.EPIPE, false, true},
		{syscall.Errno(10054), runtime.GOOS == "windows", runtime.GOOS == "windows"},
		{syscall.Errno(10053), false, false},
		{syscall.Errno(10058), false, false},
		{syscall.ENOTCONN, false, false},
		{syscall.Errno(10057), false, false},
		{http.ErrServerClosed, false, false},
		{net.ErrClosed, false, false},
		{os.ErrClosed, false, false},
		{io.ErrClosedPipe, false, false},
		{os.ErrDeadlineExceeded, false, false},
		{context.DeadlineExceeded, false, false},
		{context.Canceled, false, false},
		{nil, false, false},
	} {
		for _, err := range []error{tc.err, &net.OpError{Op: "probe", Net: "tcp", Err: tc.err}} {
			if got := anyTLSPeerClose(err, false); got != tc.read {
				t.Errorf("TLS read %v: peer close = %v, want %v", tc.err, got, tc.read)
			}
			if got := anyTLSPeerClose(err, true); got != tc.write {
				t.Errorf("TLS write %v: peer close = %v, want %v", tc.err, got, tc.write)
			}
		}
	}
}

// Coalesce the native client's prologue, open and payload into a single TLS
// write. Otherwise a rejection of the first record races the later writes
// and session.Close can replace the actual peer error with a local abort.
type anyTLSProbeConn struct {
	*peerClosedConn
	mu      sync.Mutex
	pending *bytes.Buffer
}

func (c *anyTLSProbeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil {
		return c.pending.Write(p)
	}
	return c.Conn.Write(p)
}

func (c *anyTLSProbeConn) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	data := c.pending.Bytes()
	c.pending = nil
	n, err := c.Conn.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func sendAnyTLSProbe(t *testing.T, ctx context.Context, port int, password string, target net.Addr) (*peerClosedConn, net.Conn, error) {
	t.Helper()
	secure, err := anyTLSWhitelistDial(ctx, port, "anytls.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secure.Close() })
	parent := &peerClosedConn{Conn: secure, closed: make(chan struct{})}
	probe := &anyTLSProbeConn{peerClosedConn: parent, pending: new(bytes.Buffer)}
	client, err := anytls.NewClient(anytls.ClientOptions{
		Password: password,
		DialOut:  func(context.Context) (net.Conn, error) { return probe, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	stream, err := client.DialContext(ctx, singM.SocksaddrFromNet(target))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	if _, err := stream.Write([]byte("stale")); err != nil {
		t.Fatal(err)
	}
	secure.SetDeadline(deadline)
	return parent, stream, probe.flush()
}

// A positive control shows that the same coalesced request is valid on the
// wire and would reach the echo server if the password were still accepted.
func TestAnyTLSRejectionProbeValidCredential(t *testing.T) {
	_, port, user := startAnyTLSTestUser(t)
	target := newRecordingEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, stream, err := sendAnyTLSProbe(t, ctx, port, user.UUID, target.addr)
	if err != nil {
		t.Fatal(err)
	}
	var reply [5]byte
	if _, err := io.ReadFull(stream, reply[:]); err != nil || string(reply[:]) != "stale" || target.payload() != "stale" {
		t.Fatalf("positive control: reply=%q target=%q err=%v", reply, target.payload(), err)
	}
}

func requireAnyTLSRejected(t *testing.T, port int, password string) {
	t.Helper()
	const timeout = 3 * time.Second
	target := newRecordingEchoServer(t)
	start := time.Now()
	ctx, cancel := context.WithDeadline(t.Context(), start.Add(timeout))
	defer cancel()
	parent, stream, writeErr := sendAnyTLSProbe(t, ctx, port, password, target.addr)
	writtenAfter := time.Since(start)
	probeErr := writeErr
	if writeErr == nil {
		var n int
		if n, probeErr = stream.Read(make([]byte, 1)); n != 0 || probeErr == nil {
			t.Fatalf("revoked credential: stream returned %d bytes, error %v", n, probeErr)
		}
	}
	elapsed := time.Since(start)
	waitPeerClosed(t, "revoked credential on a new parent", parent)
	if got := target.payload(); len(got) != 0 {
		t.Fatalf("revoked credential delivered %d bytes to target", len(got))
	}
	// A stream error can be synthesized locally. Only the underlying TLS
	// read and the actual TLS write can supply evidence of a peer close.
	closedAfter := parent.readAt.Sub(start)
	var ne net.Error
	if errors.As(probeErr, &ne) && ne.Timeout() && (elapsed >= timeout/2 || closedAfter >= timeout/2) {
		t.Fatalf("revoked credential timed out after %v: %v (TLS read %v after %v)", elapsed, probeErr, parent.readErr, closedAfter)
	}
	if closedAfter >= timeout || writtenAfter >= timeout || (!anyTLSPeerClose(parent.readErr, false) && !anyTLSPeerClose(writeErr, true)) {
		t.Fatalf("no timely peer close: TLS read %v after %v, TLS write %v after %v", parent.readErr, closedAfter, writeErr, writtenAfter)
	}
	t.Logf("revoked credential: TLS read %v after %v, TLS write %v after %v, target 0 bytes", parent.readErr, closedAfter, writeErr, writtenAfter)
}

// Removing or resetting a user must close its live streams and idle
// authenticated sessions, and leave other users alone.
func TestAnyTLSRemovedUserLosesSessionAndStreams(t *testing.T) {
	echo := newAnyTLSEchoServer(t)
	port := freeTCPPort(t)
	instance := New(config.KernelConfig{
		Type: "singbox", LogLevel: "none",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	removed := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000001"}
	kept := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000002"}
	reset := model.UserSpec{ID: 3, UUID: "00000000-0000-4000-8000-000000000003"}
	users := []model.UserSpec{removed, kept, reset}
	startAnyTLSRemovalKernel(t, instance, port, users)
	t.Cleanup(instance.Stop)

	removedClient := newAnyTLSRemovalClient(t, port, removed.UUID)
	keptClient := newAnyTLSRemovalClient(t, port, kept.UUID)
	resetClient := newAnyTLSRemovalClient(t, port, reset.UUID)

	removedStream := removedClient.open(t, echo)
	keptStream := keptClient.open(t, echo)
	if err := anyTLSEcho(removedStream, "a1"); err != nil {
		t.Fatalf("removed user before removal: %v", err)
	}
	if err := anyTLSEcho(keptStream, "b1"); err != nil {
		t.Fatalf("kept user before removal: %v", err)
	}
	// The reset user's session is authenticated, then left idle in the pool.
	idle := resetClient.open(t, echo)
	if err := anyTLSEcho(idle, "c1"); err != nil {
		t.Fatalf("reset user before reset: %v", err)
	}
	idle.Close()
	waitAnyTLSStreams(t, instance, 2)
	requireParentOpen(t, resetClient.firstConn(t))

	// Live stream: removal closes it and the session under it.
	if n, err := instance.RemoveUsers([]model.UserSpec{removed}); err != nil || n != 1 {
		t.Fatalf("RemoveUsers = (%d, %v), want (1, nil)", n, err)
	}
	waitPeerClosed(t, "removed user", removedClient.firstConn(t))
	if err := anyTLSCut(removedStream); err != nil {
		t.Fatalf("live stream of a removed user: %v", err)
	}
	if err := anyTLSEcho(keptStream, "b2"); err != nil {
		t.Fatalf("kept user's live stream was disrupted: %v", err)
	}
	requireParentOpen(t, resetClient.firstConn(t))

	// The idle parent must be revoked without any further client traffic.
	resetUser := model.UserSpec{ID: reset.ID, UUID: "00000000-0000-4000-8000-0000000000c3"}
	if _, _, err := instance.UpdateUsers([]model.UserSpec{kept, resetUser}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	waitPeerClosed(t, "old UUID idle session", resetClient.firstConn(t))
	requireAnyTLSRejected(t, port, reset.UUID)

	if err := anyTLSEcho(keptStream, "b3"); err != nil {
		t.Fatalf("kept user's live stream was disrupted: %v", err)
	}
	fresh := newAnyTLSRemovalClient(t, port, resetUser.UUID).open(t, echo)
	if err := anyTLSEcho(fresh, "c3"); err != nil {
		t.Fatalf("new UUID after reset: %v", err)
	}
}

func waitAnyTLSStreams(t *testing.T, instance *SingBox, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, _, count, err := instance.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if count == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("live AnyTLS streams = %d, want %d", count, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	return port
}

func startAnyTLSRemovalKernel(t *testing.T, instance *SingBox, port int, users []model.UserSpec) {
	t.Helper()
	key, certificate, err := coreTLS.GenerateCertificate(nil, nil, time.Now, "anytls.test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	err = instance.Start(&model.NodeSpec{ListenIP: "127.0.0.1", Protocol: "anytls", NodeID: 9, ServerPort: port, TLS: 1}, users, kernel.TLSCert{CertPEM: certificate, KeyPEM: key})
	if err != nil {
		t.Fatalf("start AnyTLS kernel: %v", err)
	}
}

func startAnyTLSTestUser(t *testing.T) (*SingBox, int, model.UserSpec) {
	t.Helper()
	instance := New(config.KernelConfig{
		Type: "singbox", LogLevel: "none",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	port := freeTCPPort(t)
	user := model.UserSpec{ID: 7, UUID: "00000000-0000-4000-8000-000000000007"}
	startAnyTLSRemovalKernel(t, instance, port, []model.UserSpec{user})
	t.Cleanup(instance.Stop)
	return instance, port, user
}

func anyTLSInbound(t *testing.T, instance *SingBox) adapter.Inbound {
	t.Helper()
	for _, in := range service.FromContext[adapter.InboundManager](instance.ctx).Inbounds() {
		if in.Type() == "anytls" {
			return in
		}
	}
	t.Fatal("missing AnyTLS inbound")
	return nil
}

func TestAnyTLSCredentialRotation(t *testing.T) {
	for _, mode := range []string{"same-name-password-change", "remove-and-readd-ABA"} {
		t.Run(mode, func(t *testing.T) {
			echo := newAnyTLSEchoServer(t)
			instance, port, user := startAnyTLSTestUser(t)
			old := idleAnyTLSParent(t, instance, port, user.UUID, echo)
			password := user.UUID
			if mode == "same-name-password-change" {
				// The panel normally rotates name and password together. Exercise
				// a password-only change on the actual running inbound as well.
				password = "new-password"
				in := anyTLSInbound(t, instance).(adapter.UpdatableInbound[option.AnyTLSUser])
				if err := in.UpdateUsers([]option.AnyTLSUser{{Name: user.UUID, Password: password}}); err != nil {
					t.Fatal(err)
				}
			} else {
				if n, err := instance.RemoveUsers([]model.UserSpec{user}); err != nil || n != 1 {
					t.Fatalf("RemoveUsers = (%d, %v)", n, err)
				}
				if n, err := instance.AddUsers([]model.UserSpec{user}); err != nil || n != 1 {
					t.Fatalf("AddUsers = (%d, %v)", n, err)
				}
			}
			// Connect the new generation before waiting for the old close.
			fresh := newAnyTLSRemovalClient(t, port, password).open(t, echo)
			if err := anyTLSEcho(fresh, "after"); err != nil {
				t.Fatal(err)
			}
			waitPeerClosed(t, mode, old)
			if password != user.UUID {
				requireAnyTLSRejected(t, port, user.UUID)
			}
			if err := anyTLSEcho(fresh, "still authorized"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAnyTLSRevokeDuringPadding(t *testing.T) {
	instance, port, user := startAnyTLSTestUser(t)
	in := anyTLSInbound(t, instance).(adapter.TCPInjectableInbound)
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	ctx := instance.ctx
	go func() {
		defer close(done)
		in.NewConnection(ctx, server, adapter.InboundContext{}, nil)
	}()
	client := tls.Client(peer, &tls.Config{InsecureSkipVerify: true, ServerName: "anytls.test"})
	password := sha256.Sum256([]byte(user.UUID))
	if _, err := client.Write(append(password[:], 0, 8)); err != nil {
		t.Fatal(err)
	}
	// net.Pipe is synchronous. The separate TLS record can only be accepted
	// once the inbound authenticated the first record and started reading the
	// eight padding bytes. Never supply the remaining seven.
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if n, err := instance.RemoveUsers([]model.UserSpec{user}); err != nil || n != 1 {
		t.Fatalf("RemoveUsers = (%d, %v)", n, err)
	}
	if n, err := instance.AddUsers([]model.UserSpec{user}); err != nil || n != 1 {
		t.Fatalf("AddUsers = (%d, %v)", n, err)
	}
	if err := anyTLSCut(client); err != nil {
		t.Fatalf("revoked parent stuck in padding read: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("revoked padding reader did not exit")
	}
	fresh := newAnyTLSRemovalClient(t, port, user.UUID).open(t, newAnyTLSEchoServer(t))
	if err := anyTLSEcho(fresh, "re-added"); err != nil {
		t.Fatal(err)
	}
}

// A UDP-over-TCP stream rides on the AnyTLS session as a packet connection:
// removing its user must close that session too.
func TestAnyTLSRemovedUserLosesUDPOverTCPSession(t *testing.T) {
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], addr)
		}
	}()

	port := freeTCPPort(t)
	instance := New(config.KernelConfig{
		Type: "singbox", LogLevel: "none",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	removed := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000011"}
	kept := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000012"}
	startAnyTLSRemovalKernel(t, instance, port, []model.UserSpec{removed, kept})
	t.Cleanup(instance.Stop)

	parents := make(map[uint8]*peerClosedConn)
	for _, version := range []uint8{uot.LegacyVersion, uot.Version} {
		client := newAnyTLSRemovalClient(t, port, removed.UUID)
		stream := client.open(t, uot.RequestDestination(version))
		packets, err := (&uot.Client{Version: version}).DialEarlyConn(stream, true, singM.SocksaddrFromNet(echo.LocalAddr()))
		if err != nil {
			t.Fatal(err)
		}
		packets.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := packets.WriteTo([]byte("u1"), echo.LocalAddr()); err != nil {
			t.Fatalf("UoT v%d write: %v", version, err)
		}
		response := make([]byte, 16)
		if n, err := packets.Read(response); err != nil || string(response[:n]) != "u1" {
			t.Fatalf("UoT v%d echo before removal = %q, %v", version, response[:n], err)
		}
		packets.SetDeadline(time.Time{})
		parents[version] = client.firstConn(t)
	}
	for _, parent := range parents {
		requireParentOpen(t, parent)
	}

	if n, err := instance.RemoveUsers([]model.UserSpec{removed}); err != nil || n != 1 {
		t.Fatalf("RemoveUsers = (%d, %v), want (1, nil)", n, err)
	}
	for version, parent := range parents {
		waitPeerClosed(t, fmt.Sprintf("removed user's UoT v%d session", version), parent)
	}
}

// A full restart replaces the box; the old one keeps serving live
// connections while it drains. Users the restart removed must lose them at
// once, users that stay keep them.
func TestSingBoxRestartCutsRemovedUsersOnDrainingBox(t *testing.T) {
	instance := New(config.KernelConfig{Type: "singbox", LogLevel: "none"})
	removed := model.UserSpec{ID: 1, UUID: "00000000-0000-4000-8000-000000000021"}
	kept := model.UserSpec{ID: 2, UUID: "00000000-0000-4000-8000-000000000022"}
	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), []model.UserSpec{removed, kept})
	t.Cleanup(instance.Stop)

	oldTracker := instance.connTracker
	removedConn := &closeFlagConn{}
	keptConn := &closeFlagConn{}
	oldTracker.RoutedConnection(context.Background(), removedConn, removalMetadata("anytls", removed.UUID), nil, nil)
	keptWrapped := oldTracker.RoutedConnection(context.Background(), keptConn, removalMetadata("anytls", kept.UUID), nil, nil)
	// Let the old box finish draining once the test is done.
	t.Cleanup(func() { keptWrapped.Close() })

	startAnyTLSRemovalKernel(t, instance, freeTCPPort(t), []model.UserSpec{kept})
	if instance.connTracker == oldTracker {
		t.Fatal("restart did not replace the tracker")
	}
	waitClosed(t, "removed user's connection on the draining box", removedConn.closed.Load)
	stayOpen(t, "kept user's connection on the draining box", keptConn.closed.Load)
	stale := &closeFlagConn{}
	oldTracker.RoutedConnection(context.Background(), stale, removalMetadata("anytls", removed.UUID), nil, nil)
	if !stale.closed.Load() {
		t.Fatal("draining box served a new stream of the removed user")
	}
}
