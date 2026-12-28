package singbox

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

// RevokeUsers retires parents synchronously, but transport Close is async.
// A stream already queued for routing can reach the tracker after a UUID
// is revoked and then reassigned, even to the same ID. Bind the full grant
// at authentication and restore the public UUID before rule matching.
type anyTLSOwnerRegistry struct {
	adapter.InboundRegistry
	tracker *ConnTracker
}

func (r anyTLSOwnerRegistry) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag, kind string, options any) (adapter.Inbound, error) {
	gated := inboundRouter{Router: router, tracker: r.tracker, anyTLS: kind == "anytls"}
	if !gated.anyTLS {
		return r.InboundRegistry.Create(ctx, gated, logger, tag, kind, options)
	}
	original, ok := options.(*option.AnyTLSInboundOptions)
	if !ok || original == nil {
		return nil, fmt.Errorf("invalid AnyTLS options: %T", options)
	}
	opts := *original
	in := &ownedAnyTLS{tracker: r.tracker}
	opts.Users = in.bind(opts.Users)
	raw, err := r.InboundRegistry.Create(ctx, gated, logger, tag, kind, &opts)
	if err != nil {
		return nil, err
	}
	in.anyTLSInboundAPI, ok = raw.(anyTLSInboundAPI)
	if !ok {
		return nil, fmt.Errorf("unsupported AnyTLS inbound: %T", raw)
	}
	return in, nil
}

type anyTLSInboundAPI interface {
	adapter.TCPInjectableInbound
	adapter.UpdatableInbound[option.AnyTLSUser]
	adapter.UserSessionCloser
}

type ownedAnyTLS struct {
	anyTLSInboundAPI
	tracker *ConnTracker
	mu      sync.Mutex
	owners  map[string]userGrant
}

func anyTLSAuthName(uuid string, grant userGrant) string {
	return strconv.Itoa(grant.id) + ":" + strconv.FormatUint(grant.generation, 10) + ":" + uuid
}

func (in *ownedAnyTLS) bind(users []option.AnyTLSUser) []option.AnyTLSUser {
	// SetUserMap replaces the whole map. Keep this immutable snapshot for
	// translating UUIDs even after a draining tracker has dropped them.
	in.tracker.usersMu.RLock()
	in.owners = in.tracker.uuidMap
	in.tracker.usersMu.RUnlock()
	bound := make([]option.AnyTLSUser, 0, len(users))
	for _, user := range users {
		if grant, ok := in.owners[user.Name]; ok {
			user.Name = anyTLSAuthName(user.Name, grant)
			bound = append(bound, user)
		}
	}
	return bound
}

func (in *ownedAnyTLS) UpdateUsers(users []option.AnyTLSUser) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.anyTLSInboundAPI.UpdateUsers(in.bind(users))
}

// The controller always addresses the inbound by plain UUID.
func (in *ownedAnyTLS) resolve(users []string) []string {
	names := make([]string, 0, len(users))
	for _, uuid := range users {
		if grant, ok := in.owners[uuid]; ok {
			names = append(names, anyTLSAuthName(uuid, grant))
		}
	}
	return names
}

func (in *ownedAnyTLS) RevokeUsers(users ...string) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.anyTLSInboundAPI.RevokeUsers(in.resolve(users)...)
}

func (in *ownedAnyTLS) CloseUserSessions(users ...string) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.anyTLSInboundAPI.CloseUserSessions(in.resolve(users)...)
}

// Stop requests before rule evaluation or outbound dialing. Inbounds may
// already accept while the last services are still starting. Both the legacy
// and callback APIs are used by the supported protocols.
type inboundRouter struct {
	adapter.Router
	tracker *ConnTracker
	anyTLS  bool
}

func (r inboundRouter) admit(ctx context.Context, metadata *adapter.InboundContext) context.Context {
	if r.tracker.suspended.Load() {
		return nil
	}
	if r.anyTLS {
		return withAnyTLSOwner(ctx, metadata)
	}
	return ctx
}

type anyTLSOwnerKey struct{}

func withAnyTLSOwner(ctx context.Context, metadata *adapter.InboundContext) context.Context {
	rawID, rest, _ := strings.Cut(metadata.User, ":")
	rawGeneration, uuid, found := strings.Cut(rest, ":")
	id, err := strconv.Atoi(rawID)
	if !found || err != nil || id <= 0 || uuid == "" {
		return nil
	}
	generation, err := strconv.ParseUint(rawGeneration, 10, 64)
	if err != nil || generation == 0 {
		return nil
	}
	metadata.User = uuid
	return context.WithValue(ctx, anyTLSOwnerKey{}, userGrant{id: id, generation: generation})
}

func (r inboundRouter) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	ctx = r.admit(ctx, &metadata)
	if ctx == nil {
		_ = conn.Close()
		return net.ErrClosed
	}
	// Match the legacy synchronous API while retaining the Ex completion
	// callback even if the inbound context is canceled during shutdown.
	done := make(chan struct{})
	r.routeStream(ctx, conn, metadata, func(error) { close(done) })
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

func (r inboundRouter) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	ctx = r.admit(ctx, &metadata)
	if ctx == nil {
		_ = conn.Close()
		return net.ErrClosed
	}
	return r.Router.RoutePacketConnection(ctx, conn, metadata)
}

func (r inboundRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = r.admit(ctx, &metadata)
	if ctx == nil {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	r.routeStream(ctx, conn, metadata, onClose)
}

// ConnRelay invokes its completion callback after both copy goroutines
// have published their counters. Close alone can run earlier, including
// when the other direction or a forced kick interrupts the socket.
func (r inboundRouter) routeStream(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if !r.tracker.beginCopy() {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	r.Router.RouteConnectionEx(ctx, conn, metadata, N.OnceClose(N.AppendClose(onClose, func(error) { r.tracker.endCopy() })))
}

func (r inboundRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = r.admit(ctx, &metadata)
	if ctx == nil {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	r.Router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
