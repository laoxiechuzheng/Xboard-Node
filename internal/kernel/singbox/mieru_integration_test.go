package singbox

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mieru"
	singM "github.com/sagernet/sing/common/metadata"
)

// Mieru replaces the inbound instead of updating its users in place. An
// unsuccessful transition to zero used to leave the old ID in the node's
// user list, so adding that same ID again did not restore the listener.
func TestMieruLastUserRejoin(t *testing.T) {
	for _, transport := range []string{"TCP", "UDP"} {
		for _, mode := range []string{"RemoveAdd", "UpdateUsers"} {
			t.Run(transport+"/"+mode, func(t *testing.T) {
				port := mieruBindPort(t, transport, 0)
				node := &model.NodeSpec{ListenIP: "127.0.0.1", Protocol: "mieru", NodeID: 7, ServerPort: port, Transport: transport}
				user := model.UserSpec{ID: 42, UUID: "00000000-0000-4000-8000-000000000042"}
				users := []model.UserSpec{user}
				audit := &hysteria2AuditCapture{}
				server := New(config.KernelConfig{
					LogLevel: "none", AuditSink: audit,
					CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
				})
				if err := server.Start(node, users, kernel.TLSCert{}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(server.Stop)

				target := newRecordingEchoServer(t)
				checkEcho := func(stage string) {
					t.Helper()
					before := len(audit.snapshot())
					mieruEcho(t, node, user.UUID, target.addr, stage)
					events := audit.snapshot()
					if len(events) != before+1 {
						t.Fatalf("%s: expected one new authenticated connection, got %d", stage, len(events)-before)
					}
					event := events[before]
					if event.UserID != user.ID || event.UUID != user.UUID || event.Protocol != "mieru" || event.Target != target.addr.String() {
						t.Fatalf("%s: wrong Mieru audit event: %+v", stage, event)
					}
				}
				checkEcho("before")

				if mode == "RemoveAdd" {
					if n, err := server.RemoveUsers(users); err != nil || n != 1 {
						t.Fatalf("RemoveUsers = (%d, %v)", n, err)
					}
				} else if a, r, err := server.UpdateUsers(nil); err != nil || a != 0 || r != 1 {
					t.Fatalf("clear users = (%d, %d, %v)", a, r, err)
				}
				if !server.IsRunning() || len(server.users) != 0 {
					t.Fatal("node did not commit the empty user set")
				}
				// An exclusive rebind proves there is no listener accepting
				// clients. A UDP dial alone succeeds even with no server.
				mieruBindPort(t, transport, port)

				if mode == "RemoveAdd" {
					if n, err := server.AddUsers(users); err != nil || n != 1 {
						t.Fatalf("AddUsers = (%d, %v)", n, err)
					}
				} else if a, r, err := server.UpdateUsers(users); err != nil || a != 1 || r != 0 {
					t.Fatalf("restore users = (%d, %d, %v)", a, r, err)
				}
				checkEcho("after")
				if got := target.payload(); got != "beforeafter" {
					t.Fatalf("target received %q", got)
				}
			})
		}
	}
}

func mieruBindPort(t *testing.T, transport string, port int) int {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if transport == "TCP" {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	c, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func mieruEcho(t *testing.T, node *model.NodeSpec, uuid string, target net.Addr, payload string) {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	client, err := mieru.NewOutbound(t.Context(), nil, logger, "client", option.MieruOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(node.ServerPort)},
		Transport:     node.Transport, UserName: uuid, Password: uuid,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(t.Context(), logger)
	defer scope.Close()
	if err := scope.Start("client", client.(adapter.Lifecycle), adapter.StartStateStart); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", singM.SocksaddrFromNet(target))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := tunnelEcho(conn, payload); err != nil {
		t.Fatal(err)
	}
}
