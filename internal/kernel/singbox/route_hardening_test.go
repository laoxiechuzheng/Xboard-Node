package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	singJSON "github.com/sagernet/sing/common/json"
	meta "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

func TestDeviceGateSwitchBarrier(t *testing.T) {
	for _, initial := range []int{0, 1} {
		s := New(config.KernelConfig{})
		a, b := newConnTracker(0, s.accounts), newConnTracker(0, s.accounts)
		a.SetUserMap(map[string]int{"u": 1})
		b.SetUserMap(map[string]int{"u": 1})
		us := s.accounts.users[1]
		paused, resume, started := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var rejects atomic.Int32
		s.SetDeviceGateFunc(func(string) (int, bool, func()) {
			close(paused)
			<-resume
			return initial, true, nil
		})
		first, second := make(chan bool, 1), make(chan bool, 1)
		go func() { first <- a.admitDevice(us, "u", 1, "192.0.2.1") }()
		<-paused
		if us.mu.TryLock() {
			us.mu.Unlock()
			close(resume)
			t.Fatal("read device gate outside user lock")
		}
		s.SetDeviceGateFunc(func(string) (int, bool, func()) {
			return 1 - initial, true, func() {
				us.online()
				rejects.Add(1)
			}
		})
		go func() { close(started); second <- b.admitDevice(us, "u", 1, "192.0.2.2") }()
		<-started
		close(resume)
		if !<-first || (<-second) != (initial == 1) || int(rejects.Load()) != 1-initial {
			t.Fatalf("bad gate transition from %d", initial)
		}
		if ips, n := us.online(); len(ips) != initial+1 || n != initial+1 {
			t.Fatalf("unexpected state: %v %d", ips, n)
		}
	}
}

func TestLegacyRejectRedactsCredentials(t *testing.T) {
	logs, err := os.CreateTemp(t.TempDir(), "reject-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	nlog.Init(logs, slog.LevelDebug, false)
	defer nlog.Init(nil, slog.LevelInfo, true)
	const secret = "SENTINEL-PRIVATE-UUID"
	ct := NewConnTracker(0)
	ct.SetUserMap(map[string]int{secret: 78})
	ct.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	us := ct.users[78]
	if !ct.admitDevice(us, secret, 78, "192.0.2.1") || ct.admitDevice(us, secret, 78, "192.0.2.2") {
		t.Fatal("legacy refusal missing")
	}
	raw, err := os.ReadFile(logs.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), "uid=78") {
		t.Fatalf("unsafe refusal log: %q", raw)
	}
}

type packetSpy struct {
	closeFlagPacketConn
	packets []meta.Socksaddr
	writes  []meta.Socksaddr
}

func (p *packetSpy) ReadPacket(b *buf.Buffer) (meta.Socksaddr, error) {
	if len(p.packets) == 0 {
		return meta.Socksaddr{}, io.EOF
	}
	next := p.packets[0]
	p.packets = p.packets[1:]
	_, err := b.WriteString("data")
	return next, err
}
func (p *packetSpy) WritePacket(b *buf.Buffer, dest meta.Socksaddr) error {
	b.Release()
	p.writes = append(p.writes, dest)
	return nil
}

func (p *packetSpy) WritePacketBatch(bs []*buf.Buffer, ds []meta.Socksaddr) error {
	buf.ReleaseMulti(bs)
	p.writes = append(p.writes, ds...)
	return nil
}

type fastPacketSpy struct{ packetSpy }

func (*fastPacketSpy) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }
func (p *fastPacketSpy) WaitReadPacket() (*buf.Buffer, meta.Socksaddr, error) {
	if len(p.packets) == 0 {
		return nil, meta.Socksaddr{}, io.EOF
	}
	d := p.packets[0]
	p.packets = p.packets[1:]
	return buf.As([]byte("data")), d, nil
}
func (p *fastPacketSpy) WaitReadPackets() ([]*buf.Buffer, []meta.Socksaddr, error) {
	if len(p.packets) == 0 {
		return nil, nil, io.EOF
	}
	ds := p.packets
	p.packets = nil
	bs := make([]*buf.Buffer, len(ds))
	for i := range bs {
		bs[i] = buf.As([]byte("data"))
	}
	return bs, ds, nil
}

func TestUoTGuardedWaitAndBatch(t *testing.T) {
	ct := NewConnTracker(0)
	ct.SetUserMap(map[string]int{"u": 1})
	ct.packetRules = packetRuleFixture(t, nil)
	md := removalMetadata("anytls", "u")
	md.Domain, md.Network, md.RouteOutbound = uot.LegacyMagicAddress, N.NetworkUDP, "direct"
	md.Destination = meta.ParseSocksaddr("0.0.0.0:0")
	ok := meta.ParseSocksaddr("192.0.2.22:53")
	bad := meta.ParseSocksaddr("[::]:0")
	base := &fastPacketSpy{}
	conn := ct.RoutedPacketConnection(t.Context(), base, md, nil, nil)
	defer conn.Close()
	reader, _ := N.UnwrapCountPacketReader(conn, nil)
	waiter, created := bufio.CreatePacketReadWaiter(reader)
	if !created {
		t.Fatal("native packet waiter lost")
	}
	base.packets = []meta.Socksaddr{bad}
	if b, _, err := waiter.WaitReadPacket(); !errors.Is(err, errPacketDestinationBlocked) || b != nil {
		t.Fatalf("raw waiter bypass: %v", err)
	}
	base.packets = []meta.Socksaddr{bad, ok, bad}
	out := &packetSpy{}
	if n, err := bufio.CopyPacket(out, conn); n != 4 || !errors.Is(err, io.EOF) || len(out.writes) != 1 || out.writes[0] != ok {
		t.Fatalf("bad batch read %d %v %v", n, err, out.writes)
	}
	writer, _ := N.UnwrapCountPacketWriter(conn, nil)
	batch, created := bufio.CreatePacketBatchWriter(writer)
	if !created {
		t.Fatal("native batch writer lost")
	}
	if err := batch.WritePacketBatch([]*buf.Buffer{buf.As([]byte("bad")), buf.As([]byte("ok"))}, []meta.Socksaddr{bad, ok}); err != nil || len(base.writes) != 1 || base.writes[0] != ok {
		t.Fatalf("bad batch write %v %v", err, base.writes)
	}
	if traffic, _, _ := ct.GetUserTraffic(); traffic[1] != [2]int64{4, 2} {
		t.Fatalf("wrong batch accounting: %v", traffic)
	}
}

func packetRuleFixture(t *testing.T, custom []map[string]any) []adapter.Rule {
	t.Helper()
	encoded, err := json.Marshal(buildRoutes(nil, nil, custom))
	if err != nil {
		t.Fatal(err)
	}
	opts, err := singJSON.UnmarshalExtendedContext[option.RouteOptions](t.Context(), encoded)
	if err != nil {
		t.Fatal(err)
	}
	var rules []adapter.Rule
	for _, opt := range opts.Rules {
		r, err := rule.NewRule(t.Context(), log.NewNOPFactory().Logger(), opt, true)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	return rules
}

func TestUoTPacketTargetsBeforeForward(t *testing.T) {
	ct := NewConnTracker(0)
	ct.SetUserMap(map[string]int{"u": 1})
	ct.packetRules = packetRuleFixture(t, []map[string]any{
		{"ip_cidr": []string{"127.0.0.1/32"}, "port": 6000, "outbound": "direct"},
		{"ip_cidr": []string{"192.168.0.0/16"}, "outbound": "proxy"},
	})
	for _, domain := range []string{uot.LegacyMagicAddress, uot.MagicAddress} {
		md := removalMetadata("anytls", "u")
		md.Domain, md.Network, md.RouteOutbound = domain, "udp", "direct"
		md.Destination = meta.ParseSocksaddr("0.0.0.0:0")
		for _, target := range []string{"127.0.0.1:11000", "0.0.0.0:0", "0.0.0.0:53", "0.1.2.3:0", "[::]:0", "[::]:53", "[::1]:80", "[::ffff:127.0.0.1]:80", "192.168.0.2:80", "10.1.2.3:12", "169.254.2.3:4000", "[fc00::1]:443"} {
			bad := meta.ParseSocksaddr(target)
			base := &packetSpy{packets: []meta.Socksaddr{bad}}
			conn := ct.RoutedPacketConnection(t.Context(), base, md, nil, nil)
			out := &packetSpy{}
			if n, err := bufio.CopyPacket(out, conn); n != 0 || !errors.Is(err, errPacketDestinationBlocked) || len(out.writes) != 0 {
				t.Fatalf("source %q: %d %v %v", target, n, err, out.writes)
			}
			if n, err := bufio.CopyPacket(conn, &packetSpy{packets: []meta.Socksaddr{bad}}); n != 0 || !errors.Is(err, errPacketDestinationBlocked) || len(base.writes) != 0 {
				t.Fatalf("destination %q: %d %v %v", target, n, err, base.writes)
			}
			conn.Close()
		}
		allow := meta.ParseSocksaddr("127.0.0.1:6000")
		public := meta.ParseSocksaddr("192.0.2.63:53")
		base := &packetSpy{packets: []meta.Socksaddr{public, allow, meta.ParseSocksaddr("10.0.0.1:80")}}
		conn := ct.RoutedPacketConnection(t.Context(), base, md, nil, nil)
		out := &packetSpy{}
		if n, err := bufio.CopyPacket(out, conn); n != 8 || !errors.Is(err, errPacketDestinationBlocked) || len(out.writes) != 2 || out.writes[0] != public || out.writes[1] != allow {
			t.Fatalf("per packet targets: %d %v %v", n, err, out.writes)
		}
		if err := conn.WritePacket(buf.As([]byte("ok")), allow); err != nil || len(base.writes) != 1 {
			t.Fatal("explicit override lost")
		}
		conn.Close()
	}
	if traffic, _, _ := ct.GetUserTraffic(); traffic[1] != [2]int64{16, 4} {
		t.Fatalf("unexpected accounting: %v", traffic)
	}
}

type relayBarrier struct {
	adapter.Router
	tracker         *ConnTracker
	closed, release chan struct{}
}

func (b *relayBarrier) RouteConnectionEx(ctx context.Context, conn net.Conn, md adapter.InboundContext, onClose N.CloseHandlerFunc) {
	tracked := b.tracker.RoutedConnection(ctx, conn, md, nil, nil)
	writer, counters := N.UnwrapCountWriter(tracked, nil)
	if _, err := writer.Write([]byte("tail")); err != nil {
		panic(err)
	}
	tracked.Close()
	close(b.closed)
	<-b.release
	for _, count := range counters {
		count(4)
	}
	onClose(nil)
}

func TestStopWaitsForRelayCounterAfterClose(t *testing.T) {
	s := New(config.KernelConfig{})
	ct := newConnTracker(0, s.accounts)
	ct.SetUserMap(map[string]int{"u": 1})
	r := &relayBarrier{tracker: ct, closed: make(chan struct{}), release: make(chan struct{})}
	router := inboundRouter{Router: r, tracker: ct}
	go router.RouteConnectionEx(t.Context(), &testConn{}, removalMetadata("vless", "u"), nil)
	<-r.closed
	if ct.ActiveCount() != 0 || ct.copies.Load() != 1 {
		t.Fatal("socket lifetime and relay lifetime confused")
	}
	ct.suspended.Store(true)
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	select {
	case <-done:
		t.Fatal("Stop returned before tail callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(r.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop did not finish after relay")
	}
	if traffic, _, _ := s.accounts.GetUserTraffic(); traffic[1] != [2]int64{0, 4} || ct.copies.Load() != 0 {
		t.Fatalf("missing tail: %v", traffic)
	}
}

func TestStopBoundsOutstandingCopyAndRecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(config.KernelConfig{})
		ct := newConnTracker(0, s.accounts)
		if !ct.beginCopy() {
			t.Fatal("expected active copy")
		}
		d := &drainingBox{tracker: ct, retire: make(chan struct{}), closed: make(chan struct{})}
		s.draining = map[*ConnTracker]*drainingBox{ct: d}
		start := time.Now()
		s.Stop()
		if elapsed := time.Since(start); elapsed != drainTimeout+time.Second {
			t.Fatalf("recycle deadline: %v", elapsed)
		}
		if ct.beginCopy() {
			t.Fatal("admitted after stop")
		}
		close(d.closed)
		start = time.Now()
		s.Stop()
		if elapsed := time.Since(start); elapsed != drainTimeout+time.Second {
			t.Fatalf("pending copy deadline: %v", elapsed)
		}
		ct.endCopy()
		s.Stop()
	})
}
