package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/tracker"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	singJSON "github.com/sagernet/sing/common/json"
	singM "github.com/sagernet/sing/common/metadata"
	"golang.org/x/time/rate"
)

var _ interface {
	SetDeviceGateFunc(func(string) (int, bool, func()))
	CoreVersion() string
} = (*SingBox)(nil)

func TestDeviceGateAcrossGenerations(t *testing.T) {
	s := New(config.KernelConfig{})
	if v := s.CoreVersion(); v == "" || v == "unknown" || (constant.Version != "" && constant.Version != "unknown" && v != constant.Version) {
		t.Fatalf("core version = %q", s.CoreVersion())
	}
	for addr, want := range map[string]string{
		"1.2.3.4:1000": "1.2.3.4", "[2001:db8::1]:443": "2001:db8::1",
		"::ffff:1.2.3.4": "1.2.3.4", "[::ffff:1.2.3.4]:443": "1.2.3.4",
	} {
		if got := normalizeSourceIP(addr); got != want {
			t.Errorf("normalizeSourceIP(%q) = %q, want %q", addr, got, want)
		}
	}

	old := newConnTracker(0, s.accounts)
	current := newConnTracker(0, s.accounts)
	s.connTracker = current
	s.draining = map[*ConnTracker]*drainingBox{old: {tracker: old}}
	for _, ct := range []*ConnTracker{old, current} {
		ct.SetUserMap(map[string]int{"user": 1})
		ct.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	}
	var rejected int
	policy := func(limit int, hard bool) {
		s.SetDeviceGateFunc(func(uuid string) (int, bool, func()) {
			if uuid != "user" {
				t.Fatalf("gate UUID = %q", uuid)
			}
			return limit, hard, func() {
				// Taking the same user's read lock proves rejection is lock-free.
				s.accounts.users[1].online()
				rejected++
			}
		})
	}
	policy(0, true)
	first, second := &testConn{}, &testConn{}
	a := old.RoutedConnection(t.Context(), first, testInboundContext("user", "10.0.0.2"), nil, nil)
	b := current.RoutedConnection(t.Context(), second, testInboundContext("user", "10.0.0.3"), nil, nil)
	policy(1, true)
	s.UpdateGlobalDevices(map[int][]string{1: {"10.0.0.1:45"}})
	udp := &closeFlagPacketConn{}
	c := current.RoutedPacketConnection(t.Context(), udp, testInboundContext("user", "::ffff:10.0.0.2"), nil, nil)
	denied := &testConn{}
	old.RoutedConnection(t.Context(), denied, testInboundContext("user", "10.0.0.1"), nil, nil)
	if !denied.closed.Load() || rejected != 1 || first.closed.Load() || second.closed.Load() || udp.closed.Load() {
		t.Fatal("hard cap failed to preserve existing IPs or admitted a new one")
	}
	_, ips, live := s.accounts.GetUserTraffic()
	if live != 3 || len(ips[1]) != 2 || !ips[1]["10.0.0.2"] {
		t.Fatalf("live=%d IPs=%v", live, ips)
	}
	policy(3, true)
	d := current.RoutedConnection(t.Context(), &testConn{}, testInboundContext("user", "10.0.0.1"), nil, nil)
	policy(0, true)
	e := old.RoutedConnection(t.Context(), &testConn{}, testInboundContext("user", "10.0.0.4"), nil, nil)
	if _, _, n := s.accounts.GetUserTraffic(); n != 5 || s.connTracker != current || s.draining[old] == nil {
		t.Fatalf("threshold switch interrupted a connection or replaced the tracker, live=%d", n)
	}
	policy(1, false)
	legacy := &testConn{}
	current.RoutedConnection(t.Context(), legacy, testInboundContext("user", "10.0.0.5"), nil, nil)
	if !legacy.closed.Load() || rejected != 1 {
		t.Fatal("legacy gate did not use its original ordering")
	}
	s.SetDeviceGateFunc(nil)
	legacy = &testConn{}
	old.RoutedConnection(t.Context(), legacy, testInboundContext("user", "10.0.0.5"), nil, nil)
	if !legacy.closed.Load() || rejected != 1 {
		t.Fatal("nil gate did not restore the old lookup")
	}
	for _, conn := range []io.Closer{a, b, c, d, e} {
		conn.Close()
		conn.Close()
	}
	if _, ips, n := s.accounts.GetUserTraffic(); n != 0 || len(ips) != 0 || old.ActiveCount() != 0 || current.ActiveCount() != 0 {
		t.Fatalf("references leaked: live=%d IPs=%v", n, ips)
	}
}

func TestDeviceGateConcurrentAdmission(t *testing.T) {
	s := New(config.KernelConfig{})
	ct := []*ConnTracker{newConnTracker(0, s.accounts), newConnTracker(0, s.accounts)}
	for _, tr := range ct {
		tr.SetUserMap(map[string]int{"user": 1})
	}
	var rejected atomic.Int64
	s.SetDeviceGateFunc(func(string) (int, bool, func()) { return 5, true, func() { rejected.Add(1) } })
	var wg sync.WaitGroup
	var conns [64]io.Closer
	for i := range conns {
		wg.Go(func() {
			conns[i] = ct[i%2].RoutedConnection(t.Context(), &testConn{}, testInboundContext("user", fmt.Sprintf("192.0.2.%d", i+1)), nil, nil)
		})
	}
	wg.Wait()
	if _, ips, n := s.accounts.GetUserTraffic(); n != 5 || len(ips[1]) != 5 || rejected.Load() != 59 {
		t.Fatalf("live=%d ips=%v rejected=%d", n, ips, rejected.Load())
	}
	for _, c := range conns {
		c.Close()
	}
}

func TestAccountingRetirementAndFastReadmission(t *testing.T) {
	a := newAccounting()
	old, current := newConnTracker(0, a), newConnTracker(0, a)
	grants := map[string]int{"user": 1}
	old.SetUserMap(grants)
	current.SetUserMap(grants)
	c := old.RoutedConnection(t.Context(), &testConn{}, testInboundContext("user", "192.0.2.1"), nil, nil).(*trackedConn)
	_, up := c.UnwrapReader()
	_, down := c.UnwrapWriter()
	up[0](25)
	down[0](40)
	c.Close()
	old.SetUserMap(nil)
	report := tracker.New()
	sample := func() { report.Process(a.GetUserTraffic()) }
	for range 5 {
		sample()
	}
	if got := report.FlushTraffic()[1]; got != [2]int64{25, 40} || a.users[1] != c.us {
		t.Fatalf("live grant lost or duplicate accounting: %v", got)
	}
	current.SetUserMap(nil)
	for range 2 {
		sample()
	}
	if a.users[1] == nil {
		t.Fatal("early retirement")
	}
	up[0](7)
	sample()
	if got := report.FlushTraffic()[1]; got != [2]int64{7, 0} {
		t.Fatalf("lost final bytes: %v", got)
	}
	for range 3 {
		sample()
	}
	if a.users[1] != nil || old.uuidOwners["user"] != 1 || current.uuidOwners["user"] != 1 {
		t.Fatal("wrong retirement scope")
	}
	current.SetUserMap(grants)
	d := current.RoutedConnection(t.Context(), &testConn{}, testInboundContext("user", "192.0.2.1"), nil, nil).(*trackedConn)
	defer d.Close()
	_, newUp := d.UnwrapReader()
	newUp[0](100)
	down[0](65)
	sample()
	if got := report.FlushTraffic()[1]; got != [2]int64{100, 65} {
		t.Fatalf("re-added UID and late callback: %v", got)
	}
	sample()
	if got := report.FlushTraffic(); len(got) != 0 {
		t.Fatalf("duplicate: %v", got)
	}
}

type burstPacketConn struct {
	closeFlagPacketConn
	writes []string
}

func (p *burstPacketConn) ReadPacket(b *buf.Buffer) (singM.Socksaddr, error) {
	_, err := b.WriteString("abcdefg")
	return singM.Socksaddr{}, err
}

func (p *burstPacketConn) WritePacket(b *buf.Buffer, _ singM.Socksaddr) error {
	p.writes = append(p.writes, string(b.Bytes()))
	b.Release()
	return nil
}

type shortBurstConn struct{ testConn }

func (c *shortBurstConn) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestTrackedBurstAccounting(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ct := NewConnTracker(0)
	ct.SetUserMap(map[string]int{"user": 1})
	ct.SetSpeedLimitFunc(func(string) *rate.Limiter { return rate.NewLimiter(1e8, 3) })
	md := testInboundContext("user", "192.0.2.1")
	data := []byte("abcdefg")
	base := &testConn{reads: [][]byte{data}}
	c := ct.RoutedConnection(ctx, base, md, nil, nil).(*trackedConn)
	defer c.Close()
	if n, err := c.Write(data); n != 7 || err != nil || len(base.writes) != 3 || !bytes.Equal(bytes.Join(base.writes, nil), data) {
		t.Fatalf("TCP write=%d err=%v chunks=%q", n, err, base.writes)
	}
	if n, err := c.Read(make([]byte, 7)); n != 7 || err != nil {
		t.Fatalf("TCP read=%d err=%v", n, err)
	}
	packet := &burstPacketConn{}
	p := ct.RoutedPacketConnection(ctx, packet, md, nil, nil).(*trackedPacketConn)
	defer p.Close()
	if err := p.WritePacket(buf.As(data), singM.Socksaddr{}); err != nil || !slices.Equal(packet.writes, []string{"abcdefg"}) {
		t.Fatalf("UDP datagram split or truncated: %q err=%v", packet.writes, err)
	}
	b := buf.New()
	defer b.Release()
	if _, err := p.ReadPacket(b); err != nil || !bytes.Equal(b.Bytes(), data) {
		t.Fatalf("UDP read=%q err=%v", b.Bytes(), err)
	}
	_, up := c.UnwrapReader()
	_, down := p.UnwrapPacketWriter()
	up[0](13)
	down[0](19)
	if traffic, _, _ := ct.GetUserTraffic(); traffic[1] != [2]int64{27, 33} || ctx.Err() != nil {
		t.Fatalf("burst accounting: %v ctx=%v", traffic, ctx.Err())
	}
	short := ct.RoutedConnection(ctx, &shortBurstConn{}, md, nil, nil)
	defer short.Close()
	if n, err := short.Write(data); n != 2 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write=%d err=%v", n, err)
	}
	cancel()
	if n, err := c.Write(data); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled write=%d err=%v", n, err)
	}
	if err := p.WritePacket(buf.As(data), singM.Socksaddr{}); !errors.Is(err, context.Canceled) || len(packet.writes) != 1 {
		t.Fatalf("canceled packet err=%v", err)
	}
	if traffic, _, _ := ct.GetUserTraffic(); traffic[1] != [2]int64{27, 35} {
		t.Fatalf("counted unwritten bytes: %v", traffic)
	}
}

func TestCacheParentsAndTargetBlocks(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "node", "rules")
	opts := option.Options{Experimental: &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{Path: filepath.Join(dir, "cache.db")}}}
	var resources boxResources
	if err := resources.resolve(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled cache directory: %v", err)
	}
	opts.Experimental.CacheFile.Enabled = true
	if err := resources.resolve(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("cache directory: %v", err)
	}
	blocked := filepath.Join(root, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opts.Experimental.CacheFile.Path = filepath.Join(blocked, "cache.db")
	if err := new(boxResources).resolve(t.Context(), opts); err == nil {
		t.Fatal("cache directory creation failure hidden")
	}

	rules := buildRoutes(nil, nil, []M{{"outbound": "socks-proxy"}})["rules"].([]M)
	if rules[0]["outbound"] != "socks-proxy" {
		t.Fatal("custom route lost priority")
	}
}

// Match the rendered rules using the pinned core, including its AND
// semantics for destination IP, port range and network.
func TestSingBoxTargetRuleMatching(t *testing.T) {
	encoded, err := json.Marshal(buildRoutes(nil, nil, nil))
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
	for _, tc := range []struct{ network, target, want string }{
		{"tcp", "0.0.0.0:80", "block"},
		{"tcp", "0.1.2.3:0", "block"},
		{"udp", "0.0.0.0:53", "block"},
		{"udp", "0.1.2.3:1", "block"},
		{"udp", "0.255.255.255:65535", "block"},
		{"tcp", "[::]:80", "block"},
		{"udp", "[::]:53", "block"},
		{"udp", "0.0.0.0:0", "direct"},
		{"udp", "127.0.0.1:0", "block"},
		{"tcp", "127.0.0.1:11000", "block"},
		{"udp", "192.0.2.1:53", "direct"},
		{"tcp", "192.0.2.1:80", "direct"},
	} {
		md := adapter.InboundContext{Network: tc.network, Destination: singM.ParseSocksaddr(tc.target)}
		got := opts.Final.Tag
		for _, r := range rules {
			md.ResetRuleCache()
			if r.Match(&md) {
				got = r.Action().(*rule.RuleActionRoute).Outbound
				break
			}
		}
		if got != tc.want {
			t.Errorf("%s %s: got %s, want %s", tc.network, tc.target, got, tc.want)
		}
	}
}

func TestStopJoinsRemainingDrains(t *testing.T) {
	s := New(config.KernelConfig{})
	s.draining = make(map[*ConnTracker]*drainingBox)
	// Simulate a failed replacement with no current box, leaving two
	// independent recyclers, each of which publishes its final count.
	var drains []*drainingBox
	for i := range 2 {
		ct := newConnTracker(0, s.accounts)
		ct.SetUserMap(map[string]int{"user": i + 1})
		d := &drainingBox{tracker: ct, retire: make(chan struct{}), closed: make(chan struct{})}
		s.draining[ct] = d
		drains = append(drains, d)
	}
	for i, d := range drains {
		us := s.accounts.users[i+1]
		go func() {
			for _, other := range drains {
				select {
				case <-other.retire:
				case <-t.Context().Done():
					return
				}
			}
			us.record(&us.upload, 11)
			d.tracker.SetUserMap(nil)
			close(d.closed)
		}()
	}
	done := make(chan struct{})
	go func() { s.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop did not join both generations in parallel")
	}
	traffic, _, _ := s.accounts.GetUserTraffic()
	if len(s.draining) != 0 || traffic[1][0] != 11 || traffic[2][0] != 11 {
		t.Fatalf("draining=%d traffic=%v", len(s.draining), traffic)
	}
	s.Stop()
}
