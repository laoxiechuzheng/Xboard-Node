package singbox

import (
	"maps"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/tracker"
	coreTLS "github.com/sagernet/sing-box/common/tls"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

// Use the same Process/FlushTraffic consumer as Service. Only application
// bytes count, including the tail of a box already replaced by Reload.
func checkAccounting(t *testing.T, s *SingBox, report *tracker.Tracker, uid, total, delta, active int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		traffic, ips, count, err := s.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want := [2]int64{int64(total), int64(total)}
		// The final write counter may run just after the peer receives its echo.
		if (traffic[uid] != want || count != active) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		report.Process(traffic, ips, count)
		got := report.FlushTraffic()
		var wantFlush map[int][2]int64
		if delta > 0 {
			wantFlush = map[int][2]int64{uid: {int64(delta), int64(delta)}}
		}
		if len(traffic) != 1 || traffic[uid] != want || !maps.Equal(got, wantFlush) {
			t.Fatalf("cumulative=%v flush=%v, want %d and %d per direction", traffic, got, total, delta)
		}
		if report.ActiveConnections() != active || (active == 0 && len(ips) != 0) ||
			(active > 0 && (len(ips) != 1 || len(ips[uid]) != 1 || !ips[uid]["127.0.0.1"])) {
			t.Fatalf("live connections=%d IPs=%v, want %d on loopback", count, ips, active)
		}
		report.Process(traffic, ips, count)
		if duplicate := report.FlushTraffic(); len(duplicate) != 0 {
			t.Fatalf("repeated snapshot charged twice: %v", duplicate)
		}
		t.Logf("uid=%d cumulative=%v flush=%v live=%d ips=%v", uid, traffic[uid], got, count, ips[uid])
		return
	}
}

func accountingDialer(t *testing.T, network string, uuid string) func(int) net.Conn {
	t.Helper()
	if network == "tcp" {
		target := newAnyTLSEchoServer(t)
		return func(port int) net.Conn {
			return newAnyTLSRemovalClient(t, port, uuid).open(t, target)
		}
	}
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()
	return func(port int) net.Conn {
		stream := newAnyTLSRemovalClient(t, port, uuid).open(t, uot.RequestDestination(uot.Version))
		conn, err := (&uot.Client{Version: uot.Version}).DialEarlyConn(stream, true, singM.SocksaddrFromNet(echo.LocalAddr()))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
}

func accountingEcho(t *testing.T, conn net.Conn, n int) {
	t.Helper()
	if err := anyTLSEcho(conn, strings.Repeat("a", n)); err != nil {
		t.Fatal(err)
	}
}

// Exercise the unwrap functions used by sing's real packet pump. Invoking
// the wrapper's methods directly would miss writers skipped before counting.
func TestSingBoxAccountingPacketCounterPath(t *testing.T) {
	ct := NewConnTracker(0)
	ct.SetUserMap(map[string]int{"u": 1})
	base := &closeFlagPacketConn{}
	conn := ct.RoutedPacketConnection(t.Context(), base, removalMetadata("anytls", "u"), nil, nil)
	defer conn.Close()
	reader, upload := N.UnwrapCountPacketReader(conn, nil)
	writer, download := N.UnwrapCountPacketWriter(conn, nil)
	if reader != base || writer != base || len(upload) != 1 || len(download) != 1 {
		t.Fatalf("unwrapped %T/%T with %d/%d counters, want the underlying packet connection and one per direction", reader, writer, len(upload), len(download))
	}
	upload[0](37)
	download[0](89)
	if traffic, _, _ := ct.GetUserTraffic(); traffic[1] != [2]int64{37, 89} {
		t.Fatalf("packet accounting = %v, want [37 89]", traffic)
	}
}

func TestSingBoxAccountingAcrossReload(t *testing.T) {
	for _, network := range []string{"tcp", "uot"} {
		for _, tc := range []struct {
			name  string
			fresh int
		}{{"larger", 150}, {"smaller", 30}, {"old-only", 0}} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				s, port, user := startAnyTLSTestUser(t)
				report := tracker.New()
				dial := accountingDialer(t, network, user.UUID)
				old := dial(port)
				previous := s.connTracker
				accountingEcho(t, old, 100)
				checkAccounting(t, s, report, user.ID, 100, 100, 1)
				accountingEcho(t, old, 20)
				node := *s.nodeConfig
				node.ServerPort = freeTCPPort(t)
				if err := s.Reload(&node, []model.UserSpec{user}, s.tls); err != nil {
					t.Fatal(err)
				}
				if s.connTracker == previous || !drainingTrackers(s)[previous] {
					t.Fatal("expected the old box to be draining")
				}
				accountingEcho(t, old, 13)
				current := 0
				if tc.fresh > 0 {
					accountingEcho(t, dial(node.ServerPort), tc.fresh)
					current = 1
				}
				if previous.ActiveCount() != 1 || s.connTracker.ActiveCount() != current {
					t.Fatalf("per-box active counts: previous=%d current=%d", previous.ActiveCount(), s.connTracker.ActiveCount())
				}
				checkAccounting(t, s, report, user.ID, 133+tc.fresh, 33+tc.fresh, 1+current)
				accountingEcho(t, old, 17)
				old.Close()
				waitClosed(t, "draining tracker", func() bool { return !drainingTrackers(s)[previous] })
				checkAccounting(t, s, report, user.ID, 150+tc.fresh, 17, current)
			})
		}
	}
}

// The last unsampled bytes belong to the previous owner even when the next
// box has no grant for that account. Never transfer its balance to a new UID.
func TestSingBoxAccountingAfterOwnerChange(t *testing.T) {
	s, port, a := startAnyTLSTestUser(t)
	report := tracker.New()
	old := accountingDialer(t, "tcp", a.UUID)(port)
	accountingEcho(t, old, 100)
	checkAccounting(t, s, report, a.ID, 100, 100, 1)
	accountingEcho(t, old, 20)
	node := *s.nodeConfig
	node.ServerPort = freeTCPPort(t)
	b := model.UserSpec{ID: a.ID + 1, UUID: a.UUID}
	if err := s.Reload(&node, []model.UserSpec{b}, s.tls); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, "former owner's box", func() bool { return len(drainingTrackers(s)) == 0 })
	accountingEcho(t, accountingDialer(t, "tcp", b.UUID)(node.ServerPort), 30)
	deadline := time.Now().Add(time.Second)
	for {
		traffic, ips, live, err := s.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if traffic[b.ID] != [2]int64{30, 30} && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		report.Process(traffic, ips, live)
		got := report.FlushTraffic()
		if len(traffic) != 2 || traffic[a.ID] != [2]int64{120, 120} || traffic[b.ID] != [2]int64{30, 30} ||
			len(got) != 2 || got[a.ID] != [2]int64{20, 20} || got[b.ID] != [2]int64{30, 30} ||
			len(ips[a.ID]) != 0 || !ips[b.ID]["127.0.0.1"] || live != 1 {
			t.Fatalf("ownership accounting: traffic=%v flush=%v ips=%v live=%d", traffic, got, ips, live)
		}
		return
	}
}

func TestSingBoxAccountingCacheHandoff(t *testing.T) {
	for _, network := range []string{"tcp", "uot"} {
		t.Run(network, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.KernelConfig{
				Type: "singbox", LogLevel: "none", CustomConfig: filepath.Join(dir, "custom.json"),
				CustomRoute: []M{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
			}
			a, b := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")
			writeReloadCache(t, cfg.CustomConfig, a, M{})
			s := New(cfg)
			user := model.UserSpec{ID: 11, UUID: "00000000-0000-4000-8000-000000000011"}
			users := []model.UserSpec{user}
			port := freeTCPPort(t)
			startAnyTLSRemovalKernel(t, s, port, users)
			t.Cleanup(s.Stop)
			restart := func(path string) int {
				writeReloadCache(t, cfg.CustomConfig, path, M{})
				next := *s.nodeConfig
				next.ServerPort = freeTCPPort(t)
				if err := s.Start(&next, users, s.tls); err != nil {
					t.Fatal(err)
				}
				return next.ServerPort
			}
			report := tracker.New()
			dial := accountingDialer(t, network, user.UUID)
			first := dial(port)
			accountingEcho(t, first, 100)
			checkAccounting(t, s, report, user.ID, 100, 100, 1)
			accountingEcho(t, first, 20)
			// Same file: A must close synchronously before its successor.
			second := dial(restart(a))
			accountingEcho(t, second, 150)
			checkAccounting(t, s, report, user.ID, 270, 170, 1)
			accountingEcho(t, second, 5)
			third := dial(restart(b))
			accountingEcho(t, third, 13)
			accountingEcho(t, second, 7)
			fourth := dial(restart(a))
			accountingEcho(t, third, 11)
			accountingEcho(t, fourth, 17)
			checkAccounting(t, s, report, user.ID, 323, 53, 2)
			third.Close()
			waitClosed(t, "cache drain", func() bool { return len(drainingTrackers(s)) == 0 })
			checkAccounting(t, s, report, user.ID, 323, 0, 1)
		})
	}
}

func TestSingBoxDeviceLimitAcrossReload(t *testing.T) {
	for _, mode := range []string{"global", "expiring", "local"} {
		t.Run(mode, func(t *testing.T) {
			s := New(config.KernelConfig{Type: "singbox", LogLevel: "none", DeviceLimitEnforce: true})
			user := model.UserSpec{ID: 13, UUID: "00000000-0000-4000-8000-000000000013", DeviceLimit: 1}
			s.SetDeviceLimitFunc(func(uuid string) (int, bool) { return user.DeviceLimit, uuid == user.UUID })
			users := []model.UserSpec{user}
			startAnyTLSRemovalKernel(t, s, freeTCPPort(t), users)
			t.Cleanup(s.Stop)
			old := s.connTracker
			const first, second = "192.0.2.1", "192.0.2.2"
			probe := func(ip string, allow bool) net.Conn {
				t.Helper()
				base := &closeFlagConn{}
				metadata := testInboundContext(user.UUID, ip)
				metadata.InboundType = "anytls"
				conn := s.connTracker.RoutedConnection(t.Context(), base, metadata, nil, nil)
				t.Cleanup(func() { conn.Close() })
				if base.closed.Load() == allow {
					t.Fatalf("IP %s allowed=%v, want %v", ip, !base.closed.Load(), allow)
				}
				return conn
			}
			var one, two net.Conn
			var stamp time.Time
			if mode == "local" {
				one, two = probe(first, true), probe(first, true)
			} else {
				s.UpdateGlobalDevices(map[int][]string{user.ID: {first}})
				old.globalMu.Lock()
				if mode == "expiring" {
					old.globalLastUpdate = time.Now().Add(-59 * time.Second)
				}
				stamp = old.globalLastUpdate
				old.globalMu.Unlock()
			}
			probe(second, false)
			node := *s.nodeConfig
			cert := s.tls
			if mode == "global" {
				key, pem, err := coreTLS.GenerateCertificate(nil, nil, time.Now, "anytls.test", time.Now().Add(time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				cert.CertPEM, cert.KeyPEM = pem, key
			} else {
				node.ServerPort = freeTCPPort(t)
			}
			if err := s.Reload(&node, users, cert); err != nil {
				t.Fatal(err)
			}
			if s.connTracker == old {
				t.Fatal("listener change did not replace tracker")
			}
			if mode == "local" {
				probe(second, false)
				one.Close()
				one.Close()
				probe(second, false)
				_, ips, n, err := s.GetUserTraffic(t.Context())
				if err != nil || n != 1 || !ips[user.ID][first] {
					t.Fatalf("lost old-device reference: n=%d ips=%v err=%v", n, ips, err)
				}
				// Reusing the same IP in the new box must not consume another
				// slot. Closing the old box must retain this newer reference.
				same := probe(first, true)
				_, ips, n, err = s.GetUserTraffic(t.Context())
				if err != nil || n != 2 || len(ips[user.ID]) != 1 || !ips[user.ID][first] {
					t.Fatalf("same-IP rollover: n=%d ips=%v err=%v", n, ips, err)
				}
				two.Close()
				probe(second, false)
				same.Close()
				probe(second, true)
				return
			}
			s.connTracker.globalMu.RLock()
			updated := s.connTracker.globalLastUpdate
			s.connTracker.globalMu.RUnlock()
			if updated != stamp {
				t.Errorf("snapshot timestamp changed from %v to %v", stamp, updated)
			}
			if mode == "expiring" {
				time.Sleep(time.Until(stamp.Add(60*time.Second + 5*time.Millisecond)))
				probe(second, true)
			} else {
				probe(second, false)
				s.ClearGlobalDevices()
				probe(second, true)
			}
		})
	}
}
