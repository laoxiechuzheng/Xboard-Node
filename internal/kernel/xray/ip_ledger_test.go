package xray

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
)

var _ interface {
	SetDeviceGateFunc(func(string) (int, bool, func()))
	CoreVersion() string
} = (*Xray)(nil)

func ledgerContext(t *testing.T, ip string) context.Context {
	t.Helper()
	ctx := vlessUserContext(t, 1, removalUUID1)
	session.InboundFromContext(ctx).Source = net.TCPDestination(net.ParseAddress(ip), 1234)
	return ctx
}

func TestLedgerSwitchAcrossGenerations(t *testing.T) {
	for src, want := range map[string]string{
		"192.0.2.1:34": "192.0.2.1", "[2001:db8::1]:443": "2001:db8::1",
		"::ffff:192.0.2.1": "192.0.2.1", "[::ffff:192.0.2.1]:123": "192.0.2.1",
	} {
		if got := normalizeSourceIP(src); got != want {
			t.Errorf("%q -> %q, want %q", src, got, want)
		}
	}
	x := New(config.KernelConfig{DeviceLimitEnforce: true})
	if x.CoreVersion() != xrayCore.Version() {
		t.Fatal("wrong version")
	}
	x.users = []model.UserSpec{{ID: 1, UUID: removalUUID1, DeviceLimit: 1}}
	current, _ := newRemovalTestDispatcher()
	draining, _ := newRemovalTestDispatcher()
	retired, _ := newRemovalTestDispatcher()
	x.limitDispatcher = current
	x.drainingLDs = map[*LimitDispatcher]*sharedRealityGeneration{draining: {dispatcher: draining}}
	x.sharedRetired = []*sharedRealityGeneration{{dispatcher: retired}}
	gens := []*LimitDispatcher{current, draining, retired}
	for _, ld := range gens {
		x.configureDispatcher(ld, nil, x.users)
	}
	var limit atomic.Int64
	var rejected int
	x.SetDeviceGateFunc(func(uuid string) (int, bool, func()) {
		if uuid != removalUUID1 {
			t.Fatalf("gate got wrong uuid")
		}
		return int(limit.Load()), true, func() {
			current.GetConnectionState() // Must run outside both locks.
			rejected++
		}
	})
	var links []*transport.Link
	dispatch := func(ld *LimitDispatcher, ip string, want bool) {
		t.Helper()
		link, err := ld.Dispatch(ledgerContext(t, ip), removalDest)
		if (err == nil) != want {
			t.Fatalf("dispatch %s: %v, want admitted=%v", ip, err, want)
		}
		if err == nil {
			links = append(links, link)
		}
	}
	for i := range 5 {
		dispatch(gens[i%3], fmt.Sprintf("192.0.2.%d", 10+i), true)
	}
	limit.Store(3)
	dispatch(retired, "::ffff:192.0.2.10", true)
	dispatch(current, "192.0.2.1", false)
	limit.Store(6)
	dispatch(draining, "192.0.2.15", true)
	dispatch(current, "192.0.2.16", false)
	limit.Store(0)
	dispatch(current, "192.0.2.16", true)
	if rejected != 2 || current != x.limitDispatcher || len(x.drainingLDs) != 1 || len(x.sharedRetired) != 1 {
		t.Fatal("policy changed lifecycle or rejection counts")
	}
	for _, l := range links {
		if linkInterrupted(l) {
			t.Fatal("policy interrupted an existing link")
		}
	}
	_, ips, n, err := x.GetUserTraffic(t.Context())
	if err != nil || n != 8 || len(ips[1]) != 7 {
		t.Fatalf("active: %d %v %v", n, ips, err)
	}
	x.SetDeviceGateFunc(nil)
	dispatch(current, "192.0.2.99", false)
	dispatch(current, "192.0.2.1", true) // legacy lexicographic preference
	if err := x.CloseUserConnections(t.Context(), removalUUID1); err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if !linkInterrupted(l) {
			t.Fatal("kick missed a generation")
		}
	}
	if alive, n := current.GetConnectionState(); n != 0 || len(alive) != 0 || len(ips[1]) != 7 || len(x.users) != 1 {
		t.Fatalf("after kick: %v %d", alive, n)
	}
	dispatch(current, "2001:db8::1", true)
	if ips, n := current.GetConnectionState(); n != 1 || !ips[1]["2001:db8::1"] {
		t.Fatalf("IPv6 source: %v %d", ips, n)
	}
	current.ResetConns()
}

func TestLedgerConcurrentReservationsAndLastRelease(t *testing.T) {
	x := New(config.KernelConfig{})
	var rejected atomic.Int64
	x.SetDeviceGateFunc(func(string) (int, bool, func()) { return 4, true, func() { rejected.Add(1) } })
	var releases [64]func()
	var wg sync.WaitGroup
	for i := range releases {
		wg.Go(func() {
			releases[i] = x.ledger.admit(1, admissionIdentity{uuid: "u"}, fmt.Sprintf("192.0.2.%d", i+1), true, 0)
		})
	}
	wg.Wait()
	if alive, n := x.ledger.snapshot(); len(alive[1]) != 4 || n != 4 || rejected.Load() != 60 {
		t.Fatalf("admitted: %v %d, rejected: %d", alive, n, rejected.Load())
	}
	for _, release := range releases {
		if release != nil {
			wg.Go(release)
			wg.Go(release)
		}
	}
	wg.Wait()
	for range 16 {
		wg.Go(func() {
			for range 500 {
				release := x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.1", true, 0)
				if release == nil {
					t.Error("same IP rejected")
					return
				}
				release()
				release()
			}
		})
	}
	wg.Wait()
	if _, ok := x.ledger.users.Load(1); ok {
		t.Fatal("orphaned IP bucket")
	}
}

type testLinkDispatcher struct {
	fakeInnerDispatcher
	called func(context.Context) error
}

func (d *testLinkDispatcher) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	return d.called(ctx)
}

func TestDispatchLinkErrorReleasesAndAsyncSuccessSurvives(t *testing.T) {
	ld := newTestDispatcher()
	installUsers(ld, model.UserSpec{ID: 1, UUID: removalUUID1})
	failed := errors.New("rejected by outbound")
	for idx, result := range []error{failed, nil, failed} {
		var inner context.Context
		ld.innerDisp = &testLinkDispatcher{called: func(ctx context.Context) error { inner = ctx; return result }}
		link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
		ctx := session.ContextWithTimeoutOnly(ledgerContext(t, "192.0.2.1"), idx != 2)
		if err := ld.DispatchLink(ctx, removalDest, link); err != result {
			t.Fatal(err)
		}
		if result != nil {
			if inner.Err() == nil || linkStateOf(ld, 1) != (linkState{}) {
				t.Fatal("synchronous error leaked link or context")
			}
		} else if inner.Err() != nil || linkStateOf(ld, 1) != (linkState{1, 1, 1}) {
			t.Fatal("async link cancelled early")
		}
		common.Close(link.Writer)
		if linkStateOf(ld, 1) != (linkState{}) {
			t.Fatal("writer close changed release accounting")
		}
	}
}

func TestLedgerUDPChecksWithoutHoldingTCPAddress(t *testing.T) {
	x := New(config.KernelConfig{})
	x.SetDeviceGateFunc(func(string) (int, bool, func()) { return 1, true, nil })
	udp := x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.2", false, 0)
	tcp := x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.3", true, 0)
	if udp == nil || tcp == nil || x.ledger.admit(1, admissionIdentity{uuid: "u"}, "192.0.2.2", false, 0) != nil {
		t.Fatal("UDP gate or TCP slot incorrect")
	}
	if alive, n := x.ledger.snapshot(); n != 2 || len(alive[1]) != 1 || !alive[1]["192.0.2.3"] {
		t.Fatalf("state=%v %d", alive, n)
	}
	udp()
	tcp()
}

func TestDispatchLinkAuditAtAdmission(t *testing.T) {
	capture := &auditCapture{}
	x := New(config.KernelConfig{AuditSink: capture})
	ld := newTestDispatcher()
	node := &model.NodeSpec{Protocol: "vless", NodeID: 25}
	x.configureDispatcher(ld, node, []model.UserSpec{{ID: 1, UUID: removalUUID1}})
	start := time.Now()
	ld.innerDisp = &testLinkDispatcher{called: func(ctx context.Context) error {
		x.configureDispatcher(ld, node, nil)
		if len(capture.events) != 1 {
			t.Fatal("audit delayed until outbound completion")
		}
		return nil
	}}
	if err := ld.DispatchLink(ledgerContext(t, "192.0.2.1"), removalDest, &transport.Link{Reader: nopReader{}, Writer: buf.Discard}); err != nil {
		t.Fatal(err)
	}
	event := capture.events[0]
	if len(capture.events) != 1 || event.UUID != removalUUID1 || event.UserID != 1 || event.NodeID != 25 || event.Protocol != "vless" || event.Time.Before(start) {
		t.Fatalf("audit identity changed: %+v", event)
	}
}
