package xray

import (
	"context"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

func newTestDispatcher() *LimitDispatcher {
	return &LimitDispatcher{ledger: new(UserIPLedger)}
}

// Exercise the same reservation as identifyAndCheck without a real inbound.
func (d *LimitDispatcher) testReserve(email, ip string) func() {
	uid := d.emailToUID[email]
	return d.ledger.admit(uid, d.identities[uid], ip, true, d.deviceLimits[email])
}

type nopReader struct{}

func (nopReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, nil }

func TestLimitDispatcher_DeviceLimitCheck(t *testing.T) {
	ld := newTestDispatcher()

	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1", DeviceLimit: 2, SpeedLimit: 0},
		{ID: 2, UUID: "uuid-2", DeviceLimit: 0, SpeedLimit: 10},
	}

	emailToUID := make(map[string]int)
	deviceLimits := make(map[string]int)
	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
		}
	}
	ld.UpdateLimits(emailToUID, deviceLimits, nil)

	email1 := userEmail(1)

	// First IP should be allowed
	if ld.testReserve(email1, "1.1.1.1") == nil {
		t.Error("first IP should be allowed")
	}

	// Second IP should be allowed (limit=2)
	if ld.testReserve(email1, "2.2.2.2") == nil {
		t.Error("second IP should be allowed")
	}

	// Third unique IP should be rejected
	if ld.testReserve(email1, "3.3.3.3") != nil {
		t.Error("third IP should be rejected (limit=2)")
	}

	// Same IP as first should be allowed (already connected)
	if ld.testReserve(email1, "1.1.1.1") == nil {
		t.Error("same IP should always be allowed")
	}

	// User 2 has no device limit — should always be allowed
	email2 := userEmail(2)
	for i := 0; i < 10; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		if ld.testReserve(email2, ip) == nil {
			t.Errorf("user with no device limit should always be allowed (ip=%s)", ip)
		}
	}
}

func TestLimitDispatcher_DelConn(t *testing.T) {
	ld := newTestDispatcher()

	email := userEmail(1)
	deviceLimits := map[string]int{email: 2}
	ld.UpdateLimits(map[string]int{email: 1}, deviceLimits, nil)

	// Add 2 IPs
	release := ld.testReserve(email, "1.1.1.1")
	ld.testReserve(email, "2.2.2.2")

	// Third should be rejected
	if ld.testReserve(email, "3.3.3.3") != nil {
		t.Error("third IP should be rejected")
	}

	// Remove first IP
	release()

	// Now third IP should be allowed
	if ld.testReserve(email, "3.3.3.3") == nil {
		t.Error("after deleting one IP, new IP should be allowed")
	}
}

func TestLimitDispatcher_GetConnectionState(t *testing.T) {
	ld := newTestDispatcher()

	email1 := userEmail(1)
	email2 := userEmail(2)
	ld.UpdateLimits(map[string]int{email1: 1, email2: 2}, nil, nil)

	ld.testReserve(email1, "1.1.1.1")
	ld.testReserve(email1, "1.1.1.1")
	ld.testReserve(email1, "2.2.2.2")
	ld.testReserve(email2, "3.3.3.3")
	ld.testReserve(email2, "3.3.3.3")

	aliveIPs, connCount := ld.GetConnectionState()

	if connCount != 5 {
		t.Errorf("expected connCount=5, got %d", connCount)
	}
	if len(aliveIPs[1]) != 2 {
		t.Errorf("user 1 IPs: got %d, want 2", len(aliveIPs[1]))
	}
	if len(aliveIPs[2]) != 1 {
		t.Errorf("user 2 IPs: got %d, want 1", len(aliveIPs[2]))
	}
}

func TestLimitDispatcher_ResetConns(t *testing.T) {
	ld, _ := newRemovalTestDispatcher()
	installUsers(ld, model.UserSpec{ID: 1, UUID: removalUUID1})
	for range 3 {
		if _, err := ld.Dispatch(vlessUserContext(t, 1, removalUUID1), removalDest); err != nil {
			t.Fatal(err)
		}
	}
	ld.ResetConns()
	if ips, count := ld.GetConnectionState(); len(ips) != 0 || count != 0 {
		t.Fatalf("state after reset: %v, %d", ips, count)
	}
	if ld.connCount.Load() != 0 {
		t.Error("connCount should be 0 after reset")
	}
}

func TestLimitDispatcher_UnlimitedUserAccounting(t *testing.T) {
	ld := newTestDispatcher()

	email := userEmail(1)
	// No device limit set for this user
	ld.UpdateLimits(map[string]int{email: 1}, nil, nil)

	for i := 0; i < 100; i++ {
		ip := "10.0.0." + string(rune('0'+i%10))
		if ld.testReserve(email, ip) == nil {
			t.Errorf("unlimited user should always be allowed (ip=%s)", ip)
		}
	}

	if alive, count := ld.GetConnectionState(); len(alive[1]) != 10 || count != 100 {
		t.Fatalf("unlimited accounting: %v, %d", alive, count)
	}
}

func TestLimitDispatcher_TrackLinkPreservesReader(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)

	origReader := nopReader{}
	origWriter := &closeTrackingWriter{Writer: buf.Discard, onClose: func() {}}
	link := &transport.Link{Reader: origReader, Writer: origWriter}

	ld.trackLink(context.Background(), link, linkIdentity{email: email, sourceIP: "1.1.1.1", isTCP: true}, nil)

	if link.Reader != origReader {
		t.Fatal("trackLink must not replace link.Reader")
	}
	if link.Writer == origWriter {
		t.Fatal("trackLink should wrap link.Writer for lifecycle callbacks")
	}
}

func TestLimitDispatcher_CloseTrackingWriterReleasesConn(t *testing.T) {
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
	release := ld.testReserve(email, "1.1.1.1")
	if release == nil {
		t.Fatal("first connection should be allowed")
	}

	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	ld.trackLink(context.Background(), link, linkIdentity{email: email, sourceIP: "1.1.1.1", isTCP: true, release: release}, nil)

	if got := ld.connCount.Load(); got != 1 {
		t.Fatalf("expected connCount=1 after tracking, got %d", got)
	}
	cw, ok := link.Writer.(*closeTrackingWriter)
	if !ok {
		t.Fatal("expected closeTrackingWriter wrapper")
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("closeTrackingWriter.Close() error = %v", err)
	}
	if got := ld.connCount.Load(); got != 0 {
		t.Fatalf("expected connCount=0 after close, got %d", got)
	}
	if ld.testReserve(email, "2.2.2.2") == nil {
		t.Fatal("device slot should be released after writer close")
	}
}
