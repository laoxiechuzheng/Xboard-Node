package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
)

type helloDeadlineConn struct {
	net.Conn
	deadlines []time.Time
}

func (c *helloDeadlineConn) SetReadDeadline(d time.Time) error {
	c.deadlines = append(c.deadlines, d)
	return c.Conn.SetReadDeadline(d)
}

func TestSharedRealityUnknownIDClosesWithoutCover(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var dialed atomic.Bool
	id := [8]byte{1}
	lease := newSharedRealityLease(&goreality.Config{
		Type: "tcp", Dest: "cover.test:443",
		PrivateKey: key, ServerNames: map[string]bool{"cover.test": true},
		ShortIds: map[[8]byte]bool{id: true},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed.Store(true)
			return nil, errors.New("unexpected cover dial")
		},
	})
	if lease.keyID != sha256.Sum256(key.Bytes()) {
		t.Fatal("lease did not cache its key fingerprint")
	}
	group := &sharedRealityGroup{ctx: context.Background(), handshakes: make(chan struct{}, 1)}
	group.snapshot.Store(&sharedRealitySnapshot{
		targets: map[[8]byte]*sharedRealityLease{id: lease}, direct: lease,
	})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	raw := &helloDeadlineConn{Conn: server}
	group.handshakes <- struct{}{}
	group.pending.Store(raw, true)
	record := sharedTimeoutAuthenticatedHello(t, key, [8]byte{2})
	handled := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(handled)
		group.handle(raw)
	}()
	if err := client.SetWriteDeadline(start.Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(record); err != nil {
		t.Fatal(err)
	}
	sharedTimeoutWait(t, handled, "rejecting an unregistered short ID")
	if dialed.Load() || len(group.handshakes) != 0 {
		t.Fatal("unknown short ID reached the cover or retained a handshake slot")
	}
	sharedTimeoutAssertPeerClosed(t, client, "unmatched client")
	if len(raw.deadlines) != 2 || raw.deadlines[0].Before(start.Add(5*time.Second)) ||
		raw.deadlines[0].After(time.Now().Add(5*time.Second)) || !raw.deadlines[1].IsZero() {
		t.Fatalf("expected a 5s hello deadline followed by a clear, got %v", raw.deadlines)
	}
}

func TestSharedRealityHandshakeSlots(t *testing.T) {
	sharedRealityMu.Lock()
	defer sharedRealityMu.Unlock()
	group, err := newSharedRealityGroup(context.Background(), "127.0.0.1:0", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer group.closeLocked()
	if got := cap(group.handshakes); got != 512 {
		t.Fatalf("handshake capacity = %d, want 512", got)
	}
}

func TestRoutingUnspecifiedTargets(t *testing.T) {
	custom := []map[string]any{{"type": "field", "domain": []string{"full:example.org"}, "outboundTag": "proxy"}}
	routing := buildRouting(nil, nil, custom)
	rules := routing["rules"].([]M)
	if routing["domainStrategy"] != "AsIs" || len(rules) != 2 ||
		rules[0]["outboundTag"] != "proxy" || rules[1]["outboundTag"] != "block" {
		t.Fatalf("unexpected routing strategy or rule order: %v", routing)
	}
	for _, cidr := range []string{"0.0.0.0/8", "::/128", "127.0.0.0/8", "::1/128"} {
		if !slices.Contains(rules[1]["ip"].([]string), cidr) {
			t.Errorf("missing destination block for %s", cidr)
		}
	}
}
