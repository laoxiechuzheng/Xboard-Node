package xray

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
)

const (
	aliasUUID     = "11111111-1111-4999-8111-111111111111" // differs only in VLESS route bytes
	malformedUUID = "j1111111-1111-4111-8111-111111111111"
)

func TestColdVLESSServesValidSubset(t *testing.T) {
	x := newRemovalTestXray(t)
	port := freeTCPPort(t)
	node := vlessNode(port)
	a, k := model.UserSpec{ID: 1, UUID: removalUUID1}, model.UserSpec{ID: 2, UUID: removalUUID2}
	bad := model.UserSpec{ID: 3, UUID: malformedUUID}
	desired := []model.UserSpec{a, k, bad}
	original := slices.Clone(desired)
	var partial interface{ PartialStart() bool }
	err := x.Start(node, desired, kernel.TLSCert{})
	if !errors.As(err, &partial) || !partial.PartialStart() || !x.IsRunning() || strings.Contains(err.Error(), bad.UUID) {
		t.Fatalf("mixed cold start: running=%v err=%v", x.IsRunning(), err)
	}
	if !slices.Equal(desired, original) || !slices.Equal(x.AppliedUsers(), []model.UserSpec{a, k}) {
		t.Fatal("desired or applied users incorrect")
	}
	um, err := x.getUserManager()
	if err != nil || um.GetUsersCount(t.Context()) != 2 || um.GetUser(t.Context(), userEmail(3)) != nil {
		t.Fatalf("bad row published: %v", err)
	}
	target := startTCPEcho(t)
	for _, u := range []model.UserSpec{a, k} {
		conn := vlessDial(t, port, u.UUID, target)
		if err := conn.echo("live"); err != nil {
			t.Fatal(err)
		}
		if err := x.Start(node, desired, kernel.TLSCert{}); err == nil || errors.As(err, &partial) {
			t.Fatalf("bad replacement returned %v", err)
		}
		if err := conn.echo("still-live"); err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if err := vlessDial(t, port, removalUUID3, target).echo("missing"); err == nil {
		t.Fatal("unregistered account was accepted")
	}
	desired[2].UUID = removalUUID3
	if n, removed, err := x.UpdateUsers(desired); err != nil || n != 1 || removed != 0 {
		t.Fatalf("repair: %d %d %v", n, removed, err)
	}
	if err := vlessDial(t, port, removalUUID3, target).echo("repaired"); err != nil {
		t.Fatal(err)
	}
}

func TestColdVLESSRejectsNoValidAccounts(t *testing.T) {
	for _, users := range [][]model.UserSpec{nil, {{ID: 1, UUID: malformedUUID}, {ID: 2, UUID: ""}}} {
		x := newRemovalTestXray(t)
		port := freeTCPPort(t)
		err := x.Start(vlessNode(port), users, kernel.TLSCert{})
		var partial interface{ PartialStart() bool }
		if err == nil || errors.As(err, &partial) || x.IsRunning() || len(x.AppliedUsers()) != 0 {
			t.Fatalf("unsafe empty start: %v", err)
		}
		ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatalf("candidate retained the port: %v", err)
		}
		ln.Close()
	}
}

func TestVLESSRejectCollisionPreservesLogin(t *testing.T) {
	for _, mode := range []string{"add", "update", "exact"} {
		t.Run(mode, func(t *testing.T) {
			x := newRemovalTestXray(t)
			node := vlessNode(freeTCPPort(t))
			target := startTCPEcho(t)
			a := model.UserSpec{ID: 1, UUID: removalUUID1}
			b := model.UserSpec{ID: 2, UUID: aliasUUID}
			if mode == "exact" {
				b.UUID = a.UUID
			}
			if err := x.Start(node, []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			if err := x.Start(node, []model.UserSpec{a, b}, kernel.TLSCert{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("bad replacement: %v", err)
			}
			var n int
			var err error
			if mode != "update" {
				n, err = x.AddUsers([]model.UserSpec{b})
			} else {
				n, _, err = x.UpdateUsers([]model.UserSpec{b, a})
			}
			if err == nil || n != 0 || !strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), b.UUID) {
				t.Fatalf("collision result: %d %v", n, err)
			}
			for step := range 2 {
				if step == 1 {
					if n, err := x.RemoveUsers([]model.UserSpec{b}); n != 0 || err != nil {
						t.Fatalf("remove rejected row: %d %v", n, err)
					}
				}
				c := vlessDial(t, node.ServerPort, a.UUID, target)
				if err := c.echo("owner"); err != nil {
					t.Fatalf("authentication after step %d: %v", step, err)
				}
				if linkStateOf(x.limitDispatcher, 1).indexed == 0 || linkStateOf(x.limitDispatcher, 2).indexed != 0 || !slices.Equal(x.AppliedUsers(), []model.UserSpec{a}) {
					t.Fatal("validator no longer authenticates as original owner")
				}
				c.Close()
			}
		})
	}
}

// Use the pinned validator directly so the test observes its UUID index,
// independently of the email lookup and dispatcher bookkeeping.
type validatorSpy struct {
	xrayProxy.UserManager
	actual vless.MemoryValidator
	calls  int
	failID int
}

func (m *validatorSpy) AddUser(_ context.Context, u *protocol.MemoryUser) error {
	m.calls++
	if u.Email == userEmail(m.failID) {
		return errors.New("injected add failure")
	}
	return m.actual.Add(u)
}

func (m *validatorSpy) RemoveUser(_ context.Context, email string) error { return m.actual.Del(email) }

func TestVLESSValidatorKeyClaimedOnlyAfterAdd(t *testing.T) {
	a, b := model.UserSpec{ID: 1, UUID: removalUUID1}, model.UserSpec{ID: 2, UUID: aliasUUID}
	id, _ := uuid.ParseString(a.UUID)
	for _, failID := range []int{0, 1} {
		x, _ := newStatsBackedXray(t, nil, newTestDispatcher())
		x.nodeConfig = vlessNode(1234)
		x.protocol = "vless"
		m := &validatorSpy{failID: failID}
		users := []model.UserSpec{a, b}
		n, _, err := x.applyUserChanges(m, users, users, nil)
		if n != 1 || err == nil || m.calls != failID+1 {
			t.Fatalf("adds=%d calls=%d err=%v", n, m.calls, err)
		}
		got := m.actual.Get(id)
		if got == nil || got.Email != userEmail(users[failID].ID) || !slices.Equal(x.AppliedUsers(), users[failID:failID+1]) {
			t.Fatal("validator owner inconsistent")
		}
	}
}

func TestProtocolAuthKeyMatchesValidator(t *testing.T) {
	const upper = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
	for _, tc := range []struct {
		proto, cipher, first, second string
		conflict                     bool
	}{
		{"vless", "", removalUUID1, aliasUUID, true},
		{"vless", "", upper, strings.ToLower(upper), true},
		{"vmess", "", upper, strings.ReplaceAll(strings.ToLower(upper), "-", ""), true},
		{"vmess", "", removalUUID1, aliasUUID, false},
		{"trojan", "", upper, strings.ToLower(upper), false},
		{"trojan", "", upper, upper, true},
		{"shadowsocks", "aes-128-gcm", upper, upper, true},
		{"shadowsocks", "aead_aes_128_gcm", upper, strings.ToLower(upper), false},
		{"shadowsocks", "2022-BLAKE3-AES-128-GCM", "0123456789abcdef-one", "0123456789abcdef-two", true},
		{"shadowsocks", "2022-blake3-aes-256-gcm", "0123456789abcdef-one", "0123456789abcdef-two", false},
		{"hysteria", "", removalUUID1, aliasUUID, true},
		{"hysteria", "", "PlainSecret", "plainsecret", false},
		{"hysteria", "", "PlainSecret", "PlainSecret", true},
		{"http", "", "alpha", "alpha", true},
		{"socks", "", "alpha", "alpha", true},
	} {
		nc := &model.NodeSpec{Protocol: tc.proto, Cipher: tc.cipher, Version: 2}
		users := []model.UserSpec{{ID: 1, UUID: tc.first}, {ID: 2, UUID: tc.second}}
		_, _, err := prepareFullUsers(nc, users, false)
		if (err != nil) != tc.conflict || (err != nil && !strings.Contains(err.Error(), "duplicate")) {
			t.Errorf("%s %s conflict=%v err=%v", tc.proto, tc.cipher, tc.conflict, err)
		}
	}
}

func TestColdVLESSCollisionAndRotation(t *testing.T) {
	x := newRemovalTestXray(t)
	node := vlessNode(freeTCPPort(t))
	target := startTCPEcho(t)
	a := model.UserSpec{ID: 1, UUID: removalUUID1}
	b := model.UserSpec{ID: 2, UUID: aliasUUID}
	k := model.UserSpec{ID: 3, UUID: removalUUID3}
	var partial interface{ PartialStart() bool }
	if err := x.Start(node, []model.UserSpec{a, b, k}, kernel.TLSCert{}); !errors.As(err, &partial) || !partial.PartialStart() || !slices.Equal(x.AppliedUsers(), []model.UserSpec{a, k}) {
		t.Fatalf("cold collision: %v", err)
	}
	old := vlessDial(t, node.ServerPort, k.UUID, target)
	if err := old.echo("kept"); err != nil {
		t.Fatal(err)
	}
	// A failed rotation must first revoke K, and never install it over A.
	if added, removed, err := x.UpdateUsers([]model.UserSpec{a, {ID: k.ID, UUID: b.UUID}}); added != 0 || removed != 1 || err == nil {
		t.Fatalf("failed rotation: %d %d %v", added, removed, err)
	}
	old.waitCut(t, "conflicting rotation")
	if !slices.Equal(x.AppliedUsers(), []model.UserSpec{a}) {
		t.Fatal("rotated account revived")
	}
	if err := vlessDial(t, node.ServerPort, a.UUID, target).echo("preserved"); err != nil {
		t.Fatal(err)
	}
	// Once A is really gone, the old key may be registered to B.
	if added, removed, err := x.UpdateUsers([]model.UserSpec{b}); added != 1 || removed != 1 || err != nil {
		t.Fatalf("transfer: %d %d %v", added, removed, err)
	}
	if err := vlessDial(t, node.ServerPort, b.UUID, target).echo("transferred"); err != nil {
		t.Fatal(err)
	}
	if linkStateOf(x.limitDispatcher, b.ID).indexed == 0 || !slices.Equal(x.AppliedUsers(), []model.UserSpec{b}) {
		t.Fatal("credential transfer not applied")
	}
}

func TestColdVLESSBindFailureIsNotPartial(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	x := newRemovalTestXray(t)
	users := []model.UserSpec{{ID: 1, UUID: removalUUID1}, {ID: 2, UUID: malformedUUID}}
	err = x.Start(vlessNode(busy.Addr().(*net.TCPAddr).Port), users, kernel.TLSCert{})
	var partial interface{ PartialStart() bool }
	if err == nil || errors.As(err, &partial) || x.IsRunning() || len(x.AppliedUsers()) > 0 {
		t.Fatalf("failed bind committed a candidate: %v", err)
	}
}
