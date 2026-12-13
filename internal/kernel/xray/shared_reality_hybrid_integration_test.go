package xray_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	xcrypto "github.com/xtls/xray-core/common/crypto"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	xreality "github.com/xtls/xray-core/transport/internet/reality"
)

func TestXraySharedRealityHybridKeyShareNegotiation(t *testing.T) {
	f := srStartFixture(t, 1, 1, tls.X25519MLKEM768, tls.X25519)
	node := f.nodes[0]
	user := node.primary
	for _, tc := range []struct {
		name   string
		groups []utls.CurveID
	}{
		{"hybrid_only", []utls.CurveID{utls.X25519MLKEM768}},
		{"hybrid_first", []utls.CurveID{utls.X25519MLKEM768, utls.X25519}},
		{"x25519_first", []utls.CurveID{utls.X25519, utls.X25519MLKEM768}},
	} {
		for _, entry := range []string{"shared", "original"} {
			t.Run(tc.name+"/"+entry, func(t *testing.T) {
				options := f.options(0, user)
				if entry == "original" {
					options = f.directOptions(0, user)
				}
				client := srHybridClient(t, options, tc.groups)
				request := f.request()
				stream := f.regions[0].newStream(request.token, request.body)
				defer stream.release()
				id, err := uuid.ParseString(user.UUID)
				if err != nil {
					t.Fatal(err)
				}
				header := &protocol.RequestHeader{
					Version: encoding.Version, Command: protocol.RequestCommandTCP,
					Address: xnet.ParseAddress("127.0.0.1"), Port: xnet.Port(request.targetPort),
					User: &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(id)}},
				}
				var buf bytes.Buffer
				if err := encoding.EncodeRequestHeader(&buf, header, &encoding.Addons{}); err != nil {
					t.Fatal(err)
				}
				buf.Write(request.raw)
				if _, err := buf.WriteTo(client); err != nil {
					t.Fatal(err)
				}
				if _, err := encoding.DecodeResponseHeader(client, header); err != nil {
					t.Fatal(err)
				}
				first := make([]byte, len(stream.first))
				if _, err := io.ReadFull(client, first); err != nil || !bytes.Equal(first, stream.first) {
					t.Fatalf("incorrect HTTP response prefix: %v", err)
				}
				f.assertSourceIP(t, 0, user.ID)
				stream.release()
				tail, err := io.ReadAll(io.LimitReader(client, srMaxResponseBytes))
				if err != nil || !bytes.Equal(tail, stream.tail) {
					t.Fatalf("incorrect HTTP response tail: len=%d err=%v", len(tail), err)
				}
				client.Close()
				before := node.last[user.ID]
				node.credit(user.ID, len(request.raw), len(first)+len(tail))
				f.assertBilling(t)
				f.assertFlux(t, 0, user, request.targetPort)
				after := node.last[user.ID]
				t.Logf("VLESS billing upload=%d download=%d", after[0]-before[0], after[1]-before[1])
			})
		}
	}
}

// Xray's named fingerprints cannot select arbitrary key-share orders. Use
// its REALITY verifier with a uTLS preset that generates independent keys.
func srHybridClient(t *testing.T, options srClientOptions, groups []utls.CurveID) *xreality.UConn {
	t.Helper()
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_120)
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SupportedCurvesExtension:
			e.Curves = slices.Clone(groups)
		case *utls.KeyShareExtension:
			e.KeyShares = nil
			for _, group := range groups {
				e.KeyShares = append(e.KeyShares, utls.KeyShare{Group: group})
			}
		}
	}
	dialer := net.Dialer{Timeout: srExchangeTimeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(srClientIP)}}
	addr := net.JoinHostPort(options.address, strconv.Itoa(options.port))
	raw, err := dialer.DialContext(t.Context(), "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(srExchangeTimeout)); err != nil {
		t.Fatal(err)
	}
	client := &xreality.UConn{Config: &xreality.Config{}, ServerName: options.serverName}
	client.UConn = utls.UClient(raw, &utls.Config{
		ServerName: options.serverName, SessionTicketsDisabled: true,
		InsecureSkipVerify: true, VerifyPeerCertificate: client.VerifyPeerCertificate,
	}, utls.HelloCustom)
	if err := client.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := client.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	hello := client.HandshakeState.Hello
	var offered []utls.CurveID
	for _, share := range hello.KeyShares {
		offered = append(offered, share.Group)
	}
	if !slices.Equal(offered, groups) || len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		t.Fatalf("unexpected ClientHello shares=%v sessionID length=%d", offered, len(hello.SessionId))
	}
	// Match Xray's REALITY session ID authentication. With both shares the
	// standalone X25519 key authenticates, while TLS uses the hybrid key.
	keys := client.HandshakeState.State13.KeyShareKeys
	if keys == nil || keys.MlkemEcdhe == nil || keys.Mlkem == nil {
		t.Fatal("missing hybrid key material")
	}
	auth := keys.MlkemEcdhe
	if len(groups) == 2 {
		if keys.Ecdhe == nil || keys.Ecdhe.Equal(auth) {
			t.Fatal("expected an independent X25519 key")
		}
		auth = keys.Ecdhe
	}
	pub, err := base64.RawURLEncoding.DecodeString(options.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := auth.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	client.AuthKey, err = hkdf.Key(sha256.New, secret, hello.Random[:20], "REALITY", 32)
	if err != nil {
		t.Fatal(err)
	}
	plain := [16]byte{core.Version_x, core.Version_y, core.Version_z}
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	if n, err := hex.Decode(plain[8:], []byte(options.shortID)); err != nil || n != 8 {
		t.Fatal("invalid fixture short ID")
	}
	clear(hello.Raw[39:71])
	hello.SessionId = xcrypto.NewAesGcm(client.AuthKey).Seal(nil, hello.Random[20:], plain[:], hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)
	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("REALITY %s shares=%v: %v", addr, offered, err)
	}
	state := client.ConnectionState()
	t.Logf("REALITY %s keyShares=%v verified=%t TLS=%s curve=%v", addr, offered, client.Verified, tls.VersionName(state.Version), state.CurveID)
	if !client.Verified || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.CurveID != utls.X25519MLKEM768 {
		t.Fatal("expected authenticated hybrid REALITY TLS 1.3 handshake")
	}
	return client
}
