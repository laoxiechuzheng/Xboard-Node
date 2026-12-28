package xray

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/time/rate"
)

type visionStatsPolicy struct{ policy.DefaultManager }

func (visionStatsPolicy) ForLevel(uint32) policy.Session {
	return policy.Session{Stats: policy.Stats{UserDownlink: true}}
}

func visionTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	for _, c := range []net.Conn{peer, conn} {
		if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return conn.(*net.TCPConn), peer.(*net.TCPConn)
}

// Run the real fork's WrapLink, Vision transition and raw copy. On Linux
// the second copy is splice-eligible even though the first used the writer.
// Rotate the bucket between admission and WrapLink to cover concurrent updates.
func TestVisionActualBucketControlsSplice(t *testing.T) {
	for _, limited := range []bool{true, false} {
		name := "unlimited"
		if limited {
			name = "limited"
		}
		t.Run(name, func(t *testing.T) {
			ld := newTestDispatcher()
			installUsers(ld, model.UserSpec{ID: 1, UUID: removalUUID1})
			mgr := newStatsManager(t)
			inst := new(xrayCore.Instance)
			bm := bandwidth.New()
			if err := inst.AddFeature(bm); err != nil {
				t.Fatal(err)
			}
			bucket := rate.NewLimiter(4096, 1024)
			if !limited {
				bm.SetUserLimiter(userEmail(1), bucket)
			}
			ctx := context.WithValue(vlessUserContext(t, 1, removalUUID1), xrayCore.XrayKey(1), inst)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
			inbound := session.InboundFromContext(ctx)
			raw, client := visionTCPPair(t)
			remote, server := visionTCPPair(t)
			inbound.Conn = raw
			inbound.CanSpliceCopy = 2
			state := proxy.NewTrafficState(nil)
			state.NumberOfPacketToFilter = 0
			state.Inbound.IsPadding = false
			state.Inbound.DownlinkWriterDirectCopy = true
			writer := proxy.NewVisionWriter(buf.Discard, state, false, ctx, raw, nil, nil)
			link := &transport.Link{Reader: nopReader{}, Writer: writer}
			first, second := bytes.Repeat([]byte{1}, 512), bytes.Repeat([]byte{2}, 1024)
			if _, err := server.Write(second); err != nil {
				t.Fatal(err)
			}
			if err := server.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			ld.innerDisp = &testLinkDispatcher{called: func(ctx context.Context) error {
				if limited {
					bm.SetUserLimiter(userEmail(1), bucket)
				} else {
					bm.Reset()
				}
				xrayDispatcher.WrapLink(ctx, visionStatsPolicy{}, mgr, link)
				defer common.Close(link.Writer)
				firstBuf := buf.New()
				firstBuf.Write(first)
				start := time.Now()
				if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{firstBuf}); err != nil {
					return err
				}
				expected := 1
				if limited {
					expected = 3
				}
				if inbound.CanSpliceCopy != expected {
					t.Fatalf("after Vision switch, splice state=%d, want %d", inbound.CanSpliceCopy, expected)
				}
				timer := signal.CancelAfterInactivity(ctx, func() {}, time.Second)
				defer timer.SetTimeout(0)
				if err := proxy.CopyRawConnIfExist(ctx, remote, inbound.Conn, link.Writer, timer, nil); err != nil {
					return err
				}
				if limited && time.Since(start) < 100*time.Millisecond {
					t.Fatal("downlink bypassed token bucket")
				}
				return nil
			}}
			if err := ld.DispatchLink(ctx, removalDest, link); err != nil {
				t.Fatal(err)
			}
			want := append(first, second...)
			got := make([]byte, len(want))
			if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("client payload mismatch: %v", err)
			}
			if counter := mgr.GetCounter(counterName(1, "downlink")); counter == nil || counter.Value() != int64(len(want)) {
				t.Fatalf("wrong downlink counter: %v", counter)
			}
		})
	}
}
