package service

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/uuid"
	"golang.org/x/time/rate"
)

// Pause either just after the old instance revokes A, or just after the
// candidate starts, before Service sees the return from the kernel method.
type switchBarrier struct {
	*xray.Xray
	beforeReload func()
	pauseOld     bool
	wait         func()
	first        *rate.Limiter
	refreshed    int
}

func (k *switchBarrier) SetSpeedBucketFuncs(stage func(int, string, int64) *rate.Limiter, discard func(int, string)) {
	k.Xray.SetSpeedBucketFuncs(func(uid int, key string, speed int64) *rate.Limiter {
		b := stage(uid, key, speed)
		if uid != r3A.ID && k.first == nil {
			k.first = b
		}
		return b
	}, discard)
}

func (k *switchBarrier) RefreshUserLimiters() {
	k.Xray.RefreshUserLimiters()
	k.refreshed++
}

func (k *switchBarrier) UpdateUsers(users []model.UserSpec) (int, int, error) {
	a, r, err := k.Xray.UpdateUsers(users)
	if err == nil && k.pauseOld && r > 0 {
		k.wait()
	}
	return a, r, err
}

func (k *switchBarrier) Reload(n *model.NodeSpec, users []model.UserSpec, cert kernel.TLSCert) error {
	k.beforeReload()
	err := k.Xray.Reload(n, users, cert)
	if err == nil && !k.pauseOld {
		k.wait()
	}
	return err
}

func switchStream(t *testing.T, n *model.NodeSpec, u model.UserSpec, target *net.TCPAddr) net.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", n.ServerPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(12 * time.Second))
	if n.Protocol == "shadowsocks" {
		key := base64.StdEncoding.EncodeToString([]byte(u.UUID[:32]))
		method, err := shadowaead_2022.NewWithPassword(n.Cipher, n.ServerKey+":"+key, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := method.DialEarlyConn(raw, M.ParseSocksaddrHostPort("127.0.0.1", uint16(target.Port)))
		if _, err = c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var reply [4]byte
		if _, err = io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ping" {
			t.Fatalf("SS2022 echo: %v", err)
		}
		return c
	}
	id, err := uuid.ParseString(u.UUID)
	if err != nil {
		t.Fatal("invalid VLESS identity fixture")
	}
	header := append([]byte{0}, id.Bytes()...)
	header = binary.BigEndian.AppendUint16(append(header, 0, 1), uint16(target.Port))
	header = append(append(header, 1), target.IP.To4()...)
	if _, err = raw.Write(append(header, "ping"...)); err != nil {
		t.Fatal(err)
	}
	var reply [6]byte
	if _, err = io.ReadFull(raw, reply[:]); err != nil || string(reply[2:]) != "ping" {
		t.Fatalf("VLESS echo: %v", err)
	}
	return raw
}

// Two streams that each fit inside a fresh burst must still consume one
// aggregate budget. Retain both writers through the subsequent rate change.
func checkSwitchRate(t *testing.T, first, second net.Conn, bucket *rate.Limiter, protocol string, mbps, perStream int) {
	t.Helper()
	bps := 125000 * mbps
	if bucket == nil || bucket.Limit() != rate.Limit(bps) || bucket.Burst() != bps {
		t.Fatalf("wrong rate at %d Mbps", mbps)
	}
	release := make(chan struct{})
	done := make(chan error, 2)
	for _, c := range []net.Conn{first, second} {
		go func() {
			buf := make([]byte, 32<<10)
			<-release
			for range perStream / len(buf) {
				if _, err := c.Write(buf); err != nil {
					done <- err
					return
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	start := time.Now()
	available := bucket.TokensAt(start)
	close(release)
	e1, e2 := <-done, <-done
	elapsed := time.Since(start)
	if e1 != nil || e2 != nil {
		t.Fatalf("two echoes: %v / %v", e1, e2)
	}
	// XR's VLESS DispatchLink wraps the downlink. SS2022 uses Dispatch
	// and debits both directions of each echo against the same bucket.
	charged := 2 * perStream
	if protocol == "shadowsocks" {
		charged *= 2
	}
	lower := time.Duration((float64(charged) - available) * float64(time.Second) / float64(bps))
	t.Logf("two streams at %d Mbps: %v, shared budget minimum %v", mbps, elapsed, lower)
	if elapsed+20*time.Millisecond < lower {
		t.Fatal("streams exceeded shared rate")
	}
	if mbps > 1 && elapsed >= time.Second*(time.Duration(perStream)-125000)/125000 {
		t.Fatal("at least one writer kept the original rate")
	}
}

func TestJointSwitchCommitsRevocationBeforeReload(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "credential transfer", true: "rejected cipher and port"}[fail], func(t *testing.T) {
			cfg, n, target := r3LocalXray(t)
			if fail {
				cfg.Panel.NodeType = "shadowsocks"
				n.Protocol = "shadowsocks"
				n.Cipher = "2022-blake3-aes-256-gcm"
				n.ServerKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
			}
			s := New(cfg)
			s.source = noopSource{}
			paused, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			k := &switchBarrier{Xray: s.kernel.(*xray.Xray), pauseOld: fail, wait: func() { close(paused); <-resume }}
			s.kernel = k
			t.Cleanup(s.stopKernel)
			s.wireKernelCallbacks()
			a, kept := r3A, r3D
			a.SpeedLimit, a.DeviceLimit = 8, 8
			s.lastConfig = n
			s.updateUserState([]model.UserSpec{a, kept})
			if !s.startKernel(n, s.lastUsers) {
				t.Fatal("initial kernel failed")
			}
			old := s.speedTracker.GetLimiter(a.UUID)
			if old == nil || old.Limit() != 1000000 {
				t.Fatal("missing original 8 Mbps bucket")
			}
			next := n.Clone()
			port := retryListen(t, "127.0.0.1:0")
			next.ServerPort = port.Addr().(*net.TCPAddr).Port
			who := model.UserSpec{ID: 2, UUID: a.UUID, SpeedLimit: 1, DeviceLimit: 1}
			active := next
			users := []model.UserSpec{kept, who}
			if fail {
				next.Cipher = "2022-blake3-aes-128-gcm"
				next.ServerKey = base64.StdEncoding.EncodeToString(make([]byte, 16))
				active = n
				kept.SpeedLimit, kept.DeviceLimit = 1, 1
				who = kept
				users = []model.UserSpec{kept}
			} else {
				port.Close()
			}
			k.beforeReload = func() {
				if k.refreshed == 0 || s.speedTracker.GetLimiter(a.UUID) != nil || s.deviceLimit(a.UUID) != 0 || !slices.Equal(k.AppliedUsers(), []model.UserSpec{kept}) {
					t.Error("old kernel limits were not reconciled after revocation")
				}
				if fail && (k.first == nil || s.speedTracker.GetLimiter(kept.UUID) != k.first || s.deviceLimit(kept.UUID) != 1) {
					t.Error("retained user's staged bucket was not promoted before reload")
				}
			}
			ctx := t.Context()
			go func() {
				defer close(done)
				s.applyPullResult(ctx, pullResult{config: next, configHash: computeConfigHash(next), users: users, userHash: computeUserHash(users)})
			}()
			finish := sync.OnceFunc(func() {
				close(resume)
				select {
				case <-done:
				case <-time.After(12 * time.Second):
					t.Fatal("switch stuck")
				}
			})
			defer finish()
			select {
			case <-paused:
			case <-done:
				t.Fatal("switch missed the barrier")
			case <-time.After(6 * time.Second):
				t.Fatal("switch timed out")
			}
			first := switchStream(t, active, who, target)
			bucket := k.first
			finish()
			if s.configRetryPending != fail || s.appliedState.Config.ServerPort != active.ServerPort || !slices.Equal(k.AppliedUsers(), users) {
				t.Fatal("unexpected listener or authorization after switch")
			}
			if bucket == nil || bucket == old || bucket != s.speedTracker.GetLimiter(who.UUID) || s.deviceLimit(who.UUID) != 1 {
				t.Fatal("first stream and published limits disagree after switch")
			}
			second := switchStream(t, active, who, target)
			checkSwitchRate(t, first, second, bucket, active.Protocol, 1, 96<<10)
			updated := slices.Clone(users)
			updated[len(updated)-1].SpeedLimit = 12
			s.applyPushedUsers(ctx, updated)
			if s.speedTracker.GetLimiter(who.UUID) != bucket {
				t.Fatal("hot update replaced the live bucket")
			}
			checkSwitchRate(t, first, second, bucket, active.Protocol, 12, 512<<10)
		})
	}
}
