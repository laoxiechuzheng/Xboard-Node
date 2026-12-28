package xray

import (
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/features/bandwidth"
)

// WrapLink captures the limiter pointer when a VLESS connection starts.
// The first echo must finish before publication to exercise that old writer.
func TestHandoverStreamsShareRateAndHotUpdate(t *testing.T) {
	x := newRemovalTestXray(t)
	node, target := vlessNode(freeTCPPort(t)), startTCPEcho(t)
	a := model.UserSpec{ID: 1, UUID: removalUUID1}
	b := model.UserSpec{ID: 2, UUID: aliasUUID, SpeedLimit: 1}
	users := limiter.New()
	speeds := limiter.NewSpeedTracker(users)
	publish := func(u model.UserSpec) {
		users.UpdateUsers([]model.UserSpec{u})
		speeds.UpdateBuckets()
	}
	x.SetSpeedLimitFunc(speeds.GetLimiter)
	x.SetSpeedBucketFuncs(speeds.StageBucket, speeds.DiscardStagedBucket)
	publish(a)
	if err := x.Start(node, []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	if n, r, err := x.UpdateUsers([]model.UserSpec{b}); err != nil || n != 1 || r != 1 {
		t.Fatalf("handover: added=%d removed=%d err=%v", n, r, err)
	}
	manager := x.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager)
	bucket := manager.GetUserLimiter(userEmail(b.ID))
	if bucket == nil || speeds.GetLimiter(b.UUID) != nil {
		t.Fatal("first stream must start with a private staged bucket")
	}
	connect := func() *vlessTestConn {
		t.Helper()
		c := vlessDial(t, node.ServerPort, b.UUID, target)
		if err := c.echo("ready"); err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := connect()
	defer first.Close()
	publish(b)
	x.RefreshUserLimiters()
	second := connect()
	defer second.Close()

	// Keep each write below the smallest burst. The fork's RateLimitWriter
	// calls WaitN before forwarding the downlink to the client, so a complete
	// echo accounts for every token, even with TCP read coalescing.
	const chunk = 32 << 10
	payload := strings.Repeat("x", chunk)
	measure := func(perStream int, bytesPerSec int) time.Duration {
		t.Helper()
		if manager.GetUserLimiter(userEmail(b.ID)) != bucket || speeds.GetLimiter(b.UUID) != bucket || bucket.Burst() != bytesPerSec || int(bucket.Limit()) != bytesPerSec {
			t.Errorf("bucket identity or rate changed unexpectedly at %d B/s", bytesPerSec)
		}
		ready := make(chan struct{}, 2)
		start := make(chan struct{})
		done := make(chan error, 2)
		for _, c := range []*vlessTestConn{first, second} {
			go func() {
				ready <- struct{}{}
				<-start
				for range perStream / chunk {
					if err := c.echo(payload); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
		}
		<-ready
		<-ready
		began := time.Now()
		available := bucket.TokensAt(began)
		close(start)
		err1, err2 := <-done, <-done
		elapsed := time.Since(began)
		if err1 != nil || err2 != nil {
			t.Fatalf("long-lived echoes: %v, %v", err1, err2)
		}
		// Check one token budget for both sockets, crediting the initial
		// burst only once. Subsequent hot updates retain unspent tokens.
		minElapsed := time.Duration((float64(2*perStream) - available) / float64(bytesPerSec) * float64(time.Second))
		t.Logf("two streams, %d bytes each at %d B/s: %v (minimum %v)", perStream, bytesPerSec, elapsed, minElapsed)
		if elapsed+20*time.Millisecond < minElapsed {
			t.Fatalf("combined downlink exceeded a single bucket: %v < %v", elapsed, minElapsed)
		}
		return elapsed
	}
	const original = 125000
	// Either stream alone fits entirely in the burst, but both cannot.
	measure(3*chunk, original)

	b.SpeedLimit = 12
	publish(b)
	if n, r, err := x.UpdateUsers([]model.UserSpec{b}); err != nil || n != 0 || r != 0 {
		t.Fatalf("hot update: added=%d removed=%d err=%v", n, r, err)
	}
	const perStream = 1 << 20
	elapsed := measure(perStream, b.SpeedLimit*original)
	// Even one writer left at 1 Mbps would require >7.3 seconds, versus
	// ~1.4 seconds for both on the updated bucket with no burst available.
	if elapsed >= time.Second*(perStream-original)/original {
		t.Fatalf("at least one stream did not demonstrate the new rate: %v", elapsed)
	}
}
