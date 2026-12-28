package tracker

import (
	"encoding/json"
	"testing"
	"time"
)

func TestProcess_InitialTraffic(t *testing.T) {
	tr := New()
	cumTraffic := map[int][2]int64{
		1: {100, 200},
		2: {50, 80},
	}
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true},
		2: {"2.2.2.2": true},
	}
	tr.Process(cumTraffic, aliveIPs, 2)

	flushed := tr.FlushTraffic()
	if flushed[1] != [2]int64{100, 200} {
		t.Errorf("user 1 traffic: got %v", flushed[1])
	}
	if flushed[2] != [2]int64{50, 80} {
		t.Errorf("user 2 traffic: got %v", flushed[2])
	}
}

func TestProcess_DeltaCalculation(t *testing.T) {
	tr := New()

	// First tick
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	// Second tick — counters advanced
	tr.Process(map[int][2]int64{1: {300, 500}}, nil, 1)

	flushed := tr.FlushTraffic()
	// Total: first tick 100/200 + delta 200/300 = 300/500
	if flushed[1] != [2]int64{300, 500} {
		t.Errorf("accumulated: got %v, want [300,500]", flushed[1])
	}
}

func TestProcess_CounterReset(t *testing.T) {
	tr := New()

	// First tick with high counters
	tr.Process(map[int][2]int64{1: {1000, 2000}}, nil, 1)
	tr.FlushTraffic() // clear accumulator

	// Counter reset (new value < old value) — treat as fresh
	tr.Process(map[int][2]int64{1: {50, 80}}, nil, 1)

	flushed := tr.FlushTraffic()
	if flushed[1] != [2]int64{50, 80} {
		t.Errorf("counter reset: got %v, want [50,80]", flushed[1])
	}
}

func TestProcess_UserDisappears(t *testing.T) {
	tr := New()

	// Tick 1: user present
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	// Tick 2: user gone
	tr.Process(map[int][2]int64{}, nil, 0)

	// Tick 3: user reappears — should count full bytes (treated as new)
	tr.Process(map[int][2]int64{1: {50, 30}}, nil, 1)

	flushed := tr.FlushTraffic()
	// First tick: 100/200, tick 2: 0, tick 3: 50/30 = total 150/230
	if flushed[1] != [2]int64{150, 230} {
		t.Errorf("after disappear: got %v, want [150,230]", flushed[1])
	}
}

func TestProcess_ZeroTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{}, nil, 0)

	if tr.HasTraffic() {
		t.Error("expected no traffic for empty input")
	}
}

func TestFlushTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{
		1: {100, 200},
		2: {50, 80},
	}, nil, 2)

	flushed := tr.FlushTraffic()
	if flushed[1] != [2]int64{100, 200} {
		t.Errorf("flushed user 1: got %v", flushed[1])
	}
	if flushed[2] != [2]int64{50, 80} {
		t.Errorf("flushed user 2: got %v", flushed[2])
	}

	// After flush, should be empty
	if tr.HasTraffic() {
		t.Error("expected no traffic after flush")
	}
	flushed2 := tr.FlushTraffic()
	if len(flushed2) != 0 {
		t.Errorf("expected empty after second flush, got %v", flushed2)
	}
}

func TestRestoreTraffic(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)

	flushed := tr.FlushTraffic()
	tr.RestoreTraffic(flushed)

	if !tr.HasTraffic() {
		t.Error("expected traffic after restore")
	}

	restored := tr.FlushTraffic()
	if restored[1] != [2]int64{100, 200} {
		t.Errorf("restored: got %v", restored[1])
	}
}

func TestRestoreTraffic_Additive(t *testing.T) {
	tr := New()

	// Two ticks accumulate
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	tr.Process(map[int][2]int64{1: {200, 400}}, nil, 1)

	// Flush and restore
	first := tr.FlushTraffic()
	tr.RestoreTraffic(first)

	// Generate additional traffic
	tr.Process(map[int][2]int64{1: {250, 500}}, nil, 1)

	final := tr.FlushTraffic()
	// Restored: 200/400 (initial 100/200 + delta 100/200) + new delta 50/100 = 250/500
	if final[1][0] != 250 || final[1][1] != 500 {
		t.Errorf("additive restore: got %v", final[1])
	}
}

func TestFlushAliveIPs(t *testing.T) {
	tr := New()
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true, "2.2.2.2": true},
		2: {"3.3.3.3": true},
	}
	tr.Process(map[int][2]int64{1: {100, 200}, 2: {30, 40}}, aliveIPs, 3)

	flushed := tr.FlushAliveIPs()
	if len(flushed[1]) != 2 {
		t.Errorf("user 1 IPs: got %d, want 2", len(flushed[1]))
	}
	if len(flushed[2]) != 1 {
		t.Errorf("user 2 IPs: got %d, want 1", len(flushed[2]))
	}

	// Without another Process call, hash is same → returns nil (skip duplicate)
	flushed2 := tr.FlushAliveIPs()
	if flushed2 != nil {
		t.Errorf("expected nil on duplicate flush, got %v", flushed2)
	}
}

func TestFlushAliveIPs_DedupSameIP(t *testing.T) {
	tr := New()
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true},
	}
	tr.Process(map[int][2]int64{1: {100, 200}}, aliveIPs, 2)

	flushed := tr.FlushAliveIPs()
	if len(flushed[1]) != 1 {
		t.Errorf("expected 1 IP, got %d", len(flushed[1]))
	}
}

func TestSnapshotAliveIPsBypassesDedup(t *testing.T) {
	tr := New()
	aliveIPs := map[int]map[string]bool{
		1: {"1.1.1.1": true, "2.2.2.2": true},
	}
	tr.Process(map[int][2]int64{1: {100, 200}}, aliveIPs, 2)

	if got := tr.FlushAliveIPs(); got == nil {
		t.Fatal("expected first flush to return alive IPs")
	}
	if got := tr.FlushAliveIPs(); got != nil {
		t.Fatalf("expected duplicate flush to return nil, got %v", got)
	}

	snap := tr.SnapshotAliveIPs()
	if len(snap[1]) != 2 {
		t.Fatalf("snapshot user 1 IPs: got %d, want 2", len(snap[1]))
	}

	// The snapshot must be an independent copy: mutating it must not leak back.
	snap[1][0] = "9.9.9.9"
	snap2 := tr.SnapshotAliveIPs()
	for _, ip := range snap2[1] {
		if ip == "9.9.9.9" {
			t.Fatalf("snapshot leaked caller mutation: %v", snap2[1])
		}
	}
}

func TestHasTraffic(t *testing.T) {
	tr := New()
	if tr.HasTraffic() {
		t.Error("new tracker should not have traffic")
	}

	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	if !tr.HasTraffic() {
		t.Error("should have traffic after process")
	}

	tr.FlushTraffic()
	if tr.HasTraffic() {
		t.Error("should not have traffic after flush")
	}
}

func TestProcess_NoTrafficDelta(t *testing.T) {
	tr := New()

	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	tr.FlushTraffic() // clear

	// Same values — no delta
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	if tr.HasTraffic() {
		t.Error("expected no traffic for zero delta")
	}
}

func TestTrafficAccumulation(t *testing.T) {
	tr := New()

	// Tick 1
	tr.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	// Tick 2 (cumulative 300, 500 → delta 200, 300)
	tr.Process(map[int][2]int64{1: {300, 500}}, nil, 1)
	// Tick 3 (cumulative 350, 600 → delta 50, 100)
	tr.Process(map[int][2]int64{1: {350, 600}}, nil, 1)

	flushed := tr.FlushTraffic()
	// Total: 100+200+50 = 350 upload, 200+300+100 = 600 download
	if flushed[1] != [2]int64{350, 600} {
		t.Errorf("accumulated: got %v, want [350,600]", flushed[1])
	}
}

func TestAliveChannelsSnapshotAndRetry(t *testing.T) {
	tr := New()
	for _, ch := range []AliveChannel{ChannelREST, ChannelWS} {
		if data, seq := tr.FlushAliveIPsFor(ch); data != nil || seq != 0 {
			t.Fatalf("empty initial channel %d: %v, %v", ch, data, seq)
		}
	}

	tr.Process(nil, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)
	first, seq := tr.FlushAliveIPsFor(ChannelREST)
	ws, wsSeq := tr.FlushAliveIPsFor(ChannelWS)
	if seq == 0 || wsSeq == 0 || len(first[1]) != 1 || len(ws[1]) != 1 {
		t.Fatalf("missing first report: REST=%v WS=%v", first, ws)
	}
	ws[1][0] = "modified"
	delete(ws, 1)
	tr.MarkAliveRetry(ChannelREST, seq)
	if data, _ := tr.FlushAliveIPsFor(ChannelWS); data != nil {
		t.Fatalf("REST retry leaked to WS: %v", data)
	}
	retry, next := tr.FlushAliveIPsFor(ChannelREST)
	if next <= seq || len(retry[1]) != 1 || retry[1][0] != "1.2.3.4" {
		t.Fatalf("unchanged REST retry = %v, seq=%d", retry, next)
	}
	tr.MarkAliveRetry(ChannelREST, seq)
	if data, _ := tr.FlushAliveIPsFor(ChannelREST); data != nil {
		t.Fatalf("late failure superseded new report: %v", data)
	}
	tr.MarkAliveRetry(ChannelREST, next)
	tr.Process(nil, nil, 0)
	for _, ch := range []AliveChannel{ChannelREST, ChannelWS} {
		data, seq := tr.FlushAliveIPsFor(ch)
		if data == nil || len(data) != 0 || seq == 0 {
			t.Fatalf("channel %d did not clear devices: %v", ch, data)
		}
		tr.MarkAliveRetry(ch, seq)
		if data, _ := tr.FlushAliveIPsFor(ch); data == nil || len(data) != 0 {
			t.Fatalf("channel %d dropped empty retry", ch)
		}
		tr.alive[ch].lastSentAt = time.Now().Add(-time.Hour)
		if data, _ := tr.FlushAliveIPsFor(ch); data != nil {
			t.Fatalf("unexpected empty keepalive for channel %d", ch)
		}
		if data, _ := tr.ForceAliveIPsFor(ch); data == nil || len(data) != 0 {
			t.Fatalf("missing forced empty for channel %d", ch)
		}
	}
	if len(first[1]) != 1 || first[1][0] != "1.2.3.4" {
		t.Fatalf("later flush mutated first result: %v", first)
	}
}

func TestAliveKeepaliveIsPerChannel(t *testing.T) {
	tr := New()
	tr.Process(nil, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)
	for _, ch := range []AliveChannel{ChannelREST, ChannelWS} {
		tr.FlushAliveIPsFor(ch)
	}
	for _, ch := range []AliveChannel{ChannelREST, ChannelWS} {
		tr.alive[ch].lastSentAt = time.Now().Add(-180 * time.Second)
		data, seq := tr.FlushAliveIPsFor(ch)
		if seq != 2 || len(data[1]) != 1 {
			t.Fatalf("missing keepalive for %d: %v, seq=%d", ch, data, seq)
		}
		for _, other := range []AliveChannel{ChannelREST, ChannelWS} {
			if data, _ := tr.FlushAliveIPsFor(other); data != nil {
				t.Fatalf("extra report for %d: %v", other, data)
			}
		}
	}
}

func TestConcurrentAliveSerialization(t *testing.T) {
	tr := New()
	tr.Process(nil, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)
	first, _ := tr.FlushAliveIPsFor(ChannelREST)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			b, err := json.Marshal(first)
			if err != nil || string(b) != `{"1":["1.2.3.4"]}` {
				t.Errorf("initial snapshot changed: %s (%v)", b, err)
				return
			}
		}
	}()
	for i := range 200 {
		tr.Process(nil, map[int]map[string]bool{i: {"2.3.4.5": true}}, 1)
		tr.FlushAliveIPsFor(ChannelWS)
		tr.FlushAliveIPsFor(ChannelREST)
	}
	<-done
}

func TestProcessSampleIntervalAndRetirement(t *testing.T) {
	tr := New()
	now := time.Now()
	tr.processAt(now, map[int][2]int64{1: {300, 700}}, nil, 0)
	if tr.InboundSpeed() != 0 || tr.OutboundSpeed() != 0 {
		t.Fatal("first sample must only establish speed baseline")
	}
	tr.processAt(now.Add(20*time.Second), map[int][2]int64{1: {500, 780}}, nil, 0)
	if tr.InboundSpeed() != 4 || tr.OutboundSpeed() != 10 {
		t.Fatalf("20s sample speeds in=%d out=%d", tr.InboundSpeed(), tr.OutboundSpeed())
	}
	tr.processAt(now.Add(20*time.Second+time.Millisecond), map[int][2]int64{1: {504, 782}}, nil, 0)
	if tr.InboundSpeed() != 0 || tr.OutboundSpeed() != 0 {
		t.Fatal("sub-100ms sample must not inflate speed")
	}
	for range 10 {
		tr.Process(nil, nil, 0)
	}
	tr.Process(nil, map[int]map[string]bool{1: {"1.2.3.4": true}}, 1)
	for range 10 {
		tr.Process(nil, nil, 0)
	}
	if _, ok := tr.lastSeen[1]; !ok {
		t.Fatal("live IP did not reset retirement window")
	}
	tr.Process(nil, nil, 0)
	if len(tr.lastSeen) != 0 || len(tr.missed) != 0 {
		t.Fatalf("offline baseline leaked: %v %v", tr.lastSeen, tr.missed)
	}
	tr.Process(map[int][2]int64{1: {600, 800}}, nil, 0)
	if got := tr.FlushTraffic()[1]; got != [2]int64{1104, 1582} {
		t.Fatalf("retirement lost traffic: %v", got)
	}
}

func TestExplicitRetirementResetsBaselineBeforeLargeReentry(t *testing.T) {
	tr := New()
	tr.Process(map[int][2]int64{7: {100, 200}}, nil, 0)
	// sing-box emits a final zero after collecting the last cumulative
	// sample. The next grant may already exceed both prior counters.
	tr.Process(map[int][2]int64{7: {}}, nil, 0)
	tr.Process(map[int][2]int64{7: {350, 420}}, nil, 0)
	if got := tr.FlushTraffic()[7]; got != [2]int64{450, 620} {
		t.Fatalf("traffic across retirement = %v, want [450, 620]", got)
	}
}
