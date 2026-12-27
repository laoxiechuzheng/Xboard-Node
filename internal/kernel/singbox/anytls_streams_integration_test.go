package singbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"
	"time"

	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// DialContext takes an idle parent out of the pool until its stream closes.
// Drive the v2 frames directly so sixteen simultaneous streams really share
// one TLS connection. Each stream carries a distinct 1 MiB random payload.
func TestAnyTLSConcurrentStreamsExactTraffic(t *testing.T) {
	const (
		streams   = 16
		size      = 1 << 20
		chunk     = 32 << 10
		syn       = 1
		push      = 2
		settings  = 4
		padding   = 6
		synAck    = 7
		serverSet = 10
	)
	echo := newAnyTLSEchoServer(t)
	instance, port, user := startAnyTLSTestUser(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := anyTLSWhitelistDial(ctx, port, "anytls.test")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	password := sha256.Sum256([]byte(user.UUID))
	if _, err := conn.Write(append(password[:], 0, 0)); err != nil {
		t.Fatal(err)
	}
	var dest bytes.Buffer
	if err := singM.SocksaddrSerializer.WriteAddrPort(&dest, singM.SocksaddrFromNet(echo)); err != nil {
		t.Fatal(err)
	}
	send := func(command byte, id int, data []byte) error {
		frame := make([]byte, 7+len(data))
		frame[0] = command
		binary.BigEndian.PutUint32(frame[1:5], uint32(id))
		binary.BigEndian.PutUint16(frame[5:7], uint16(len(data)))
		copy(frame[7:], data)
		_, err := conn.Write(frame)
		return err
	}
	if err := send(settings, 0, []byte("v=2")); err != nil {
		t.Fatal(err)
	}
	var payload [streams][]byte
	for i := range streams {
		if err := send(syn, i+1, nil); err != nil {
			t.Fatal(err)
		}
		if err := send(push, i+1, dest.Bytes()); err != nil {
			t.Fatal(err)
		}
		payload[i] = make([]byte, size)
		rand.Read(payload[i])
	}

	// Interleave the streams while simultaneously draining the echoes. The
	// target and the relay may split a single upload into many reply frames.
	written := make(chan error, 1)
	go func() {
		for off := 0; off < size; off += chunk {
			for i := range streams {
				if err := send(push, i+1, payload[i][off:off+chunk]); err != nil {
					written <- err
					conn.Close()
					return
				}
			}
		}
		written <- nil
	}()
	var received [streams]int
	var header [7]byte
	buffer := make([]byte, 65535)
	for total := 0; total < streams*size; {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			t.Fatalf("read header after %v bytes per stream: %v", received, err)
		}
		id := int(binary.BigEndian.Uint32(header[1:5]))
		data := buffer[:binary.BigEndian.Uint16(header[5:7])]
		if _, err := io.ReadFull(conn, data); err != nil {
			t.Fatal(err)
		}
		switch header[0] {
		case serverSet, padding:
			continue
		case synAck:
			if len(data) > 0 {
				t.Fatalf("stream %d failed: %s", id, data)
			}
			continue
		case push:
			if id < 1 || id > streams {
				t.Fatalf("invalid stream ID %d", id)
			}
			off := received[id-1]
			if off+len(data) > size || !bytes.Equal(data, payload[id-1][off:off+len(data)]) {
				t.Fatalf("stream %d echo mismatch at offset %d", id, off)
			}
			received[id-1] += len(data)
			total += len(data)
		default:
			t.Fatalf("unexpected command %d on stream %d", header[0], id)
		}
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}

	// Wait for the final copy callback. Only application data is billable,
	// excluding every address, frame header and TLS record.
	want := [2]int64{streams * size, streams * size}
	deadline := time.Now().Add(2 * time.Second)
	for {
		traffic, _, count, err := instance.GetUserTraffic(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(traffic) == 1 && traffic[user.ID] == want && count == streams {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("streams=%d traffic=%v, want %d streams with %v bytes", count, traffic, streams, want)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Confirm that sing's copy path can unwrap the tracker in each direction
	// and retain its byte counters along with the zero-copy stream interfaces.
	tracker := instance.connTracker
	tracker.usersMu.RLock()
	defer tracker.usersMu.RUnlock()
	if len(tracker.connMap) != streams {
		t.Fatalf("tracked TCP connections = %d, want %d", len(tracker.connMap), streams)
	}
	for _, entry := range tracker.connMap {
		reader, uploads := N.UnwrapCountReader(entry.conn, nil)
		writer, downloads := N.UnwrapCountWriter(entry.conn, nil)
		_, canWait := reader.(N.ReadWaiter)
		_, canWrite := writer.(N.ExtendedWriter)
		headroom, canPrepend := writer.(N.FrontHeadroom)
		if !canWait || !canWrite || !canPrepend || headroom.FrontHeadroom() < 7 || len(uploads) != 1 || len(downloads) != 1 {
			t.Fatalf("unexpected copy path: reader=%T writer=%T counters=%d/%d", reader, writer, len(uploads), len(downloads))
		}
	}
}
