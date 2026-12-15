package main

import (
	"bytes"
	"testing"
)

func TestMcpReplayWrapAndWake(t *testing.T) {
	const size = 11
	b := newMcpReplayBuffer(size)
	var stream []byte
	var previous []byte
	for _, chunk := range []string{"A", "bc", "12345678", "xy", "abcdefghijklmnop", "12345678901", "🌟é文", "β"} {
		_, pos, notify, _ := b.since(b.position())
		again, _, second, _ := b.since(pos)
		if len(again) != 0 || notify != second || notify == nil {
			t.Fatal("inconsistent waiters")
		}
		b.append(nil)
		select {
		case <-notify:
			t.Fatal("empty append woke reader")
		default:
		}
		input := []byte(chunk)
		b.append(input)
		clear(input)
		select {
		case <-notify:
		default:
			t.Fatal("reader missed append")
		}
		if len(previous) > 0 && !bytes.Equal(previous, stream[max(0, len(stream)-size):]) {
			t.Fatal("snapshot was mutated")
		}
		stream = append(stream, chunk...)
		oldest := max(0, len(stream)-size)
		for offset := 0; offset <= len(stream); offset++ {
			got, total, _, dropped := b.since(uint64(offset))
			if !bytes.Equal(got, stream[max(offset, oldest):]) || total != uint64(len(stream)) || dropped != (offset < oldest) {
				t.Fatalf("wrong cursor or bytes at %d/%d", offset, len(stream))
			}
			if offset == 0 {
				previous = got
			}
		}
		for limit := 1; limit <= size+1; limit++ {
			want := stream[max(oldest, len(stream)-limit):]
			for len(want) > 0 && want[0]&0xc0 == 0x80 {
				want = want[1:]
			}
			if !bytes.Equal(b.snapshotTail(limit), want) {
				t.Fatalf("wrong tail at limit %d", limit)
			}
		}
	}
}

func BenchmarkSSHReplaySteady(b *testing.B) {
	// The SSH read path updates both the raw and the presentation histories.
	raw, visible := newMcpReplayBuffer(mcpReplayCapacity), newMcpReplayBuffer(mcpReplayCapacity)
	chunk := bytes.Repeat([]byte("x"), sshOutputChunk)
	for i := 0; i < mcpReplayCapacity; i += len(chunk) {
		raw.append(chunk)
		visible.append(chunk)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(chunk)))
	for b.Loop() {
		raw.append(chunk)
		visible.append(chunk)
	}
}
