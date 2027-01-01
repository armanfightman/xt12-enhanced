package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func setDumpWire(t *testing.T, s string) []byte {
	t.Helper()
	p, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal("fixture")
	}
	return p
}

const (
	testPrimary = "x12e_0123456789abcdef"
	testHistory = "x12h_0123456789abcdef"
)

// Two members in distinct packets. The first is a short-lived neighbor
// and the second is just at the requested minimum lifetime.
func timedPackets(t *testing.T, name string) (first, next, done []byte) {
	t.Helper()
	head := setDumpWire(t, `
		ac000000 07060200 09000000 0a000000 02000000
		05000100 07000000 1a000200`)
	head = append(head, name...)
	head = append(head, 0, 0, 0)
	first = append(bytes.Clone(head), setDumpWire(t, `
		0c000300 68617368 3a697000 05000500 02000000
		05000400 04000000 06000b40 00010000
		34000780 08001240 00000400 08001340 00000800
		08001940 00000001 08001a40 00000400 08001840 00000002 08000640 00000e10
		1c000880 18000780 0c000180 08000100 0b162c37 08000640 00000001`)...)
	if name == testHistory {
		binary.BigEndian.PutUint32(first[108:], 8192)
		binary.BigEndian.PutUint32(first[140:], 14400)
	}
	next = append(head, setDumpWire(t, `
		1c000880 18000780 0c000180 08000100 0b162c38 08000640 00000136`)...)
	next[0] = 84
	done = setDumpWire(t, "14000000 03000200 09000000 0a000000 00000000")
	return first, next, done
}

func TestTimedMembers(t *testing.T) {
	one, two := netip.MustParseAddr("11.22.44.55"), netip.MustParseAddr("11.22.44.56")
	for _, name := range []string{testPrimary, testHistory} {
		first, next, done := timedPackets(t, name)
		needed := map[netip.Addr]bool{two: true}
		dump := func(frames ...[]byte) bool {
			t.Helper()
			d := newTimedMembers(name, needed, 310)
			if d == nil {
				t.Fatal("target")
			}
			d.port, d.seq = 10, 9
			expected := append(setDumpWire(t, "38000000 07060103 09000000 0a000000"), first[16:56]...)
			if !bytes.Equal(d.request(), expected) {
				t.Fatal("expected a single named LIST")
			}
			for _, b := range frames {
				if !d.receive(b, d.member) {
					return false
				}
			}
			return d.done
		}
		if !dump(first, next, done) || !dump(first, append(bytes.Clone(next), done...)) ||
			dump(first, next) || dump(done) || dump(first, done) || dump(first, first, done) ||
			dump(first, next, next, done) || dump(first, next, done, done) || !needed[two] {
			t.Fatal("framing, count or mutable targets")
		}
		needed[one] = true
		if dump(first, next, done) {
			t.Fatal("short-lived target accepted")
		}
		live := bytes.Clone(first)
		binary.BigEndian.PutUint32(live[len(live)-4:], 3600)
		if !dump(live, next, done) {
			t.Fatal("multiple live targets")
		}
		delete(needed, two)
		if dump(live, done) {
			t.Fatal("incomplete dump accepted after seeing every target")
		}
		for i, packet := range [][]byte{live, next, done} {
			frames := [][]byte{live, next, done}
			for n := range packet {
				frames[i] = packet[:n]
				if dump(frames...) {
					t.Fatal("truncated message")
				}
			}
		}
		for _, offset := range []int{4, 6, 8, 12, 16, 20, 24, 30, 32, 60, 72, 78, 86, 94, 108, 132, 140, 146, 150, 154, 158, 166} {
			bad := bytes.Clone(live)
			bad[offset] ^= 1
			if dump(bad, next, done) {
				t.Fatal("invalid header or element", offset)
			}
		}
		for _, offset := range []int{4, 6, 8, 12, 16, 24, 32, 58, 62, 66, 70, 75, 78} {
			bad := bytes.Clone(next)
			bad[offset] ^= 0x0f
			if offset == 75 {
				bad[offset] = 55 // Repeated address.
			}
			if dump(live, bad, done) {
				t.Fatal("invalid continuation", offset)
			}
		}
		_, limit := setBudget(name)
		for _, ttl := range []int{0, limit + 1} {
			bad := bytes.Clone(next)
			binary.BigEndian.PutUint32(bad[len(bad)-4:], uint32(ttl))
			if dump(live, bad, done) {
				t.Fatal("invalid neighboring timeout")
			}
		}
		// Newer hash headers include both bucket size and initial value.
		extended := append(bytes.Clone(live[:112]), setDumpWire(t, "05001500 0c000000 08001140 00000001")...)
		extended = append(extended, live[112:]...)
		extended[0], extended[92] = 188, 68
		if !dump(extended, next, done) {
			t.Fatal("optional header")
		}
		extended[122]++
		if dump(extended, next, done) {
			t.Fatal("malformed optional header")
		}
	}
}

func TestTimedMemberBounds(t *testing.T) {
	ip := netip.MustParseAddr("11.22.44.55")
	needed := map[netip.Addr]bool{ip: true}
	for _, bad := range []string{"", "foreign", testPrimary + " ", testPrimary[:20], "x12e_000000000000000G"} {
		if newTimedMembers(bad, needed, 310) != nil {
			t.Fatal("invalid set")
		}
	}
	for _, bad := range []map[netip.Addr]bool{nil, {}, {ip: false}, {netip.Addr{}: true},
		{netip.IPv4Unspecified(): true}, {netip.IPv6Loopback(): true}, {netip.AddrFrom16(ip.As16()): true}} {
		if newTimedMembers(testPrimary, bad, 310) != nil {
			t.Fatal("invalid target")
		}
	}
	for _, name := range []string{testPrimary, testHistory} {
		size, limit := setBudget(name)
		for _, ttl := range []int{-1, 0, 1, limit + 1} {
			if newTimedMembers(name, needed, ttl) != nil {
				t.Fatal("invalid minimum lifetime")
			}
		}
		first, next, done := timedPackets(t, name)
		for _, count := range []int{size - 1, size, size + 1} {
			d := newTimedMembers(name, needed, 310)
			d.port, d.seq = 10, 9
			binary.BigEndian.PutUint32(first[132:], uint32(count))
			valid := true
			for i := 0; i < count && valid; {
				base := next[:60]
				if i == 0 {
					base = first[:148]
				}
				packet := bytes.Clone(base)
				for range min(150, count-i) {
					member := next[60:]
					member[14], member[15] = 44+byte(i>>8), byte(i)
					packet = append(packet, member...)
					i++
				}
				binary.LittleEndian.PutUint32(packet, uint32(len(packet)))
				binary.LittleEndian.PutUint16(packet[len(base)-4:], uint16(len(packet)-len(base)+4))
				valid = d.receive(packet, d.member)
			}
			if (valid && d.receive(done, d.member) && d.done) != (count < size) {
				t.Fatal("wrong capacity check", count)
			}
		}
	}
}
