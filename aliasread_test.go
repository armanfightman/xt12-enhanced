//go:build !linux || !arm64 || dnsproof

package main

// Pure wire checks for the disconnected Linux/arm64 fixture. Linux sources:
// include/uapi/linux/netfilter/ipset/ip_set.h, net/netfilter/ipset/
// ip_set_core.c, ip_set_hash_gen.h, ip_set_hash_ip.c and ip_set_hash_netnet.c.
import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

const virtualCapacity = 128

func virtualSlot(n int) string {
	if n < 0 || n >= virtualCapacity {
		return ""
	}
	return fmt.Sprintf("lab_v%04d", n)
}

func freeVirtualSlot(used [virtualCapacity]bool) int {
	for n, busy := range used {
		if !busy {
			return n
		}
	}
	return -1
}

type aliasSetDump struct {
	setDump
	slot          int
	pair, mirror  bool
	first, second [4]byte
	ttl           uint32
}

func (d *aliasSetDump) selectSet() {
	if d.pair {
		d.name, d.kind, d.capacity, d.limit = "lab_orig", "hash:net,net", 2048, 14400
		if d.mirror {
			d.name = "lab_hold"
		}
	} else {
		d.name, d.kind, d.capacity, d.limit = virtualSlot(d.slot), "hash:ip", 1, 120
	}
}

func (d *aliasSetDump) request() []byte {
	d.selectSet()
	return d.setDump.request()
}

func (d *aliasSetDump) receive(packet []byte) bool {
	d.selectSet()
	return d.setDump.receive(packet, d.member)
}

func (d *aliasSetDump) member(first [4]byte, a setAttrs) bool {
	match := first == d.first
	if d.pair {
		second, ok := a.ipv4(20)
		if !ok || !bytes.Equal(a.take(3), []byte{32}) || !bytes.Equal(a.take(21), []byte{32}) {
			return false
		}
		match = match && second == d.second
	}
	ttl := a.timeout(d.limit)
	if ttl == 0 {
		return false
	}
	if match {
		if d.ttl != 0 {
			return false
		}
		d.ttl = ttl
		d.confirmed = ttl > 1
	}
	return true
}

// A neighbor can expire between the header count and the element walk.
// Only a clean DONE with a live target and a short count merits one new
// dump. Discard all previous data and still require an exact final count.
func (d aliasSetDump) timeout(read func(*aliasSetDump) bool) uint32 {
	for range 2 {
		fresh := d
		if read(&fresh) && fresh.done {
			return fresh.ttl
		}
		if !fresh.short {
			break
		}
	}
	return 0
}

// The active rules bind a slot to one alias. Its sole member is the
// client checked in both directions. Each origin denial must last at
// least as long as that grant.
func virtualTimeout(slot int, src, origin [4]byte, read func(*aliasSetDump) bool) uint32 {
	if slot < 0 || slot >= virtualCapacity {
		return 0
	}
	grant := aliasSetDump{slot: slot, first: src}
	deny := aliasSetDump{pair: true, first: src, second: origin}
	hold := deny
	hold.mirror = true
	ttl := grant.timeout(read)
	if ttl == 0 || deny.timeout(read) < ttl || hold.timeout(read) < ttl {
		return 0
	}
	return ttl
}

// Independently encoded synthetic messages for port 10 and sequence 9.
// The default of each set differs from its member TTL.
func aliasDumpFixtures(t *testing.T) (lease, origin, done []byte) {
	t.Helper()
	lease = setDumpWire(t, `
		a0000000 07060200 09000000 0a000000 02000000
		05000100 07000000 0e000200 6c61625f 76303030 30000000
		0c000300 68617368 3a697000 05000500 02000000
		05000400 04000000 06000b40 00010000
		34000780 08001240 00000040 08001340 00000001
		08001940 00000001 08001a40 00000400 08001840 00000001 08000640 00000078
		1c000880 18000780 0c000180 08000100 c0a80a02 08000640 00000077`)
	origin = setDumpWire(t, `
		c4000000 07060200 09000000 0a000000 02000000
		05000100 07000000 0d000200 6c61625f 6f726967 00000000
		11000300 68617368 3a6e6574 2c6e6574 00000000 05000500 02000000
		05000400 02000000 06000b40 00020000
		34000780 08001240 00000100 08001340 00000800
		08001940 00000001 08001a40 00000400 08001840 00000001 08000640 00003840
		38000880 34000780 0c000180 08000100 c0a80a02 0c001480 08000100 0b162c37
		05000300 20000000 05001500 20000000 08000640 0000383f`)
	done = setDumpWire(t, "14000000 03000200 09000000 0a000000 00000000")
	return lease, origin, done
}

func TestVirtualSlots(t *testing.T) {
	var used [virtualCapacity]bool
	names := make(map[string]bool)
	for slot := range used {
		name := virtualSlot(slot)
		if freeVirtualSlot(used) != slot || len(name) != 9 || names[name] {
			t.Fatal("slot allocation", slot)
		}
		used[slot], names[name] = true, true
	}
	if freeVirtualSlot(used) != -1 || virtualSlot(0) != "lab_v0000" || virtualSlot(127) != "lab_v0127" {
		t.Fatal("slot limits")
	}
	used[11], used[127] = false, false
	if freeVirtualSlot(used) != 11 || virtualSlot(11) != "lab_v0011" {
		t.Fatal("first free slot")
	}
	used[11] = true
	if freeVirtualSlot(used) != 127 {
		t.Fatal("last free slot")
	}
	for _, slot := range []int{-1, 128} {
		d := aliasSetDump{slot: slot}
		if virtualSlot(slot) != "" || d.request() != nil ||
			virtualTimeout(slot, [4]byte{}, [4]byte{}, func(*aliasSetDump) bool {
				t.Fatal("invalid slot queried")
				return false
			}) != 0 {
			t.Fatal("invalid slot accepted")
		}
	}
}

func TestVirtualTimeout(t *testing.T) {
	grant, deny, done := aliasDumpFixtures(t)
	hold := bytes.Replace(deny, []byte("lab_orig"), []byte("lab_hold"), 1)
	src, origin := [4]byte{192, 168, 10, 2}, [4]byte{11, 22, 44, 55}
	check := func(label string, slot int, client [4]byte, want uint32, frames ...[]byte) {
		t.Helper()
		got := virtualTimeout(slot, client, origin, func(d *aliasSetDump) bool {
			if len(frames) == 0 {
				t.Fatal(label, "unexpected dump")
			}
			b := frames[0]
			frames = frames[1:]
			d.seq, d.port = 9, 10
			return d.receive(b) && d.receive(done)
		})
		if got != want || got > 0 && len(frames) != 0 {
			t.Fatal(label, "TTL", got)
		}
	}
	check("first slot", 0, src, 119, grant, deny, hold)
	last := bytes.Replace(grant, []byte("lab_v0000"), []byte("lab_v0127"), 1)
	check("last slot", 127, src, 119, last, deny, hold)
	check("different slot", 0, src, 0, last, deny, hold)
	oversized := bytes.Clone(grant)
	binary.BigEndian.PutUint32(oversized[96:], 128)
	check("shared grant set", 0, src, 0, oversized, deny, hold)
	check("repeated denial", 0, src, 0, grant, deny, deny)
	check("missing grant", 0, src, 0, nil, deny, hold)
	check("missing denial", 0, src, 0, grant, nil, hold)
	check("missing mirror", 0, src, 0, grant, deny, nil)
	withTTL := func(b []byte, ttl uint32) []byte {
		b = bytes.Clone(b)
		binary.BigEndian.PutUint32(b[len(b)-4:], ttl)
		return b
	}
	check("equal lifetime", 0, src, 119, grant, withTTL(deny, 119), withTTL(hold, 119))
	check("short denial", 0, src, 0, grant, withTTL(deny, 118), hold)
	check("short mirror", 0, src, 0, grant, deny, withTTL(hold, 118))
	check("expiring grant", 0, src, 0, withTTL(grant, 1), deny, hold)

	// Reassign the same slot while the old client's denials still exist.
	next := src
	next[3]++
	rebind := func(b []byte) []byte { return bytes.Replace(b, src[:], next[:], 1) }
	check("previous client", 0, src, 0, rebind(grant), deny, hold)
	check("previous grant", 0, next, 0, grant, rebind(deny), rebind(hold))
	check("previous denial", 0, next, 0, rebind(grant), deny, rebind(hold))
	check("previous mirror", 0, next, 0, rebind(grant), rebind(deny), hold)
	check("reassigned slot", 0, next, 119, rebind(grant), rebind(deny), rebind(hold))
}

func TestAliasSetDump(t *testing.T) {
	lease, origin, done := aliasDumpFixtures(t)
	for _, trial := range []struct {
		dump   aliasSetDump
		data   []byte
		ttl    uint32
		fields []int
	}{
		{aliasSetDump{setDump: setDump{seq: 9, port: 10}, first: [4]byte{192, 168, 10, 2}}, lease, 119,
			[]int{60, 83, 99, 123, 131, 135, 139, 143, 146, 151, 155}},
		{aliasSetDump{setDump: setDump{seq: 9, port: 10}, pair: true, first: [4]byte{192, 168, 10, 2}, second: [4]byte{11, 22, 44, 55}}, origin, 14399,
			[]int{68, 91, 107, 131, 139, 143, 147, 151, 159, 162, 171, 176, 184, 191}},
	} {
		d, data := trial.dump, trial.data
		query := append(setDumpWire(t, "2c000000 07060103 09000000 0a000000"), data[16:44]...)
		if !bytes.Equal(d.request(), query) || !d.receive(data) || d.done || !d.receive(done) ||
			!d.done || d.ttl != trial.ttl || d.receive(done) {
			t.Fatal("dump framing")
		}
		reject := func(parts ...[]byte) {
			t.Helper()
			d := trial.dump
			for _, b := range parts {
				if !d.receive(b) {
					return
				}
			}
			if d.done {
				t.Fatal("invalid dump accepted")
			}
		}
		reject(data)
		reject(done)
		reject(data, data, done)
		reject(data, append(bytes.Clone(done), done...))
		for i := range data {
			reject(data[:i], done)
		}
		for i := range done {
			bad := bytes.Clone(done)
			bad[i] ^= 0x10 // Includes NLM_F_DUMP_INTR and nonzero status.
			reject(data, bad)
		}
		for _, off := range append([]int{0, 4, 6, 8, 12, 16, 20, 24, 30, 32, 48}, trial.fields...) {
			bad := bytes.Clone(data)
			bad[off] ^= 1
			reject(bad, done)
		}
		for _, ttl := range []uint32{0, 1, trial.ttl + 2} {
			bad := bytes.Clone(data)
			binary.BigEndian.PutUint32(bad[len(bad)-4:], ttl)
			reject(bad, done)
		}
		// A live neighbor cannot grant access if the target has gone.
		absent := trial.dump
		absent.first[3]++
		calls := 0
		ttl := absent.timeout(func(cur *aliasSetDump) bool {
			calls++
			return cur.receive(data) && cur.receive(done)
		})
		if ttl != 0 || calls != 1 {
			t.Fatal("absent target retried or authorized")
		}
		if d.pair {
			mirror := trial.dump
			mirror.mirror = true
			if mirror.receive(data) || !bytes.Equal(mirror.request(), bytes.Replace(query, []byte("lab_orig"), []byte("lab_hold"), 1)) {
				t.Fatal("mirror identity")
			}
			mirror = trial.dump
			mirror.mirror = true
			if !mirror.receive(bytes.Replace(data, []byte("lab_orig"), []byte("lab_hold"), 1)) || !mirror.receive(done) || mirror.ttl != trial.ttl {
				t.Fatal("mirror state")
			}
			// A continuation omits the header. Require both records,
			// precisely one matching pair and no bytes after DONE.
			first := bytes.Clone(data)
			first[131] = 2
			last := append(bytes.Clone(data[:44]), data[140:]...)
			binary.LittleEndian.PutUint32(last, uint32(len(last)))
			reject(first, done)
			reject(first, last, done)
			for _, next := range []string{"complete", "short", "stale", "gone", "expired"} {
				calls := 0
				ttl := trial.dump.timeout(func(cur *aliasSetDump) bool {
					calls++
					if calls == 1 {
						return cur.receive(first) && cur.receive(done)
					}
					cur.seq++
					reply, tail := bytes.Clone(data), bytes.Clone(done)
					if next != "stale" {
						reply[8]++
						tail[8]++
					}
					binary.BigEndian.PutUint32(reply[len(reply)-4:], 13)
					switch next {
					case "short":
						reply[131] = 2
					case "gone":
						reply[159]++
					case "expired":
						reply[len(reply)-1] = 1
					}
					return cur.receive(reply) && cur.receive(tail)
				})
				if calls != 2 || next == "complete" && ttl != 13 || next != "complete" && ttl != 0 {
					t.Fatal("unconfirmed retry", next)
				}
			}
			first[159]++
			d = trial.dump
			if !d.receive(first) || d.done || d.ttl != 0 || !d.receive(append(last, done...)) ||
				!d.done || d.ttl != trial.ttl {
				t.Fatal("continuation")
			}
		}
	}
}
