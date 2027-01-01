package main

// Protocol 7 LIST only. The strict attribute order follows ip_set_dump_do
// and ip_set_hash_gen.h in the lab kernel. If the running kernel's layout
// differs, reject this snapshot and leave confirmation to the CLI reader.
import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	setList = 6<<8 | 7 // NFNL_SUBSYS_IPSET, IPSET_CMD_LIST
	setNest = 0x8000   // NLA_F_NESTED
	setNet  = 0x4000   // NLA_F_NET_BYTEORDER
)

type setDump struct {
	name, kind             string
	capacity, limit        uint32
	port, seq              uint32
	total, seen            uint32
	confirmed, done, short bool
}

type setVisitor func([4]byte, setAttrs) bool

// One named dump. No acknowledgement, multicast, mutation or unfiltered
// enumeration. nlmsghdr and nlattr are little-endian on Linux arm64.
func (d *setDump) request() []byte {
	name := d.name
	if len(name) == 0 || len(name) > 31 || strings.IndexByte(name, 0) >= 0 || d.seq == 0 || d.port == 0 {
		return nil
	}
	n := 4 + len(name) + 1
	q := make([]byte, 28+(n+3)&^3)
	le := binary.LittleEndian
	le.PutUint32(q, uint32(len(q)))
	le.PutUint16(q[4:], setList)
	le.PutUint16(q[6:], 0x301) // NLM_F_REQUEST | NLM_F_DUMP
	le.PutUint32(q[8:], d.seq)
	le.PutUint32(q[12:], d.port)
	copy(q[16:], []byte{2, 0, 0, 0, 5, 0, 1, 0, 7, 0, 0, 0}) // inet, protocol 7
	le.PutUint16(q[28:], uint16(n))
	le.PutUint16(q[30:], 2) // IPSET_ATTR_SETNAME
	copy(q[32:], name)
	return q
}

// Consume the exact sequence produced by the guest kernel. A missing,
// unknown, duplicate or incorrectly flagged field cannot be skipped.
type setAttrs []byte

func (a *setAttrs) take(kind uint16) setAttrs {
	b := *a
	if len(b) < 4 || binary.LittleEndian.Uint16(b[2:]) != kind {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(b))
	end := (n + 3) &^ 3
	if n < 4 || end > len(b) {
		return nil
	}
	*a = b[end:]
	return b[4:n]
}

// Only for required positive values.
func (a *setAttrs) number(kind uint16) uint32 {
	b := a.take(setNet | kind)
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (a *setAttrs) ipv4(kind uint16) ([4]byte, bool) {
	ip := a.take(setNest | kind)
	// nla_put_ipaddr4 nests a single IPSET_ATTR_IPADDR_IPV4.
	if len(ip) != 8 || !bytes.Equal(ip[:4], []byte{8, 0, 1, 0}) {
		return [4]byte{}, false
	}
	return [4]byte(ip[4:]), true
}

func (d *setDump) header(a *setAttrs) bool {
	if string(a.take(3)) != d.kind+"\x00" || !bytes.Equal(a.take(5), []byte{2}) ||
		len(a.take(4)) != 1 || len(a.take(setNet|11)) != 2 {
		return false
	}
	h := a.take(setNest | 7) // hash header
	if h.number(18) == 0 || h.number(19) != d.capacity {
		return false
	}
	// Optional bucket size and initial hash value. No netmask, bitmask,
	// counters, comments, skbinfo or forceadd in the supported profile.
	if size := h.take(21); size != nil && (len(size) != 1 || size[0] == 0 || len(h.take(setNet|17)) != 4) {
		return false
	}
	if len(h.take(setNet|25)) != 4 || len(h.take(setNet|26)) != 4 {
		return false
	}
	d.total = h.number(24) // IPSET_ATTR_ELEMENTS
	return d.total > 0 && d.total <= d.capacity && h.number(6) == d.limit && len(h) == 0
}

// In this profile the timeout is the last mandatory member attribute.
func (a setAttrs) timeout(limit uint32) uint32 {
	ttl := a.number(6)
	if ttl > limit || len(a) != 0 {
		return 0
	}
	return ttl
}

// ip_set_dump_do repeats protocol and set name on each continuation.
// The first message alone includes the type and hash header.
func (d *setDump) part(a setAttrs, visit setVisitor) bool {
	name := d.name
	if name == "" || !bytes.Equal(a.take(1), []byte{7}) || string(a.take(2)) != name+"\x00" {
		return false
	}
	if d.total == 0 && !d.header(&a) {
		return false
	}
	items := a.take(setNest | 8) // IPSET_ATTR_ADT
	if len(items) == 0 || len(a) != 0 {
		return false
	}
	for len(items) > 0 {
		fields := items.take(setNest | 7)
		ip, ok := fields.ipv4(1)
		if !ok || d.seen >= d.total || !visit(ip, fields) {
			return false
		}
		d.seen++
	}
	return true
}

func (d *setDump) receive(packet []byte, visit setVisitor) bool {
	if d.done || d.short || d.seq == 0 || d.port == 0 || len(packet) == 0 {
		return false
	}
	le := binary.LittleEndian
	for len(packet) > 0 {
		// Require exactly NLM_F_MULTI, rejecting interrupted dumps.
		if len(packet) < 20 || le.Uint16(packet[6:]) != 2 ||
			le.Uint32(packet[8:]) != d.seq || le.Uint32(packet[12:]) != d.port {
			return false
		}
		size := int(le.Uint32(packet))
		if size < 20 || size%4 != 0 || size > len(packet) {
			return false
		}
		code := le.Uint16(packet[4:])
		if code == 3 { // NLMSG_DONE, with zero dump status
			if size != 20 || size != len(packet) || le.Uint32(packet[16:]) != 0 || d.total == 0 || !d.confirmed {
				return false
			}
			d.short = d.seen < d.total
			d.done = d.seen == d.total
			return d.done
		}
		if code != setList || le.Uint32(packet[16:]) != 2 || !d.part(packet[20:size], visit) {
			return false
		}
		packet = packet[size:]
	}
	return true
}

// Only accept a complete, non-full IPv4 set of the exact configured
// shape. Reading a target once does not authorize an early exit.
type timedMembers struct {
	setDump
	needed map[netip.Addr]bool
	unique map[[4]byte]bool
	minTTL uint32
	found  int
}

func newTimedMembers(name string, needed map[netip.Addr]bool, minTTL int) *timedMembers {
	capacity, limit := setBudget(name)
	// ip_set_timeout_get rounds the final fraction of a second up to 1.
	if !validSet.MatchString(name) || len(needed) == 0 || len(needed) >= capacity || minTTL < 2 || minTTL > limit {
		return nil
	}
	for ip, want := range needed {
		if !want || !ip.Is4() || ip.IsUnspecified() {
			return nil
		}
	}
	return &timedMembers{
		setDump: setDump{name: name, kind: "hash:ip", capacity: uint32(capacity), limit: uint32(limit)},
		needed:  needed, minTTL: uint32(minTTL),
	}
}

func (d *timedMembers) member(ip [4]byte, attrs setAttrs) bool {
	ttl := attrs.timeout(d.limit)
	if ttl == 0 || d.total >= d.capacity || d.unique[ip] {
		return false
	}
	if d.unique == nil {
		d.unique = make(map[[4]byte]bool, d.total)
	}
	d.unique[ip] = true
	if d.needed[netip.AddrFrom4(ip)] {
		if ttl < d.minTTL {
			return false
		}
		d.found++
		d.confirmed = d.found == len(d.needed)
	}
	return true
}
