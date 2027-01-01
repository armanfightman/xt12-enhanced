package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

const proofMaxPacket = 4096

type proofRecord struct {
	ip  netip.Addr
	ttl uint32
}

// Only previously parsed label boundaries are valid compression targets.
// Each jump must precede the current name or suffix, even for nested pointers.
type proofLabels [proofMaxPacket]bool

// The relay terminates one empty EDNS0 offer. It does not negotiate DNSSEC,
// forward options, enlarge the upstream limit or accept additional questions.
var proofOPT = []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0}

func proofOffer(b []byte) []byte {
	out := append(bytes.Clone(b), proofOPT...)
	out[11] = 1
	return out
}

// Strip at most one empty EDNS0 offer. Only the advertised UDP size may
// vary. The caller must still check the entire QNAME and QTYPE.
func proofINEnvelope(q []byte) ([]byte, bool) {
	if len(q) < 17 || len(q) > 12+255+4+len(proofOPT) ||
		q[2] != 1 || q[3]&^byte(0x20) != 0 || !bytes.Equal(q[4:11], []byte{0, 1, 0, 0, 0, 0, 0}) || q[11] > 1 {
		return nil, false
	}
	opt := q[11] == 1
	if opt {
		end := len(q) - len(proofOPT)
		if end < 17 || !bytes.Equal(q[end:end+3], proofOPT[:3]) || !bytes.Equal(q[end+5:], proofOPT[5:]) {
			return nil, false
		}
		q = q[:end]
	}
	if len(q) > 12+255+4 || binary.BigEndian.Uint16(q[len(q)-2:]) != 1 {
		return nil, false
	}
	// RFC 6840 §5.7: AD in a query signals interest in validation.
	// This parser does no DNSSEC validation. Its upstream question and
	// replies must never assert AD. Keep the original datagram intact.
	if opt || q[3] != 0 {
		q = bytes.Clone(q)
		q[3], q[11] = 0, 0
	}
	return q, opt
}

func proofINQuestion(q []byte) ([]byte, string, uint16, bool) {
	q, opt := proofINEnvelope(q)
	if q == nil {
		return nil, "", 0, false
	}
	var labels proofLabels
	name, off, ok := labels.read(q, 12)
	if !ok || off+4 != len(q) {
		return nil, "", 0, false
	}
	return q, name, binary.BigEndian.Uint16(q[off:]), opt
}

// Expand to length-prefixed labels without the final root byte. SOA names
// are DNS names, not necessarily public hostnames (e.g. a mailbox label
// may contain a literal dot). Check the same bounds and pointers for both.
func (seen *proofLabels) expand(pkt []byte, start int, buf *[254]byte) ([]byte, int, bool) {
	if start < 0 || len(pkt) > len(seen) {
		return nil, 0, false
	}
	name := buf[:0]
	next := 0
	for pos := start; pos < len(pkt); {
		seen[pos] = true
		n := int(pkt[pos])
		pos++
		switch {
		case n == 0:
			if next == 0 {
				next = pos
			}
			return name, next, true
		case n >= 0xc0:
			if pos == len(pkt) {
				return nil, 0, false
			}
			target := (n&0x3f)<<8 | int(pkt[pos])
			if target >= start || !seen[target] {
				return nil, 0, false
			}
			if next == 0 {
				next = pos + 1
			}
			start, pos = target, target
		default:
			if n > 63 || pos+n > len(pkt) || len(name)+n+1 > len(buf) {
				return nil, 0, false
			}
			name = append(name, pkt[pos-1:pos+n]...)
			pos += n
		}
	}
	return nil, 0, false
}

func (seen *proofLabels) read(pkt []byte, start int) (string, int, bool) {
	var buf [254]byte
	name, next, ok := seen.expand(pkt, start, &buf)
	if !ok || len(name) == 0 {
		return "", 0, false
	}
	for i := 0; i < len(name); {
		end := i + 1 + int(name[i])
		if bytes.IndexByte(name[i+1:end], '.') >= 0 {
			return "", 0, false
		}
		name[i] = '.'
		i = end
	}
	s, err := domain(string(name[1:]))
	return s, next, err == nil
}

// One SOA IN for the question's zone. Compare whole labels, including
// single-label TLDs and the root. Consume both names and all five integers.
func (seen *proofLabels) soa(q, a []byte) bool {
	var buf [254]byte
	zone, off, ok := seen.expand(a, len(q), &buf)
	if !ok || off+10 > len(a) || !bytes.Equal(a[off:off+4], []byte{0, 6, 0, 1}) ||
		int(binary.BigEndian.Uint16(a[off+8:])) != len(a)-off-10 {
		return false
	}
	name := q[12 : len(q)-5] // Already validated, uncompressed IN A.
	for len(name) > len(zone) {
		name = name[1+int(name[0]):]
	}
	if len(name) != len(zone) || !bytes.EqualFold(name, zone) {
		return false
	}
	off += 10
	end := len(a) - 20
	for range 2 {
		_, off, ok = seen.expand(a[:end], off, &buf)
		if !ok {
			return false
		}
	}
	return off == end
}

// Validate every byte before exposing addresses. A positive reply has one
// complete CNAME path and one terminal RRset. Empty NOERROR and NXDOMAIN
// may carry a single SOA in Authority. No other sections are accepted.
func wireRecords(q, a []byte, maxTTL uint32) ([]proofRecord, []string, bool) {
	if len(q) < 17 || len(q) > 12+255+4 || len(a) < len(q) || len(a) > proofMaxPacket ||
		!bytes.Equal(q[2:12], []byte{1, 0, 0, 1, 0, 0, 0, 0, 0, 0}) ||
		!bytes.Equal(q[:2], a[:2]) || a[2]&0xfb != 0x81 || a[3]&0x70 != 0 ||
		!bytes.Equal(q[4:6], a[4:6]) || a[8] != 0 || a[9] > 1 || a[10] != 0 || a[11] != 0 ||
		!bytes.Equal(q[12:], a[12:len(q)]) {
		return nil, nil, false
	}
	var labels proofLabels
	current, pos, ok := labels.read(q, 12)
	count := int(binary.BigEndian.Uint16(a[6:]))
	if !ok || !bytes.Equal(q[pos:], []byte{0, 1, 0, 1}) || count > 12 {
		return nil, nil, false
	}
	code := a[3] & 15
	if count == 0 {
		empty := a[9] == 0 && len(a) == len(q)
		return nil, nil, (code == 0 || code == 3) && (empty || a[9] == 1 && labels.soa(q, a))
	}
	if code != 0 || a[9] != 0 {
		return nil, nil, false
	}
	pos = len(q)
	aliases := make(map[string]string)
	limit := maxTTL
	var terminal string
	var records []proofRecord
	for range count {
		owner, off, ok := labels.read(a, pos)
		if !ok || off+10 > len(a) {
			return nil, nil, false
		}
		rr := a[off:]
		ttl := binary.BigEndian.Uint32(rr[4:])
		size := int(binary.BigEndian.Uint16(rr[8:]))
		pos = off + 10 + size
		if binary.BigEndian.Uint16(rr[2:]) != 1 || ttl == 0 || ttl > maxTTL || pos > len(a) {
			return nil, nil, false
		}
		switch binary.BigEndian.Uint16(rr) {
		case 1:
			if size != 4 || len(records) >= 8 || terminal != "" && terminal != owner {
				return nil, nil, false
			}
			ip := netip.AddrFrom4([4]byte(rr[10:]))
			if _, err := destination(ip.String()); err != nil {
				return nil, nil, false
			}
			for _, r := range records {
				if r.ip == ip {
					return nil, nil, false
				}
			}
			terminal = owner
			records = append(records, proofRecord{ip, ttl})
		case 5:
			target, end, ok := labels.read(a[:pos], off+10)
			if !ok || end != pos || len(aliases) >= 4 || aliases[owner] != "" {
				return nil, nil, false
			}
			aliases[owner] = target
			limit = min(limit, ttl)
		default:
			return nil, nil, false
		}
	}
	if pos != len(a) || len(records) == 0 {
		return nil, nil, false
	}
	// Consume every edge exactly once, independent of wire order. A cycle,
	// orphan or alias on the terminal name leaves a missing or unused edge.
	path := []string{current}
	for current != terminal {
		next, ok := aliases[current]
		if !ok {
			return nil, nil, false
		}
		delete(aliases, current)
		current = next
		path = append(path, current)
	}
	if len(aliases) != 0 {
		return nil, nil, false
	}
	for i := range records {
		records[i].ttl = min(records[i].ttl, limit)
	}
	return records, path, true
}

// Return a fresh reply to the original plain question. Reusing the
// upstream chain could let another query use a cached alias without going
// through admission. Only the terminal A records are published, all under
// QNAME with the shortest lifetime. Negative replies carry no cache data.
func gateAnswer(q, a []byte) ([]byte, []proofRecord, bool) {
	records, _, ok := wireRecords(q, a, 1<<31-1)
	if !ok {
		return nil, nil, false
	}
	out := make([]byte, len(q), len(q)+16*len(records))
	copy(out, q)
	out[2], out[3], out[7] = 0x81, 0x80|a[3]&15, byte(len(records))
	ttl := uint32(300)
	for _, rr := range records {
		ttl = min(ttl, rr.ttl)
	}
	for i, rr := range records {
		records[i].ttl = ttl
		out = append(out, 0xc0, 12, 0, 1, 0, 1)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = append(out, 0, 4)
		out = append(out, rr.ip.AsSlice()...)
	}
	return out, records, true
}
