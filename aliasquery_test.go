package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
)

// The listener owns LAN admission. Only a nonempty name authorizes a
// lookup under this compiled policy. A nil reply with no name means drop.
func aliasQuestion(q []byte, src netip.Addr, p Policy) (string, Match, []byte) {
	plain, name, kind, opt := proofINQuestion(q)
	if plain == nil || !src.Is4() || !src.IsPrivate() {
		return "", Match{}, nil
	}
	source := src.String()
	for _, m := range p.Matches {
		if m.Source != "" && m.Source != source {
			continue
		}
		// An earlier address rule cannot be resolved from a name alone.
		// Never skip it, a device default or an applicable WAN exception.
		if m.Set == "" {
			break
		}
		if !proofMatchesName(m, name) {
			continue
		}
		pair := m.Via == "wgc1" && (m.Backup == "" || m.Backup == "wgc2") ||
			m.Via == "wgc2" && (m.Backup == "" || m.Backup == "wgc1")
		if !m.Enabled || m.Fallback != "block" || !pair {
			break
		}
		switch kind {
		case 1:
			return name, m, nil
		case 28, 64, 65: // AAAA, SVCB and HTTPS could disclose an origin.
			return "", Match{}, aliasReply(plain, opt, 0)
		}
		break
	}
	return "", Match{}, aliasReply(plain, opt, 5) // REFUSED
}

func aliasReply(plain []byte, opt bool, rcode byte, records ...[]byte) []byte {
	out := proofWireReply(plain, records...)
	out[2], out[3] = 0x81, 0x80|rcode // QR, RD, RA. No AA or AD.
	if opt {
		return proofOffer(out)
	}
	return out
}

// The only local fixture is an exact IN A question. Keep .lan out of
// the public name parser and compare the complete, uncompressed wire name.
func aliasLocalQuestion(q []byte) ([]byte, bool) {
	const question = "\x07printer\x03lan\x00\x00\x01\x00\x01"
	plain, opt := proofINEnvelope(q)
	if len(plain) != 12+len(question) || !bytes.EqualFold(plain[12:], []byte(question)) {
		return nil, false
	}
	return plain, opt
}

// Called only for an A admitted by aliasQuestion. The caller retains the
// original wire question for the client and validates the upstream reply.
func aliasUpstream(q []byte) []byte {
	plain, _, kind, _ := proofINQuestion(q)
	if kind != 1 {
		return nil
	}
	return bytes.Clone(plain)
}

// The lease owner supplies a confirmed 198.18.0.0/15 address and lifetime.
// Construct a fresh A so no part of the upstream response can be relayed.
func aliasAnswer(q []byte, ip [4]byte, ttl uint32) []byte {
	plain, _, kind, opt := proofINQuestion(q)
	if kind != 1 || ip[0] != 198 || ip[1]&0xfe != 18 || ttl == 0 || ttl > 3600 {
		return nil
	}
	return aliasReply(plain, opt, 0, proofWireRR(proofPointer(12), 1, ttl, ip[:]))
}

func aliasTestPolicy(t *testing.T, before ...Rule) Policy {
	t.Helper()
	p, err := compile(Config{
		Version: 1,
		Groups:  []Group{{ID: "group", Domains: []string{"a.test", "b.test"}}},
		Rules: append(before,
			Rule{ID: "global", Priority: 30, Enabled: true, Target: "x.a.test", Via: "wgc1", Fallback: "block"},
			Rule{ID: "first", Priority: 10, Enabled: true, Source: "192.168.10.2", Target: "@group", Via: "wgc1", Backup: "wgc2", Fallback: "block"},
			Rule{ID: "second", Priority: 20, Enabled: true, Source: "192.168.10.3", Target: "@group", Via: "wgc2", Backup: "wgc1", Fallback: "block"}),
	})
	if err != nil {
		t.Fatal("fixture policy")
	}
	return p
}

func TestAliasQuestionPolicy(t *testing.T) {
	first := netip.MustParseAddr("192.168.10.2")
	second := netip.MustParseAddr("192.168.10.3")
	third := netip.MustParseAddr("192.168.10.4")
	p := aliasTestPolicy(t)
	q := proofWireQuery([]byte("\x01X\x01a\x04Test\x00"))
	for i, src := range []netip.Addr{first, second, third} {
		name, m, reply := aliasQuestion(q, src, p)
		if name != "x.a.test" || !reflect.DeepEqual(m, p.Matches[i]) || reply != nil {
			t.Fatal("priority, source or backup lost")
		}
	}
	refused := func(query []byte, src netip.Addr, policy Policy) {
		t.Helper()
		expected := bytes.Clone(query)
		expected[2], expected[3] = 0x81, 0x85
		name, m, reply := aliasQuestion(query, src, policy)
		if name != "" || !reflect.DeepEqual(m, Match{}) || !bytes.Equal(reply, expected) {
			t.Fatal("expected local refusal")
		}
	}
	refused(proofWireQuery([]byte("\x01b\x04test\x00")), third, p)
	refused(proofWireQuery([]byte("\x02ba\x04test\x00")), first, p)
	refused(q, first, Policy{})
	for _, earlier := range []Rule{
		{Target: "a.test", Via: "wan", Fallback: "wan"},
		{Target: "x.a.test", Via: "wgc1", Fallback: "wan"},
		{Target: "a.test", Via: "wgc3", Fallback: "block"},
		{Target: "a.test", Via: "wgc1", Backup: "wgc3", Fallback: "block"},
		{Target: "11.22.44.55", Via: "wgc2", Fallback: "block"},
		{Target: "*", Via: "wgc1", Fallback: "block"},
	} {
		earlier.ID, earlier.Priority, earlier.Enabled, earlier.Source = "before", 1, true, first.String()
		p := aliasTestPolicy(t, earlier)
		refused(q, first, p)
		if _, m, _ := aliasQuestion(q, second, p); m.ID != "second" {
			t.Fatal("unrelated device exception")
		}
		earlier.Enabled = false
		if _, m, _ := aliasQuestion(q, first, aliasTestPolicy(t, earlier)); m.ID != "first" {
			t.Fatal("disabled exception")
		}
	}
	for _, src := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Loopback(),
		netip.MustParseAddr("::ffff:192.168.10.2"), netip.MustParseAddr("192.0.2.1")} {
		name, m, reply := aliasQuestion(q, src, p)
		if name != "" || !reflect.DeepEqual(m, Match{}) || reply != nil {
			t.Fatal("invalid source admitted")
		}
	}
}

func TestAliasQuestionWire(t *testing.T) {
	src := netip.MustParseAddr("192.168.10.2")
	p := aliasTestPolicy(t)
	ip := [4]byte{198, 18, 2, 1}
	ordinary := proofWireQuery([]byte("\x01b\x04test\x00"))
	up := aliasUpstream(ordinary)
	if !bytes.Equal(up, ordinary) {
		t.Fatal("ordinary A changed")
	}
	up[0]++
	if ordinary[0] == up[0] || aliasAnswer(ordinary, [4]byte{198, 19, 2, 1}, 3600) == nil {
		t.Fatal("upstream ID shared or valid boundary rejected")
	}
	for _, kind := range []uint16{1, 28, 64, 65, 16, 255, 257} {
		plain := proofWireQuery([]byte("\x01B\x04tEst\x00"))
		binary.BigEndian.PutUint16(plain[len(plain)-4:], kind)
		for _, size := range []uint16{0, 512, 1232, 4096} {
			q := bytes.Clone(plain)
			q[3] = 0x20
			if size != 0 {
				q = proofOffer(q)
				binary.BigEndian.PutUint16(q[len(plain)+3:], size)
			}
			saved := bytes.Clone(q)
			legacy, _, _ := proofQuery(q)
			if (legacy != nil) != (kind == 1 && (size == 0 || size == 1232)) {
				t.Fatal("changed original relay contract")
			}
			name, m, reply := aliasQuestion(q, src, p)
			upstream, answer := aliasUpstream(q), aliasAnswer(q, ip, 119)
			expected := bytes.Clone(plain)
			expected[2], expected[3] = 0x81, 0x80
			if kind == 1 {
				if name != "b.test" || m.ID != "first" || reply != nil || !bytes.Equal(upstream, plain) {
					t.Fatal("A admission or upstream normalization")
				}
				expected[7] = 1
				expected = append(expected, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 119, 0, 4, 198, 18, 2, 1)
				reply = answer
			} else {
				if name != "" || !reflect.DeepEqual(m, Match{}) || upstream != nil || answer != nil {
					t.Fatal("non-A lookup or grant")
				}
				if kind != 28 && kind != 64 && kind != 65 {
					expected[3] = 0x85
				}
			}
			if size != 0 {
				expected[11] = 1
				expected = append(expected, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
			}
			if !bytes.Equal(reply, expected) || !bytes.Equal(q, saved) {
				t.Fatal("response framing, AD, OPT or query mutation")
			}
		}
	}
}

func TestAliasQuestionReject(t *testing.T) {
	p := aliasTestPolicy(t)
	src := netip.MustParseAddr("192.168.10.2")
	q := proofWireQuery([]byte("\x01a\x04test\x00"))
	ip := [4]byte{198, 18, 2, 1}
	reject := func(query []byte) {
		t.Helper()
		name, m, reply := aliasQuestion(query, src, p)
		if name != "" || !reflect.DeepEqual(m, Match{}) || reply != nil ||
			aliasUpstream(query) != nil || aliasAnswer(query, ip, 1) != nil {
			t.Fatal("malformed question or unsupported extension accepted")
		}
	}
	offered := proofOffer(q)
	for i := range offered {
		reject(offered[:i])
	}
	for _, change := range [][2]int{
		{2, 0x81}, {3, 0x10}, {3, 0x30}, {5, 2}, {7, 1}, {9, 1}, {11, 2}, {12, 0xc0}, {13, '.'},
		{len(q) - 1, 3}, {len(q) + 2, 40}, {len(q) + 6, 1}, {len(q) + 7, 0x80}, {len(q) + 8, 1},
	} {
		bad := bytes.Clone(offered)
		bad[change[0]] = byte(change[1])
		reject(bad)
	}
	extension := append(bytes.Clone(offered), 0, 12, 0, 0)
	extension[len(offered)-1] = 4
	reject(extension)
	reject(append(bytes.Clone(offered), proofOPT...))
	reject(proofWireQuery([]byte("\x01a\x03lan\x00")))
	if aliasAnswer(q, [4]byte{11, 22, 44, 55}, 1) != nil ||
		aliasAnswer(q, ip, 0) != nil || aliasAnswer(q, ip, 3601) != nil {
		t.Fatal("origin address or invalid TTL returned")
	}
}

func TestAliasLocalQuestion(t *testing.T) {
	plain := proofWireQuery([]byte("\x07Printer\x03LAN\x00"))
	for _, wire := range [][]byte{bytes.Clone(plain), proofOffer(plain)} {
		wire[3] = 0x20
		saved := bytes.Clone(wire)
		q, opt := aliasLocalQuestion(wire)
		if !bytes.Equal(q, plain) || opt != (len(wire) > len(plain)) ||
			!bytes.Equal(wire, saved) || aliasUpstream(wire) != nil {
			t.Fatal("local query normalization or public lookup")
		}
	}
	reject := func(query []byte) {
		t.Helper()
		if q, opt := aliasLocalQuestion(query); q != nil || opt {
			t.Fatal("unexpected local question accepted")
		}
	}
	for _, name := range []string{"\x01x\x07printer\x03lan\x00", "\x07printer\x03lan\x04test\x00",
		"\x07scanner\x03lan\x00", "\x0bprinter.lan\x00", "\x07printer\xc0\x0c"} {
		reject(proofWireQuery([]byte(name)))
	}
	offered := proofOffer(plain)
	for i := range offered {
		reject(offered[:i])
	}
	for _, change := range [][2]int{{3, 0x10}, {5, 2}, {len(plain) - 3, 28}, {len(plain) - 1, 3}, {len(plain) + 7, 0x80}} {
		bad := bytes.Clone(offered)
		bad[change[0]] = byte(change[1])
		reject(bad)
	}
}
