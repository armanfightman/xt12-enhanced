package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func proofRead(c io.Reader, tcp bool, q []byte) []byte {
	if tcp {
		var prefix [2]byte
		if _, e := io.ReadFull(c, prefix[:]); e != nil {
			return nil
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n < 12 || n > proofMaxPacket+len(proofOPT) {
			return nil
		}
		// Only the client can receive an extra OPT beyond the parser limit.
		// The relay always sends an ordinary question to the upstream.
		if n > proofMaxPacket {
			if _, _, opt := proofQuery(q); !opt {
				return nil
			}
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(c, b); e != nil {
			return nil
		}
		if n > proofMaxPacket && (binary.BigEndian.Uint16(b[10:]) != 1 || !bytes.HasSuffix(b, proofOPT)) {
			return nil
		}
		return b
	}
	limit := 512
	if _, _, opt := proofQuery(q); opt {
		limit = int(binary.BigEndian.Uint16(proofOPT[3:]))
	}
	b := make([]byte, limit+1)
	n, e := c.Read(b)
	if e != nil || n > limit {
		return nil
	}
	return b[:n]
}

func proofQuery(q []byte) ([]byte, string, bool) {
	plain, name, kind, opt := proofINQuestion(q)
	// Preserve the original relay's single IN A and fixed-size offer.
	if kind != 1 || opt && !bytes.HasSuffix(q, proofOPT) {
		return nil, "", false
	}
	return plain, name, opt
}

// Only an empty, untruncated NXDOMAIN or NODATA is passed through. SOA and
// other sections need independent parsing before they could be forwarded.
func proofNegative(q, a []byte) bool {
	return len(q) >= 17 && len(a) == len(q) && bytes.Equal(q[:2], a[:2]) &&
		a[2]&0xfb == 0x81 && (a[3]&0x7f == 0 || a[3]&0x7f == 3) && bytes.Equal(q[4:], a[4:])
}

// A mixed batch is refused together. Only valid answers prepared against
// a different revision count as stale. An empty revision means no answer.
func proofStale(current string, observed []string) int {
	count := 0
	for _, rev := range observed {
		if rev != "" && rev != current {
			count++
		}
	}
	return count
}

// Age every TTL on a previously validated positive response, including
// intermediate CNAMEs. Never refresh client cache time spent on admission.
func proofAge(q, a []byte, seconds, bound uint32) bool {
	var labels proofLabels
	if _, _, ok := labels.read(q, 12); !ok {
		return false
	}
	for pos := len(q); pos < len(a); {
		_, off, ok := labels.read(a, pos)
		if !ok || off+10 > len(a) {
			return false
		}
		ttl := min(bound, binary.BigEndian.Uint32(a[off+4:]))
		if ttl <= seconds {
			return false
		}
		binary.BigEndian.PutUint32(a[off+4:], ttl-seconds)
		pos = off + 10 + int(binary.BigEndian.Uint16(a[off+8:]))
		if binary.BigEndian.Uint16(a[off:]) == 5 {
			if _, end, ok := labels.read(a, off+10); !ok || end != pos {
				return false
			}
		}
	}
	return true
}

// A set may be shared by multiple selectors. Preserve all active ancestors
// and the shortest effective TTL for each address within the current batch.
type proofPlan map[string]map[netip.Addr]uint32

func (plan proofPlan) add(m Match, records []proofRecord) {
	for _, set := range []string{m.history(), m.Set} {
		if plan[set] == nil {
			plan[set] = map[netip.Addr]uint32{}
		}
		for _, rr := range records {
			if old := plan[set][rr.ip]; old == 0 || rr.ttl < old {
				plan[set][rr.ip] = rr.ttl
			}
		}
	}
}

func proofMatchesName(m Match, name string) bool {
	return slices.ContainsFunc(m.Domains, func(s string) bool { return under(name, s) })
}

// As on the router, source is a packet condition. Every DNS client must
// populate the shared selector and *all* applicable source histories.
func (plan proofPlan) selectName(p Policy, name string, records []proofRecord) bool {
	for _, m := range p.Matches {
		if m.history() == "" || m.Set == "" || m.Backup != "" {
			return false
		}
		if proofMatchesName(m, name) {
			plan.add(m, records)
		}
	}
	return true
}

// Bound every CNAME and A in a reply by the shortest effective lifetime of
// any address on the path, including a shorter sibling in a shared selector.
func (plan proofPlan) bound(p Policy, name string, records []proofRecord) uint32 {
	bound := uint32(3600)
	for _, rr := range records {
		bound = min(bound, rr.ttl)
	}
	for _, m := range p.Matches {
		if proofMatchesName(m, name) {
			for _, rr := range records {
				bound = min(bound, plan[m.Set][rr.ip])
			}
		}
	}
	return bound
}

// Never shorten a live classification of the same IP in the same selector.
// The list reader validates timeouts against the actual per-set budget.
func (plan proofPlan) update(n Network, state Inventory, history bool) (string, string) {
	var batch strings.Builder
	for set, records := range plan {
		if strings.HasPrefix(set, "x12h_") != history {
			continue
		}
		limit, _ := setBudget(set)
		if state.counts[set]+len(records) > limit {
			if history {
				return "", "history_full"
			}
			return "", "primary_full"
		}
		live := map[netip.Addr]int{}
		if !history && state.counts[set] > 0 && n.mergeDenials(set, live) != nil {
			return "", "unconfirmed"
		}
		for ip, ttl := range records {
			if !history && live[ip] >= int(ttl) {
				continue
			}
			fmt.Fprintf(&batch, "add %s %s", set, ip)
			if !history {
				fmt.Fprintf(&batch, " timeout %d", ttl)
			}
			batch.WriteByte('\n')
		}
	}
	return batch.String(), ""
}

// One bounded read for a group instead of spawning a process per address.
// Missing, expired or malformed members are failures, including on recheck.
func proofMembers(n Network, set string, records map[netip.Addr]uint32, size int) bool {
	if len(records) > 1 && size <= maxAddresses {
		live := map[netip.Addr]int{}
		if n.mergeDenials(set, live) != nil {
			return false
		}
		for ip := range records {
			if live[ip] == 0 {
				return false
			}
		}
		return true
	}
	for ip := range records {
		if _, e := n.run("ipset test "+set+" "+ip.String(), ""); e != nil {
			return false
		}
	}
	return true
}

// Preserve the original positive-only lab limits and exact path checks.
func proofRecords(q, a []byte, expectedPath ...string) ([]proofRecord, bool) {
	records, path, ok := wireRecords(q, a, 3600)
	if !ok || len(records) == 0 || expectedPath != nil && !slices.Equal(path, expectedPath) {
		return nil, false
	}
	return records, true
}

func proofWireQuery(name []byte) []byte {
	q := append([]byte{0x75, 0x94, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, name...)
	return append(q, 0, 1, 0, 1)
}

func proofWireReply(q []byte, answers ...[]byte) []byte {
	a := bytes.Clone(q)
	a[2], a[3] = 0x85, 0x80
	binary.BigEndian.PutUint16(a[6:], uint16(len(answers)))
	for _, rr := range answers {
		a = append(a, rr...)
	}
	return a
}

func proofWireRR(owner []byte, kind uint16, ttl uint32, data []byte) []byte {
	rr := binary.BigEndian.AppendUint16(bytes.Clone(owner), kind)
	rr = binary.BigEndian.AppendUint16(rr, 1)
	rr = binary.BigEndian.AppendUint32(rr, ttl)
	rr = binary.BigEndian.AppendUint16(rr, uint16(len(data)))
	return append(rr, data...)
}

func proofPointer(off int) []byte {
	return binary.BigEndian.AppendUint16(nil, 0xc000|uint16(off))
}

func TestProofRequestFlags(t *testing.T) {
	ordinary := proofWireQuery([]byte("\x01A\x04test\x00"))
	for _, opt := range []bool{false, true} {
		query := bytes.Clone(ordinary)
		if opt {
			query = proofOffer(query)
		}
		for flags := range 1 << 16 {
			binary.BigEndian.PutUint16(query[2:], uint16(flags))
			plain, name, offered := proofQuery(query)
			if flags != 0x0100 && flags != 0x0120 {
				if plain != nil {
					t.Fatalf("unexpected query flags %04x", flags)
				}
				continue
			}
			if !bytes.Equal(plain, ordinary) || offered != opt || name != "a.test" ||
				binary.BigEndian.Uint16(query[2:]) != uint16(flags) || (query[11] == 1) != opt {
				t.Fatalf("query mutation or AD propagation for %04x", flags)
			}
			answer := proofWireReply(plain)
			answer[3] |= 0x20
			if proofNegative(plain, answer) {
				t.Fatal("unverified AD on negative reply")
			}
		}
	}
}

func TestProofRelay(t *testing.T) {
	q := proofWireQuery([]byte("\x01A\x04test\x00"))
	offered := proofOffer(q)
	for _, wire := range [][]byte{q, offered} {
		plain, name, opt := proofQuery(wire)
		if !bytes.Equal(plain, q) || name != "a.test" || opt != (len(wire) > len(q)) {
			t.Fatal("query normalization")
		}
	}
	withOPT := proofOffer(make([]byte, 512))
	if len(withOPT) != 523 || !bytes.Equal(proofRead(bytes.NewReader(withOPT), false, offered), withOPT) ||
		proofRead(bytes.NewReader(withOPT), false, q) != nil ||
		len(proofRead(bytes.NewReader(withOPT[:512]), false, q)) != 512 ||
		len(proofRead(bytes.NewReader(make([]byte, 1232)), false, offered)) != 1232 ||
		proofRead(bytes.NewReader(make([]byte, 1233)), false, offered) != nil {
		t.Fatal("client and upstream UDP limits")
	}
	for i := range offered {
		bad := bytes.Clone(offered)
		if i >= 2 && i < 12 || i >= len(q)-4 {
			bad[i] ^= 1
			if b, _, _ := proofQuery(bad); b != nil {
				t.Fatal("unexpected header, type, class or OPT")
			}
		}
		if b, _, _ := proofQuery(offered[:i]); b != nil {
			t.Fatal("incomplete question")
		}
	}
	empty := proofWireReply(q)
	for _, code := range []byte{0, 3} {
		empty[3] = 128 + code
		if !proofNegative(q, empty) || proofNegative(q, append(empty, 0)) {
			t.Fatal("negative response framing")
		}
		for i := range empty {
			bad := bytes.Clone(empty)
			bad[i] ^= 1
			if proofNegative(q, bad) {
				t.Fatal("wrong negative response")
			}
		}
	}
	alias := proofWireRR(proofPointer(12), 5, 5, []byte("\x01b\xc0\x0e"))
	addr := proofWireRR(proofPointer(len(q)+12), 1, 7, []byte{11, 22, 44, 1})
	a := proofWireReply(q, alias, addr)
	if !proofAge(q, a, 2, 3600) {
		t.Fatal("age CNAME")
	}
	rr, ok := proofRecords(q, a)
	if !ok || rr[0].ttl != 3 || binary.BigEndian.Uint32(a[len(a)-10:]) != 5 || proofAge(q, a, 3, 3600) {
		t.Fatal("aged TTL or expiry")
	}
}

func TestProofStale(t *testing.T) {
	observed := []string{"old", "", "old", "new", ""}
	if proofStale("new", observed) != 2 || proofStale("old", observed) != 1 ||
		proofStale("other", observed) != 3 || proofStale("new", []string{"", "new"}) != 0 ||
		proofStale("new", []string{"old", "old", "old", "old"}) != 4 {
		t.Fatal("stale count included missing or current answers")
	}
}

func TestProofSharedTTL(t *testing.T) {
	p, err := compile(Config{Version: 1, Rules: []Rule{
		{ID: "first", Target: "a.test", Source: "192.168.10.2", Via: "wgc1", Fallback: "block", Priority: 1, Enabled: true},
		{ID: "second", Target: "a.test", Source: "192.168.10.3", Via: "wgc2", Fallback: "block", Priority: 2, Enabled: true},
		{ID: "child", Target: "b.a.test", Source: "192.168.10.2", Via: "wgc1", Fallback: "block", Priority: 3, Enabled: true},
	}})
	if err != nil {
		t.Fatal("fixture policy")
	}
	first, second, child := p.Matches[0], p.Matches[1], p.Matches[2]
	ip := netip.MustParseAddr("11.22.44.1")
	short, long := []proofRecord{{ip, 4}}, []proofRecord{{ip, 120}}
	for _, reverse := range []bool{false, true} {
		plan := proofPlan{}
		if !plan.selectName(p, "ba.test", short) || len(plan) != 0 {
			t.Fatal("suffix boundary")
		}
		if reverse {
			plan.selectName(p, "b.a.test", long)
		}
		if !plan.selectName(p, "a.test", short) {
			t.Fatal("parent")
		}
		if !reverse {
			plan.selectName(p, "b.a.test", long)
		}
		if len(plan) != 4 || first.Set != second.Set || first.history() == second.history() ||
			plan[first.Set][ip] != 4 || plan[child.Set][ip] != 120 ||
			plan[first.history()][ip] != 4 || plan[second.history()][ip] != 4 {
			t.Fatal("joint selector or independent source histories")
		}
		bound := plan.bound(p, "b.a.test", long)
		q := proofWireQuery([]byte("\x01b\x01a\x04test\x00"))
		alias := proofWireRR(proofPointer(12), 5, 120, []byte("\x01c\xc0\x0e"))
		addr := proofWireRR(proofPointer(len(q)+12), 1, 120, ip.AsSlice())
		a := proofWireReply(q, alias, addr)
		if bound != 4 || !proofAge(q, a, 1, bound) || binary.BigEndian.Uint32(a[len(a)-10:]) != 3 ||
			binary.BigEndian.Uint32(a[len(q)+6:]) != 3 || proofAge(q, proofWireReply(q, alias, addr), 4, bound) {
			t.Fatal("mixed TTLs exceeded the lifetime of a shared selector")
		}
	}
	p.Matches[0].Fallback = "wan"
	if (proofPlan{}).selectName(p, "a.test", short) {
		t.Fatal("unsupported policy")
	}
}

func TestProofPreserveLiveTTL(t *testing.T) {
	const set = "x12e_0123456789abcdef"
	ip := netip.MustParseAddr("11.22.44.1")
	other := netip.MustParseAddr("11.22.44.2")
	state := Inventory{counts: map[string]int{set: 1}}
	plan := proofPlan{set: {ip: 4}}
	list := "Members:\n11.22.44.1 timeout 119"
	calls := 0
	n := Network{run: func(line, input string) (string, error) {
		calls++
		if line != "ipset list "+set || input != "" {
			t.Fatal("unexpected read")
		}
		return list, nil
	}}
	for _, ttl := range []uint32{4, 119, 120} {
		plan[set][ip] = ttl
		batch, reason := plan.update(n, state, false)
		if reason != "" || ttl <= 119 && batch != "" || ttl == 120 && batch != "add "+set+" 11.22.44.1 timeout 120\n" {
			t.Fatal("sequential reply shortened a previous lease or failed to extend it")
		}
	}
	plan[set][other] = 4
	calls = 0
	if proofMembers(n, set, plan[set], 2) || calls != 1 {
		t.Fatal("missing member accepted")
	}
	list += "\n11.22.44.2 timeout 3"
	if !proofMembers(n, set, plan[set], 2) || calls != 2 {
		t.Fatal("whole list confirmation")
	}
	list = "Members:\n11.22.44.1 timeout 119\n11.22.44.2 timeout 0"
	if proofMembers(n, set, plan[set], 2) {
		t.Fatal("expired member")
	}
	list = "Members:\n11.22.44.1 timeout 3601"
	if batch, reason := plan.update(n, state, false); batch != "" || reason != "unconfirmed" {
		t.Fatal("malformed previous snapshot accepted")
	}
}

func TestProofRecords(t *testing.T) {
	q := proofWireQuery([]byte("\x01a\x04test\x00"))
	first := proofWireRR(proofPointer(12), 5, 37, []byte("\x01b\xc0\x0e"))
	second := proofWireRR(proofPointer(len(q)+12), 5, 58, []byte("\x01c\xc0\x0e"))
	end := len(q) + len(first) + len(second)
	one := proofWireRR(proofPointer(end-4), 1, 120, []byte{11, 22, 44, 1})
	two := proofWireRR(proofPointer(end), 1, 11, []byte{11, 22, 44, 2})
	a := proofWireReply(q, first, second, one, two)
	want := []proofRecord{{netip.MustParseAddr("11.22.44.1"), 37}, {netip.MustParseAddr("11.22.44.2"), 11}}
	if got, ok := proofRecords(q, a); !ok || !slices.Equal(got, want) {
		t.Fatal("compressed chain or effective TTL")
	}
	if _, ok := proofRecords(q, a, "a.test", "b.test", "c.test"); !ok {
		t.Fatal("wrong path")
	}
	if _, ok := proofRecords(q, a, "a.test", "c.test"); ok {
		t.Fatal("skipped alias")
	}
	for i := range a {
		if got, ok := proofRecords(q, a[:i]); ok || got != nil {
			t.Fatal("truncated packet gave partial results")
		}
	}
	// The first address can precede the alias on the wire.
	one = proofWireRR([]byte("\x01B\x04TEST\x00"), 1, 120, []byte{11, 22, 44, 1})
	a = proofWireReply(q, one, first)
	a[2], a[3] = 0x81, 0
	if got, ok := proofRecords(q, a); !ok || !slices.Equal(got, want[:1]) {
		t.Fatal("case or wire order changed the path")
	}
}

func TestProofBounds(t *testing.T) {
	// Exercise all four aliases, eight addresses, a maximum-length name and
	// the exact packet limit together, without relying on trailing padding.
	longName := func(ch byte, size int) []byte {
		var name []byte
		for _, n := range []int{63, 63, 63, size - 194} {
			name = append(name, byte(n))
			name = append(name, bytes.Repeat([]byte{ch}, n)...)
		}
		return append(name, 0)
	}
	for _, size := range []int{216, 217} {
		names := [][]byte{longName('a', 255), longName('b', 241), longName('c', 248), longName('d', 248), longName('e', size)}
		q := proofWireQuery(names[0])
		var rrs [][]byte
		for i := range 4 {
			rrs = append(rrs, proofWireRR(names[i], 5, 3600, names[i+1]))
		}
		for i := range 8 {
			rrs = append(rrs, proofWireRR(names[4], 1, 3600, []byte{11, 22, 44, byte(i + 1)}))
		}
		a := proofWireReply(q, rrs...)
		got, ok := proofRecords(q, a)
		client, admitted, valid := gateAnswer(q, a)
		if size == 216 {
			if len(a) != 4096 || !ok || len(got) != 8 || got[7].ttl != 3600 {
				t.Fatal("valid boundary rejected")
			}
			_, question, _, _ := proofINQuestion(q)
			check, clean := proofRecords(q, client, question)
			if !valid || !clean || !slices.Equal(check, admitted) || len(admitted) != 8 || admitted[7].ttl != 300 ||
				len(client) != len(q)+16*8 || len(proofOffer(client)) > 512 {
				t.Fatal("maximum response was not reduced to a plain A RRset")
			}
			frame := func(payload []byte) io.Reader {
				prefix := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
				return bytes.NewReader(append(prefix, payload...))
			}
			offered, extended := proofOffer(q), proofOffer(a)
			if len(extended) != 4107 || !bytes.Equal(proofRead(frame(a), true, q), a) ||
				!bytes.Equal(proofRead(frame(extended), true, offered), extended) ||
				proofRead(frame(extended), true, q) != nil ||
				proofRead(frame(extended), true, nil) != nil ||
				proofRead(frame(append(extended, 0)), true, offered) != nil ||
				proofRead(frame(append(a, 0)), true, offered) != nil {
				t.Fatal("TCP limit or EDNS framing")
			}
		} else if ok || got != nil || valid || client != nil || admitted != nil {
			t.Fatal("oversized packet admitted")
		}
	}
}

func TestProofRejectEnvelope(t *testing.T) {
	q := proofWireQuery([]byte("\x01a\x04test\x00"))
	rr := proofWireRR(proofPointer(12), 1, 1, []byte{11, 22, 44, 1})
	a := proofWireReply(q, rr)
	if got, ok := proofRecords(q, a); !ok || len(got) != 1 || got[0].ttl != 1 {
		t.Fatal("direct answer")
	}
	reject := func(query, reply []byte) {
		t.Helper()
		if got, ok := proofRecords(query, reply); ok || got != nil {
			t.Fatal("invalid DNS envelope accepted")
		}
		rejectGateAnswer(t, query, reply)
	}
	for i := range q {
		reject(q[:i], a)
	}
	for _, change := range [][2]byte{{0, 1}, {2, 0x05}, {2, 0x87}, {2, 0x8d}, {3, 0x82}, {3, 0x83}, {3, 0xa0},
		{5, 2}, {7, 0}, {7, 2}, {9, 1}, {11, 1}, {13, 'x'}} {
		bad := bytes.Clone(a)
		bad[change[0]] = change[1]
		reject(q, bad)
	}
	reject(q, append(a, 0))
	for _, change := range [][2]byte{{2, 0x81}, {5, 2}, {11, 1}, {12, 0xc0}, {14, 64}, {17, '.'}, {21, 28}, {23, 3}} {
		bad := bytes.Clone(q)
		bad[change[0]] = change[1]
		reject(bad, proofWireReply(bad, rr))
	}
}

func TestProofRejectRecords(t *testing.T) {
	q := proofWireQuery([]byte("\x01a\x04test\x00"))
	root, b, c := proofPointer(12), []byte("\x01b\xc0\x0e"), []byte("\x01c\xc0\x0e")
	ip := []byte{11, 22, 44, 1}
	one := proofWireRR(root, 1, 10, ip)
	alias := proofWireRR(root, 5, 10, b)
	last := proofWireRR(b, 1, 10, ip)
	wrongClass := bytes.Clone(one)
	wrongClass[5] = 3
	// This address would decode as the question name if pointers were
	// allowed to reference arbitrary bytes from an earlier record.
	looksLikeName := proofWireRR(root, 1, 10, []byte{1, 'a', 0xc0, 14})
	bad := map[string][][]byte{
		"wrong class":        {wrongClass},
		"wrong type":         {one, proofWireRR(root, 28, 10, make([]byte, 16))},
		"bad length":         {one, proofWireRR(root, 1, 10, ip[:3])},
		"private":            {one, proofWireRR(root, 1, 10, []byte{10, 0, 0, 1})},
		"zero TTL":           {proofWireRR(root, 1, 0, ip)},
		"long TTL":           {proofWireRR(root, 1, 3601, ip)},
		"zero alias TTL":     {proofWireRR(root, 5, 0, b), last},
		"long alias TTL":     {proofWireRR(root, 5, 3601, b), last},
		"duplicate address":  {one, one},
		"missing answer":     {alias},
		"foreign address":    {last},
		"mixed owners":       {one, proofWireRR(b, 1, 10, []byte{11, 22, 44, 2})},
		"foreign alias":      {one, proofWireRR(b, 5, 10, c)},
		"conflicting alias":  {alias, proofWireRR(root, 5, 10, c), last},
		"duplicate alias":    {alias, alias, last},
		"alias and address":  {alias, one},
		"alias loop":         {alias, proofWireRR(b, 5, 10, root), proofWireRR(c, 1, 10, ip)},
		"terminal loop":      {alias, proofWireRR(b, 5, 10, root), last},
		"alias padding":      {proofWireRR(root, 5, 10, append(bytes.Clone(b), 0)), last},
		"short alias":        {proofWireRR(root, 5, 10, b[:3]), last},
		"pointer loop":       {proofWireRR(proofPointer(len(q)), 1, 10, ip)},
		"forward pointer":    {proofWireRR(root, 5, 10, proofPointer(len(q)+14)), last},
		"pointer outside":    {proofWireRR(proofPointer(0x3fff), 1, 10, ip)},
		"pointer into label": {proofWireRR(proofPointer(13), 1, 10, ip)},
		"pointer into IPv4":  {looksLikeName, proofWireRR(proofPointer(len(q)+12), 1, 10, ip)},
	}
	for i := range 9 {
		bad["nine addresses"] = append(bad["nine addresses"], proofWireRR(root, 1, 10, []byte{11, 22, 44, byte(i + 1)}))
	}
	owner := root
	for i := range 5 {
		next := []byte{1, 'b' + byte(i), 0xc0, 14}
		bad["five aliases"] = append(bad["five aliases"], proofWireRR(owner, 5, 10, next))
		owner = next
	}
	bad["five aliases"] = append(bad["five aliases"], proofWireRR(owner, 1, 10, ip))
	for name, answers := range bad {
		a := proofWireReply(q, answers...)
		if got, ok := proofRecords(q, a); ok || got != nil {
			t.Error("invalid answer accepted", name)
		}
		if name != "long TTL" && name != "long alias TTL" {
			rejectGateAnswer(t, q, a)
		}
	}
}

func rejectGateAnswer(t *testing.T, q, a []byte) {
	t.Helper()
	if out, records, ok := gateAnswer(q, a); ok || out != nil || records != nil {
		t.Fatal("invalid answer produced client data or records")
	}
}

func TestGateAnswerFlatten(t *testing.T) {
	wire := proofOffer(proofWireQuery([]byte("\x01A\x04test\x00")))
	wire[3] = 0x20
	q, name, kind, opt := proofINQuestion(wire)
	if name != "a.test" || kind != 1 || !opt || q[3] != 0 || q[11] != 0 {
		t.Fatal("EDNS or AD not terminated")
	}
	first := netip.MustParseAddr("11.22.44.1")
	second := netip.MustParseAddr("11.22.44.2")
	root := proofPointer(12)
	answer := func(t1, t2, a1, a2 uint32) []byte {
		return proofWireReply(q,
			proofWireRR(root, 5, t1, []byte("\x01b\xc0\x0e")),
			proofWireRR(proofPointer(len(q)+12), 5, t2, []byte("\x01c\xc0\x0e")),
			proofWireRR(proofPointer(len(q)+28), 1, a1, first.AsSlice()),
			proofWireRR(proofPointer(len(q)+32), 1, a2, second.AsSlice()))
	}
	for _, tt := range []struct{ t1, t2, a1, a2, want uint32 }{
		{86400, 3601, 1<<31 - 1, 604800, 300},
		{2, 60, 120, 45, 2}, {120, 3, 45, 60, 3},
		{60, 120, 4, 45, 4}, {60, 120, 45, 1, 1},
	} {
		a := answer(tt.t1, tt.t2, tt.a1, tt.a2)
		beforeQ, beforeA := bytes.Clone(q), bytes.Clone(a)
		client, records, ok := gateAnswer(q, a)
		want := proofWireReply(q, proofWireRR(root, 1, tt.want, first.AsSlice()), proofWireRR(root, 1, tt.want, second.AsSlice()))
		want[2] = 0x81
		if !ok || !bytes.Equal(client, want) ||
			!slices.Equal(records, []proofRecord{{first, tt.want}, {second, tt.want}}) {
			t.Fatal("unexpected QNAME, flags, address, TTL or exposed alias")
		}
		client[0]++
		if !bytes.Equal(q, beforeQ) || !bytes.Equal(a, beforeA) {
			t.Fatal("mutated or reused input buffer")
		}
	}
	a := answer(1, 2, 3, 4)
	for i := range a {
		rejectGateAnswer(t, q, a[:i])
	}
	for _, ttl := range []uint32{0, 1 << 31, 1<<32 - 1} {
		rejectGateAnswer(t, q, answer(ttl, 2, 3, 4))
		rejectGateAnswer(t, q, answer(1, 2, 3, ttl))
	}
}

func TestGateAnswerNegative(t *testing.T) {
	q := proofWireQuery([]byte("\x03www\x01a\x04TEST\x00"))
	zone := proofPointer(16)
	// Compressed MNAME, an RNAME with a literal dot, and five uint32s.
	names := []byte("\x02ns\xc0\x10\x03a.b\xc0\x10")
	rdata := append(bytes.Clone(names), make([]byte, 20)...)
	negative := func(code byte, authority ...[]byte) []byte {
		a := proofWireReply(q)
		a[3], a[9] = 0x80|code, byte(len(authority))
		for _, rr := range authority {
			a = append(a, rr...)
		}
		return a
	}
	for _, code := range []byte{0, 3} {
		want := negative(code)
		want[2] = 0x81
		for _, owner := range [][]byte{nil, {0}, proofPointer(18), zone, proofPointer(12), []byte("\x01A\x04test\x00")} {
			a := negative(code)
			if owner != nil {
				a = negative(code, proofWireRR(owner, 6, 86400, rdata))
			}
			client, records, ok := gateAnswer(q, a)
			if !ok || !bytes.Equal(client, want) || records != nil {
				t.Fatal("negative response did not preserve the question and RCODE alone")
			}
			if rr, ok := proofRecords(q, a); ok || rr != nil {
				t.Fatal("negative response changed legacy positive-only admission")
			}
		}
	}
	soa := proofWireRR(zone, 6, 60, rdata)
	a := negative(3, soa)
	for i := range a {
		rejectGateAnswer(t, q, a[:i])
	}
	for _, change := range [][2]int{
		{0, 0}, {2, 0x87}, {3, 0xa3}, {3, 0x93}, {3, 0x82}, {5, 2}, {7, 1}, {9, 0}, {11, 1},
		{len(q) + 3, 1}, {len(q) + 5, 3}, {len(q) + 11, len(rdata) - 1},
	} {
		bad := bytes.Clone(a)
		bad[change[0]] = byte(change[1])
		rejectGateAnswer(t, q, bad)
	}
	for _, owner := range [][]byte{[]byte("\x02ba\xc0\x12"), []byte("\x01b\xc0\x10"), proofPointer(13)} {
		rejectGateAnswer(t, q, negative(3, proofWireRR(owner, 6, 60, rdata)))
	}
	for _, data := range [][]byte{
		nil, rdata[:len(rdata)-1], append(bytes.Clone(rdata), 0),
		append(proofPointer(len(q)+12), rdata[5:]...),
		append(bytes.Clone(names[:5]), append(proofPointer(len(q)+13), make([]byte, 20)...)...),
	} {
		rejectGateAnswer(t, q, negative(0, proofWireRR(zone, 6, 60, data)))
	}
	rejectGateAnswer(t, q, negative(0, soa, soa))
	rejectGateAnswer(t, q, append(negative(3), soa...))
	rejectGateAnswer(t, q, append(negative(3, soa), soa...))
	rejectGateAnswer(t, q, proofOffer(negative(0)))
	positive := proofWireReply(q, proofWireRR(proofPointer(12), 1, 60, []byte{11, 22, 44, 1}))
	positive[9] = 1
	rejectGateAnswer(t, q, append(positive, soa...))
}
