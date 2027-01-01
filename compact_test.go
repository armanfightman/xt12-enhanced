package main

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func addressMatch(i int) Match {
	a := netip.AddrFrom4([4]byte{11, 22, 44, byte(i)})
	return Match{Rule: Rule{ID: fmt.Sprintf("r%d", i), Target: a.String(), Via: "wgc1", Backup: "wgc2", Fallback: "block"}, Prefix: netip.PrefixFrom(a, 32)}
}

func TestPacketCompaction(t *testing.T) {
	var p Policy
	for i := 0; i < 64; i++ {
		p.Matches = append(p.Matches, addressMatch(i))
	}
	next := addressMatch(64)
	next.Via, next.Backup = "wgc2", ""
	p.Matches = append(p.Matches, next)
	for _, links := range []Links{{"wgc1": {Configured: true, Ready: true, Recent: false}}, {"wgc2": {Configured: true, Ready: true, Recent: true}}, {}} {
		c := ctx()
		c.Links = links
		plan := p.firewall(c)
		if strings.Count(plan, "-d 11.22.44.0/26 ") != 3 || !strings.Contains(plan, "-d 11.22.44.64/32 ") ||
			!strings.Contains(plan, "! -o "+p.Matches[0].via(c)+" -j DROP") {
			t.Fatal("wrong prefix or egress")
		}
	}
	for i, m := range p.Matches {
		if m.Prefix != addressMatch(i).Prefix || m.ID != addressMatch(i).ID {
			t.Fatal("mutated policy")
		}
	}
	a, b := addressMatch(0), addressMatch(1)
	for _, change := range []func(*Match){
		func(m *Match) { m.Source = "192.168.10.2" },
		func(m *Match) { m.Via = "wgc3" },
		func(m *Match) { m.Backup = "wgc3" },
		func(m *Match) { m.Backup = ""; m.Fallback = "wan" },
		func(m *Match) { *m = addressMatch(2) },
	} {
		x := b
		change(&x)
		if _, ok := combine(a, x); ok {
			t.Fatal("merged across a policy boundary or hole")
		}
	}
	dyn := Match{Rule: a.Rule, Set: "set"}
	dyn.Target = "service.example"
	if _, ok := combine(dyn, dyn); ok {
		t.Fatal("dynamic lookup collapsed")
	}
	dyn.Source = "192.168.10.2"
	all := Match{Rule: dyn.Rule}
	all.Target = "*"
	for _, pair := range [][]Match{{dyn, all}, {all, dyn}} {
		got := (Policy{Matches: pair}).packetMatches()
		if len(got) != 1 || got[0].Target != "*" || got[0].Set != "" {
			t.Fatal("device catch-all")
		}
	}
}

// Independent per-address oracle over ordered policies with overlaps,
// reverse input, disjoint ranges, exceptions and both VPN states.
func TestPacketEquivalence(t *testing.T) {
	pick := func(rules []Match, dst netip.Addr, c Context) string {
		for _, r := range rules {
			if r.Prefix.Contains(dst) {
				return r.via(c)
			}
		}
		return "wan"
	}
	choices := []Match{}
	for i := 0; i < 8; i++ {
		choices = append(choices, addressMatch(i))
	}
	for _, cidr := range []string{"11.22.44.0/30", "11.22.44.4/30", "11.22.44.2/31", "11.22.44.0/29"} {
		v := addressMatch(0)
		v.Target = cidr
		v.Prefix = netip.MustParsePrefix(cidr)
		choices = append(choices, v)
	}
	exception := addressMatch(2)
	exception.Via, exception.Backup, exception.Fallback = "wan", "", "wan"
	choices = append(choices, exception)
	for _, a := range choices {
		for _, b := range choices {
			for _, d := range choices {
				original := []Match{a, b, d}
				compact := (Policy{Matches: original}).packetMatches()
				for _, c := range []Context{ctx(), {Links: Links{"wgc2": {Configured: true, Ready: true, Recent: true}}}} {
					for i := 0; i <= 8; i++ {
						dst := netip.AddrFrom4([4]byte{11, 22, 44, byte(i)})
						if pick(original, dst, c) != pick(compact, dst, c) {
							t.Fatal("changed selected interface")
						}
					}
				}
			}
		}
	}
}

func TestEstablishedWANAndIndependentGuard(t *testing.T) {
	cfg := Config{Version: 1}
	for i := range 64 {
		cfg.Rules = append(cfg.Rules, Rule{ID: fmt.Sprintf("r%d", i), Enabled: true, Priority: i + 1,
			Target: fmt.Sprintf("d%d.example", i), Via: "wgc1", Backup: "wgc2", Fallback: "block"})
	}
	p, err := compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := ctx()
	tunnel := netip.MustParseAddr("10.78.1.1")
	c.tunnelIPs = []tunnelAddress{{tunnel, "wgc1"}, {tunnel, "wgc2"}}
	const wan = "2: eth0@if3 inet 10.77.0.1/24 scope global eth0"
	for _, entry := range []struct {
		addresses   string
		valid, fail bool
	}{
		{wan, true, false}, {"", false, false}, {wan + "\n" + wan, false, false},
		{"2: eth1 inet 10.77.0.1/24", false, false},
		{"2: eth0 inet 192.168.10.2/24", false, false},
		{"2: eth0 inet malformed", false, true},
		{wan + "\n2: eth0 inet 10.78.1.1/32", false, true},
	} {
		addr, err := directNAT(p, c, entry.addresses)
		if addr.IsValid() != entry.valid || (err != nil) != entry.fail {
			t.Fatal("address eligibility", entry, addr, err)
		}
	}
	if addr, err := directNAT(Policy{Matches: p.Matches[:15]}, c, wan); err != nil || addr.IsValid() {
		t.Fatal("small policy")
	}
	p.Matches[15].Source = "192.168.10.2"
	if addr, err := directNAT(Policy{Matches: p.Matches[:16]}, c, wan); err != nil || addr.IsValid() {
		t.Fatal("scoped condition counted as global")
	}
	p.Matches[15].Source = ""
	c.wanNAT, err = directNAT(p, c, wan)
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{"wgc1", "wgc2"} {
		if dev == "wgc2" {
			c.Links["wgc1"] = Link{}
			c.Links["wgc2"] = Link{Configured: true, Ready: true, Recent: true}
		}
		route, guard, found := strings.Cut(p.firewall(c), "-A "+guardChain+" ")
		hint := "-p tcp -m tcp --tcp-flags SYN,ACK ACK -m conntrack --ctstate ESTABLISHED --ctrepldst 10.77.0.1 --ctdir ORIGINAL -j RETURN"
		if !found || strings.Count(route, hint) != 1 || strings.Contains(guard, "ESTABLISHED") ||
			strings.Count(guard, "-o eth0 -m conntrack --ctstate SNAT --ctrepldst 10.78.1.1 --ctdir ORIGINAL -j DROP") != 1 ||
			strings.Count(route, "-m mark ! --mark 0x0"+mask+" -j RETURN") != 7 || len(p.Sets) != 64 {
			t.Fatal("hint, stale NAT or early-exit scope")
		}
		for _, name := range p.Sets {
			if strings.Count(route, name) != 1 || strings.Count(guard, name) != 2 ||
				!strings.Contains(guard, "-m set ! --match-set "+name+" dst") ||
				!strings.Contains(guard, "-o "+dev+" -m set --match-set "+name+" dst -j RETURN") {
				t.Fatal("lost independent membership or egress check")
			}
		}
	}
}
