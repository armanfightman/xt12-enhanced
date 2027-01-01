package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const sample = `{"version":1,"groups":[{"id":"video","domains":["VIDEO.example.","cdn.example"]}],"rules":[
 {"id":"all","priority":30,"enabled":true,"target":"@video","via":"wgc1","fallback":"block"},
 {"id":"direct","priority":10,"enabled":true,"source":"192.168.10.2","target":"shop.video.example","via":"wan","fallback":"wan"},
 {"id":"off","priority":5,"enabled":false,"target":"paused.example","via":"wgc3","fallback":"block"},
 {"id":"range","priority":40,"enabled":true,"target":"11.22.33.0/24","via":"wgc2","fallback":"wan"}
]}`

func mustPolicy(t testing.TB, s string) Policy {
	t.Helper()
	p, e := parse([]byte(s))
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func ctx() Context {
	return Context{WAN: "eth0", LAN: netip.MustParsePrefix("192.168.10.0/24"), Links: Links{"wgc1": {Configured: true, Ready: true, Recent: true}, "wgc2": {Configured: true, Ready: false, Recent: false}}}
}
func TestSuffixAndGroups(t *testing.T) {
	p := mustPolicy(t, sample)
	related := []string{p.Matches[0].Set, p.Matches[1].Set}
	slices.Sort(related)
	if len(p.Matches) != 3 || len(p.Sets) != 2 || strings.Contains(p.DNS, "paused") || !strings.Contains(p.DNS, "ipset=/shop.video.example/"+strings.Join(related, ",")+","+p.History[0].Set+"\n") || !strings.Contains(p.DNS, "ipset=/video.example/"+p.Matches[1].Set+","+p.History[0].Set+"\n") {
		t.Fatal(p.DNS)
	}
	if !under("a.b.example", "b.example") || under("ab.example", "b.example") {
		t.Fatal("label boundary")
	}
	raw, _ := json.Marshal(p.Config)
	if p.DNS != mustPolicy(t, string(raw)).DNS {
		t.Fatal("unstable order")
	}
}
func TestInvalidInput(t *testing.T) {
	cases := []string{sample + "{}", strings.Repeat("x", maxConfig+1), "{}", strings.Replace(sample, "\"enabled\":true,", "", 1)}
	for _, pair := range [][2]string{{"\"version\":1", "\"version\":1,\"version\":2"}, {"\"version\":1", "\"version\":1,\"secret\":1"}, {"\"version\":1", "\"Version\":1"}, {"\"version\":1", "\"version\":3"}, {"true", "null"}, {"10,\"enabled", "30,\"enabled"}, {"direct", "all"}, {"direct", "<svg>"}, {"wgc1", "wgc6"}, {"block", "allow"}, {"@video", "@bad"}, {"192.168.10.2", "8.8.8.8"}, {"11.22.33.0/24", "0.0.0.0/0"}, {"11.22.33.0/24", "11.22.33.1/24"}, {"11.22.33.0/24", "2001:db8::1"}, {"cdn.example", "video.example"}} {
		cases = append(cases, strings.Replace(sample, pair[0], pair[1], 1))
	}
	for _, target := range []string{"8.8.8.8;id", "127.0.0.1", "10.0.0.0/8", "169.254.1.1", "224.1.1.1", "192.168.1.1", "192.0.2.1", "https://x.example", "*.example.net", "foo..example", "-x.example", "x-.example", "x.lan", "ASUSROUTER.COM", "router.asus.com", "test.local", "bücher.example", "x.1", "a/b.example", "x.example\\nother", "1.2.3.999", strings.Repeat("a", 64) + ".example"} {
		cases = append(cases, strings.Replace(sample, "shop.video.example", target, 1))
	}
	for i, s := range cases {
		if _, e := parse([]byte(s)); e == nil {
			t.Errorf("accepted case %d", i)
		}
	}
}
func TestTrafficScope(t *testing.T) {
	p := mustPolicy(t, sample)
	c := ctx()
	f := p.firewall(c)
	for _, s := range []string{"! -s 192.168.10.0/24 -j RETURN", "-d 10.0.0.0/8 -j RETURN", "-s 192.168.10.2/32 -m set", "-j MARK --set-xmark 0xa000/0xf000", "! -o wgc1 -m set --match-set " + p.Matches[1].Set + " dst -j DROP", "-d 11.22.33.0/24 -j RETURN"} {
		if !strings.Contains(f, s) {
			t.Error(s)
		}
	}
	if strings.Contains(f, "wgc2") || strings.Contains(f, "OUTPUT") || strings.Contains(f, "ACCEPT") || strings.Count(f, "-j MARK") != 2 || strings.Index(f, "-s 192.168.10.2") > strings.Index(f, "-j MARK --set-xmark 0xa000") {
		t.Fatal("priority or scope")
	}
	c.Links["wgc1"] = Link{}
	c.Links["wgc2"] = Link{Ready: true}
	if !strings.Contains(p.firewall(c), "! -o wgc1 -m set --match-set "+p.Matches[1].Set+" dst -j DROP") || !strings.Contains(p.firewall(c), "! -o wgc2 -j DROP") {
		t.Fatal("failover")
	}
	p = mustPolicy(t, `{"version":1,"groups":[],"rules":[]}`)
	if p.DNS != "" || p.firewall(c) != "" || len(p.routes()) > 0 {
		t.Fatal("empty config must do nothing")
	}
}
func TestRoutes(t *testing.T) {
	p := mustPolicy(t, sample)
	if !slices.Equal(p.routes(), []Route{{13000, "wgc1", false}, {13001, "wgc1", true}, {13002, "wgc2", false}, {13003, "wgc2", true}}) {
		t.Fatal(p.routes())
	}
	if !p.routes()[1].matches("13001: from all fwmark 0xa000/0xf000 iif br0 prohibit") || p.routes()[1].matches("13001: from all iif br1 fwmark 0xa000/0xf000 prohibit") {
		t.Fatal("rpdb ownership")
	}
	a := "0.0.0.0/1 dev wgc1\n"
	b := "128.0.0.0/1 dev wgc1"
	if !pairedRoutes(a+b, "wgc1") || pairedRoutes(a, "wgc1") || pairedRoutes(a+b+" linkdown", "wgc1") || pairedRoutes(a+b, "wgc2") {
		t.Fatal("wg routes")
	}
}
func FuzzPolicy(f *testing.F) {
	f.Add(sample)
	f.Fuzz(func(t *testing.T, s string) {
		p, e := parse([]byte(s))
		if e != nil {
			return
		}
		b, _ := json.Marshal(p.Config)
		q := mustPolicy(t, string(b))
		if q.DNS != p.DNS || p.firewall(ctx()) != q.firewall(ctx()) {
			t.Fatal("not deterministic")
		}
	})
}
func BenchmarkCompile(b *testing.B) {
	p := mustPolicy(b, sample)
	for i := 0; i < 61; i++ {
		p.Config.Groups[0].Domains = append(p.Config.Groups[0].Domains, fmt.Sprintf("service%d.example", i))
	}
	large, _ := json.Marshal(p.Config)
	for _, test := range []struct{ name, stringData string }{{"empty", emptyJSON}, {"three", sample}, {"sixty_four", string(large)}} {
		b.Run(test.name, func(b *testing.B) {
			input := []byte(test.stringData)
			for b.Loop() {
				if _, e := parse(input); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}

func TestFixedGuestSlot(t *testing.T) {
	for _, dev := range []string{"awga", "tun11", "xray0", "wgc6", "tun12"} {
		raw := strings.Replace(sample, "wgc1", dev, 1)
		p, e := parse([]byte(raw))
		if dev != labDevice {
			if e == nil {
				t.Fatal("unqualified slot", dev)
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		r := p.routes()
		a := r[len(r)-2]
		if a.Pref != 13010 || a.Device != dev || a.mark() != "0xf000/0xf000" || !a.matches("13010: from all iif br0 fwmark 0xf000/0xf000 lookup "+labTable) {
			t.Fatal("wrong guest binding", r)
		}
		// TUN may use an explicitly named native standby. A missing or
		// stale standby keeps the protected primary and its prohibit route.
		pair := mustPolicy(t, strings.Replace(raw, `"fallback":"block"`, `"fallback":"block","backup":"wgc1"`, 1))
		// Even a complete cached record cannot authorize a probe on a
		// TUN whose name was later reused by a WireGuard endpoint.
		host := fixture(t)
		addr, _ := targets("11.1.1.1:80 11.1.1.2:443")
		grant := monitor{Revision: revision(pair), Session: strings.Repeat("a", 32), Targets: addr, Slots: pair.monitored()}
		for slot := range grant.Slots {
			grant.Slots[slot] = observation{Peer: strings.Repeat("a", 64), Path: strings.Repeat("b", 64)}
		}
		if err := grant.save(host.Host); err != nil {
			t.Fatal(err)
		}
		if _, err := host.collectProbes(pair, Links{}, false, nil, func() (int64, error) { return 1, nil }); err == nil || err.Error() != "probe_state" {
			t.Fatal("foreign monitor record accepted", err)
		}
		c := ctx()
		m := pair.Matches[1]
		if m.via(c) != "wgc1" {
			t.Fatal("missing explicit native standby")
		}
		c.Links["wgc1"] = Link{Configured: true, Ready: true}
		if m.via(c) != dev {
			t.Fatal("stale standby admitted")
		}
		c = ctx()
		c.Links[dev] = Link{Configured: true, Ready: true}
		if m.via(c) != dev {
			t.Fatal("primary not restored")
		}
		for _, bad := range []string{
			strings.Replace(raw, `"fallback":"block"`, `"fallback":"wan"`, 1),
			strings.Replace(raw, `"fallback":"block"`, `"fallback":"wan","backup":"wgc1"`, 1),
			strings.Replace(sample, `"fallback":"block"`, `"fallback":"block","backup":"`+dev+`"`, 1),
		} {
			if _, e := parse([]byte(bad)); e == nil {
				t.Fatal("guest tunnel admitted as fallback")
			}
		}
	}
}
