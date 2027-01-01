package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const devicePolicy = `{"version":1,
 "connections":[{"id":"north","name":"Primary","slot":"wgc1","enabled":true}],
 "groups":[{"id":"team","domains":["media.example"]}],
 "devices":[
  {"id":"team","name":"Team","addresses":["192.168.10.2","192.168.10.10"]},
  {"id":"direct","name":"Exceptions","addresses":["192.168.10.2","192.168.10.3"]}],
 "rules":[
  {"id":"strict","priority":40,"enabled":true,"source":"@team","target":"*","via":"north","fallback":"block"},
  {"id":"early","priority":10,"enabled":true,"source":"@team","target":"@team","via":"north","backup":"wgc2","fallback":"block"},
  {"id":"direct","priority":20,"enabled":true,"source":"@direct","target":"11.22.44.57","via":"wan","fallback":"wan"},
  {"id":"late","priority":30,"enabled":true,"source":"@team","target":"other.example","via":"wgc2","fallback":"block"}
]}`

func TestDeviceGroupExpansion(t *testing.T) {
	p := mustPolicy(t, devicePolicy)
	clients := []string{"192.168.10.10", "192.168.10.2"}
	if len(p.Config.Rules) != 4 || p.Config.Rules[0].Source != "@team" || p.Config.Rules[0].Via != "north" ||
		!slices.Equal(p.Config.Devices[0].Addresses, clients) || len(p.Matches) != 8 || len(p.Sets) != 2 || len(p.History) != 4 {
		t.Fatal("group expansion changed the stored policy or duplicated a classifier")
	}
	for i, source := range clients {
		m := p.Matches[i]
		if m.Source != source || m.ID != "early" || m.Priority != 10 || m.Via != "wgc1" || m.Backup != "wgc2" ||
			m.Set != p.Matches[0].Set || m.history() == "" || m.history() == p.Matches[4+i].history() ||
			!strings.Contains(p.DNS, m.history()) || p.Matches[4+i].boundary != "direct" {
			t.Fatal("lost source, priority, slot binding or history boundary")
		}
	}
	if p.Matches[0].history() == p.Matches[1].history() || strings.Count(p.DNS, p.Matches[0].Set) != 1 {
		t.Fatal("device histories must be independent of the shared positive set")
	}
	sorted := strings.Replace(devicePolicy, `"192.168.10.2","192.168.10.10"`, `"192.168.10.10","192.168.10.2"`, 1)
	for _, raw := range []string{sorted, string(rawPolicy(p))} {
		q := mustPolicy(t, raw)
		if revision(q) != revision(p) || q.DNS != p.DNS || q.firewall(ctx()) != p.firewall(ctx()) {
			t.Fatal("unstable device policy")
		}
	}
	if raw := rawPolicy(mustPolicy(t, `{"version":1,"groups":[],"devices":[],"rules":[]}`)); string(raw) != emptyJSON {
		t.Fatal("empty device list changed legacy revision")
	}
}

func TestCheckedDNSWire(t *testing.T) {
	raw := func(value string) string {
		return strings.Replace(devicePolicy, `"version":1`, `"version":1,"checkedDNS":`+value, 1)
	}
	legacy := mustPolicy(t, devicePolicy)
	off := mustPolicy(t, raw("false"))
	on := mustPolicy(t, raw("true"))
	if legacy.Config.CheckedDNS || off.Config.CheckedDNS || revision(off) != revision(legacy) ||
		!on.Config.CheckedDNS || on.DNS != legacy.DNS || revision(on) == revision(legacy) ||
		!mustPolicy(t, string(rawPolicy(on))).Config.CheckedDNS {
		t.Fatal("checked DNS must be explicit, revision-bound and preserve the DNS plan")
	}
	for _, invalid := range []string{"null", "0", "1", `"true"`, "{}", "[true]", `true,"checkedDNS":false`, `false,"checkeddns":true`} {
		if _, e := parse([]byte(raw(invalid))); e == nil {
			t.Fatal("accepted invalid checkedDNS", invalid)
		}
	}
}

func TestDeviceGroupValidation(t *testing.T) {
	for i, bad := range [][2]string{
		{`"devices":`, `"devices":[],"dev\u0069ces":`},
		{`"devices":`, `"Devices":`},
		{`"id":"direct"`, `"id":"team"`},
		{`"id":"team","name"`, `"id":"bad id","name"`},
		{`"name":"Team",`, ""},
		{"Team", " Team"},
		{"Team", strings.Repeat("É", 49)},
		{`"addresses":`, `"addresses":[],"addresses":`},
		{`"addresses":`, `"unknown":true,"addresses":`},
		{`["192.168.10.2","192.168.10.10"]`, "[]"},
		{`"192.168.10.10"`, "null"},
		{`"192.168.10.10"`, `["192.168.10.10"]`},
		{`"192.168.10.10"`, `"192.168.10.2"`},
		{"192.168.10.10", "8.8.8.8"},
		{"192.168.10.10", "192.168.10.02"},
		{"192.168.10.10", "192.168.10.2/32"},
		{"192.168.10.10", "::ffff:192.168.10.2"},
		{`"id":"team","name"`, `"id":"other","name"`},
		{`"target":"@team"`, `"target":"@direct"`},
		{`"enabled":true,"source":"@team"`, `"enabled":false,"source":"@missing"`},
		{`"target":"*","via":"north","fallback":"block"`, `"target":"*","via":"wan","fallback":"wan"`},
	} {
		if _, err := parse([]byte(strings.Replace(devicePolicy, bad[0], bad[1], 1))); err == nil {
			t.Errorf("accepted invalid device policy %d", i)
		}
	}
}

func TestDeviceGroupLimits(t *testing.T) {
	c := Config{Version: 1, Groups: []Group{{ID: "unused"}}}
	for i := range 511 {
		c.Groups[0].Domains = append(c.Groups[0].Domains, fmt.Sprintf("d%d.example", i))
	}
	for i := range 48 {
		g := DeviceGroup{ID: fmt.Sprintf("d%d", i), Name: "Group"}
		for j := range 16 {
			g.Addresses = append(g.Addresses, fmt.Sprintf("10.0.%d.%d", i, j+1))
		}
		c.Devices = append(c.Devices, g)
	}
	for i := range 7 {
		c.Rules = append(c.Rules, Rule{ID: fmt.Sprintf("r%d", i), Priority: i + 1, Enabled: i < 6,
			Source: fmt.Sprintf("@d%d", i), Target: "*", Via: "wgc1", Fallback: "block"})
	}
	c.Rules[0].Target = "media.example"
	p, err := compile(c)
	if err != nil || len(p.Matches) != 96 || len(p.History) != 16 || len(p.Sets) != 1 {
		t.Fatal("96 matches and 512 configured domains should fit", err)
	}
	reject := func(code string) {
		t.Helper()
		if _, err := compile(c); err == nil || err.Error() != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}
	c.Rules[6].Source, c.Rules[6].Enabled = "10.0.0.1", true
	reject("match_limit")
	c.Rules[6].Enabled = false
	c.Rules[1].Target = "another.example"
	reject("set_limit")
	c.Groups = nil
	c.Rules[1].Target = "media.example"
	reject("dns_depth")
	c.Devices[0].Addresses = append(c.Devices[0].Addresses, "10.0.0.17")
	reject("device_group")
	c.Devices = append(c.Devices, DeviceGroup{ID: "last", Name: "Group", Addresses: []string{"10.0.0.1"}})
	reject("count")
}

func TestDeviceGroupGuard(t *testing.T) {
	p := mustPolicy(t, devicePolicy)
	c := ctx()
	var guard [][]string
	for line := range strings.SplitSeq(p.firewall(c), "\n") {
		if strings.HasPrefix(line, "-A "+guardChain+" ") && !strings.Contains(line, " -p tcp ") {
			guard = append(guard, strings.Fields(line)[2:])
		}
	}
	early, late := p.Matches[1], p.Matches[5]
	for i, tc := range []struct {
		source, want string
		sets         map[string]bool
	}{
		{"192.168.10.2", "wgc1", map[string]bool{early.Set: true}},
		{"192.168.10.2", "", map[string]bool{early.history(): true}},
		{"192.168.10.2", c.WAN, map[string]bool{late.Set: true, late.history(): true}},
		{"192.168.10.3", c.WAN, map[string]bool{early.Set: true, early.history(): true}},
		{"192.168.10.10", "wgc2", map[string]bool{late.Set: true}},
		{"192.168.10.10", "wgc1", nil},
		{"192.168.10.4", c.WAN, nil},
	} {
		for _, dev := range []string{c.WAN, "wgc1", "wgc2", "other"} {
			if predicateAllows(t, guard, tc.source, dev, 0, tc.sets) != (tc.want == dev) {
				t.Fatalf("unexpected egress for case %d on %s", i, dev)
			}
		}
	}
	// Repeat with a WAN fallback between the two domain decisions.
	cfg := p.Config
	cfg.Rules = cfg.Rules[:3]
	cfg.Rules[1].Via = "wgc2"
	checkPredicate(t, cfg, c, 0)
	c.Links["wgc1"], c.Links["wgc2"] = c.Links["wgc2"], c.Links["wgc1"]
	checkPredicate(t, cfg, c, 0)
}

func TestDeviceGroupHistoryMigration(t *testing.T) {
	policy := func(source, target string) Policy {
		t.Helper()
		c := mustPolicy(t, devicePolicy).Config
		c.Rules = c.Rules[:1]
		c.Rules[0].Source, c.Rules[0].Target = source, target
		p, err := compile(c)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	group := policy("@team", "media.example")
	global := policy("", "tv.media.example")
	overlap := policy("@direct", "tv.media.example")
	migrate := func(before, after Policy, want ...string) {
		t.Helper()
		var got []string
		n := Network{prior: &before, run: func(cmd, input string) (string, error) {
			for j, h := range before.History {
				if cmd == "ipset list "+h.Set {
					return fmt.Sprintf("Members:\n11.22.44.57 timeout %d", 17+j), nil
				}
			}
			if cmd != "ipset -exist restore" {
				t.Fatal("unexpected permission or state change")
			}
			got = append(got, input)
			return "", nil
		}}
		if err := n.migrateHistory(after, Inventory{sets: before.owners().Sets}); err != nil || !slices.Equal(got, want) {
			t.Fatal("incorrect denial scope or remaining timeout", err)
		}
	}
	// The global set can carry only one timeout per address. Keep the longest.
	migrate(group, global, "add "+global.History[0].Set+" 11.22.44.57 timeout 18\n")
	migrate(global, group, "add "+group.History[0].Set+" 11.22.44.57 timeout 17\n",
		"add "+group.History[1].Set+" 11.22.44.57 timeout 17\n")
	migrate(group, overlap, "add "+overlap.History[0].Set+" 11.22.44.57 timeout 18\n")
	migrate(group, policy("", "other.example"))
	migrate(group, policy("@direct", "media.example")) // already active for the only common source
}

func TestDeviceGroupControl(t *testing.T) {
	l := fixture(t)
	p := mustPolicy(t, devicePolicy)
	if err := l.applyInput("import-lab", []byte(devicePolicy)); err != nil {
		t.Fatal(err)
	}
	l.run = func(cmd, in string) (string, error) {
		switch cmd {
		case "ipset list " + p.Matches[0].Set:
			return "Members:\n11.22.44.57 timeout 100", nil
		case "ip -4 route get 11.22.44.57 from 192.168.10.10 iif br0 mark 0xa000":
			return "11.22.44.57 dev wgc1", nil
		case "ip -4 route get 11.22.44.57 from 192.168.10.10 iif br0":
			return "11.22.44.57 dev eth0", nil
		}
		return l.execute(cmd, in)
	}
	check := func(want Policy, route string) {
		t.Helper()
		if err := l.apply("check"); err != nil {
			t.Fatal(err)
		}
		if err := l.send("route", `{"source":"192.168.10.10","target":"11.22.44.57"}`); err != nil {
			t.Fatal(err)
		}
		s := l.status()
		if s.Route != route || s.Revision != revision(want) || s.Config.Rules[0].Source != "@team" ||
			!slices.Equal(s.Config.Devices[0].Addresses, want.Config.Devices[0].Addresses) {
			t.Fatal("stored group, revision or diagnostic rule changed")
		}
	}
	const via = "rule=early policy=wgc1 fib=wgc1"
	check(p, via)
	for _, invalid := range []string{"192.168.10.0", "192.168.10.1", "192.168.10.255", "10.0.0.2"} {
		bad := strings.Replace(devicePolicy, "192.168.10.10", invalid, 1)
		if err := l.send("save", bad); err == nil || err.Error() != "device_outside_lan" {
			t.Fatal("accepted unusable member", err)
		}
		check(p, via)
	}
	next := strings.Replace(devicePolicy, "192.168.10.10", "192.168.10.11", 1)
	l.k.fail = "dns"
	if err := l.send("save", next); err == nil || err.Error() != "dns_restart" {
		t.Fatal("missing injected failure", err)
	}
	check(p, via)
	if err := l.send("save", next); err != nil {
		t.Fatal(err)
	}
	check(mustPolicy(t, next), "rule=- policy=wan fib=eth0")
	if err := l.send("rollback", "{}"); err != nil {
		t.Fatal(err)
	}
	check(p, via)
}
