package main

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type fakeKernel struct {
	sets             []string
	rules            map[int]string
	table, dns, fail string
	writes           int
}

func kernel() *fakeKernel {
	return &fakeKernel{rules: map[int]string{}, sets: []string{"other"}, table: "-N unrelated\n"}
}
func (k *fakeKernel) run(line, input string) (string, error) {
	if k.fail != "" && strings.HasPrefix(line, k.fail) {
		k.fail = ""
		return "", errors.New("injected")
	}
	f := strings.Fields(line)
	switch line {
	case "ipset list -terse":
		var result strings.Builder
		for _, name := range k.sets {
			fmt.Fprintf(&result, "Name: %s\nType: hash:ip\nHeader: family inet hashsize 64 %s\nNumber of entries: 0\n", name, setOptions(name))
		}
		return result.String(), nil
	case "ip -4 rule show":
		s := "0: from all lookup local\n32766: from all lookup main\n"
		for _, r := range k.rules {
			s += r + "\n"
		}
		return s, nil
	case "iptables -t mangle -S":
		return k.table, nil
	case "iptables-restore --noflush --test", "iptables-restore --noflush":
		if !strings.HasPrefix(input, "*mangle\n") || !strings.HasSuffix(input, "COMMIT\n") {
			return "", errors.New("transaction")
		}
		if strings.Contains(line, "--test") {
			return "", nil
		}
		k.writes++
		k.table = "-N unrelated\n"
		if strings.Contains(input, "-X "+guardChain) {
			return "", nil
		}
		k.table += "-N X12E_ROUTE\n-N X12E_GUARD\n-N X12E_REPLY\n"
		for _, s := range strings.Split(input, "\n") {
			if strings.HasPrefix(s, "-I OUTPUT 1 ") {
				s = strings.Replace(s, "-I OUTPUT 1 ", "-A OUTPUT ", 1)
			}
			if strings.HasPrefix(s, "-I FORWARD 1 ") {
				s = strings.Replace(s, "-I FORWARD 1 ", "-A FORWARD ", 1)
			}
			if strings.HasPrefix(s, "-A ") {
				k.table += s + "\n"
			}
		}
		return "", nil
	}
	if strings.HasPrefix(line, "ipset list x12h_") {
		return "Members:", nil
	}
	k.writes++
	switch {
	case strings.HasPrefix(line, "ipset save "):
		return "create " + f[2] + " hash:ip family inet timeout 3600", nil
	case strings.HasPrefix(line, "ipset create "):
		if slices.Contains(k.sets, f[2]) || !strings.HasSuffix(line, setOptions(f[2])) {
			return "", errors.New("duplicate")
		}
		k.sets = append(k.sets, f[2])
	case strings.HasPrefix(line, "ipset destroy "):
		j := slices.Index(k.sets, f[2])
		if j < 0 {
			return "", errors.New("missing")
		}
		k.sets = slices.Delete(k.sets, j, j+1)
	case strings.HasPrefix(line, "ip -4 rule "):
		n, _ := strconv.Atoi(f[5])
		rule := fmt.Sprintf("%d: from all %s", n, strings.Join(f[6:], " "))
		if f[3] == "add" {
			if k.rules[n] != "" {
				return "", errors.New("duplicate")
			}
			k.rules[n] = rule
		} else if k.rules[n] == rule {
			delete(k.rules, n)
		} else {
			return "", errors.New("not_owner")
		}
	default:
		return "", errors.New("unexpected_command")
	}
	return "", nil
}
func (k *fakeKernel) network(t *testing.T) Network {
	return Network{run: k.run, journal: filepath.Join(t.TempDir(), "state"), dns: func(s string, _ bool) error {
		if k.fail == "dns" {
			k.fail = ""
			return errors.New("dns")
		}
		k.dns = s
		return nil
	}}
}
func TestReconcile(t *testing.T) {
	p := mustPolicy(t, sample)
	k := kernel()
	n := k.network(t)
	for j := 0; j < 20; j++ {
		if j == 3 {
			k.table = "-N unrelated\n"
			delete(k.rules, 13000)
		}
		if j == 5 {
			k.sets = []string{"other"}
		}
		if err := n.switchTo(p, ctx()); err != nil {
			t.Fatal(j, err)
		}
		if len(k.rules) != 4 || len(k.sets) != 4 || strings.Count(k.table, "-A PREROUTING") != 1 || strings.Count(k.table, "-A FORWARD") != 1 || k.dns != p.DNS {
			t.Fatal(j, k)
		}
	}
	for range 2 {
		if e := n.switchTo(Policy{}, ctx()); e != nil {
			t.Fatal(e)
		}
		if len(k.rules) != 0 || !slices.Equal(k.sets, []string{"other"}) || k.table != "-N unrelated\n" || k.dns != "" {
			t.Fatal("cleanup")
		}
	}
}
func TestCollisions(t *testing.T) {
	p := mustPolicy(t, sample)
	for j, setup := range []func(*fakeKernel){
		func(k *fakeKernel) { k.sets = append(k.sets, p.Sets[0]) },
		func(k *fakeKernel) { k.rules[13001] = "13001: from all iif br0 fwmark 0xa000/0xf000 prohibit" },
		func(k *fakeKernel) { k.rules[11005] = "11005: from all lookup ovpnc3" },
		func(k *fakeKernel) { k.rules[10] = "10: from all fwmark 0x1000/0x1000 lookup main" },
		func(k *fakeKernel) { k.table += "-N X12E_ROUTE\n" },
		func(k *fakeKernel) { k.table += "-N X12E_REPLY\n" },
		func(k *fakeKernel) { k.table += "-A PREROUTING -j MARK --set-xmark 0x0/0xffff\n" },
	} {
		k := kernel()
		setup(k)
		if e := k.network(t).switchTo(p, ctx()); e == nil || k.writes > 0 {
			t.Fatal("overwrote foreign", j)
		}
	}
}
func TestInterruptedApply(t *testing.T) {
	p := mustPolicy(t, sample)
	for _, cmd := range []string{"ipset create", "ip -4 rule add pref 13002 ", "iptables-restore --noflush --test", "dns"} {
		k := kernel()
		n := k.network(t)
		k.fail = cmd
		if e := n.switchTo(p, ctx()); e == nil {
			t.Fatal(cmd)
		}
		if e := n.switchTo(Policy{}, ctx()); e != nil {
			t.Fatal(e)
		}
		if len(k.rules) != 0 || len(k.sets) != 1 || k.table != "-N unrelated\n" {
			t.Fatal(cmd, k)
		}
	}
}

// DNS restart is outside the xtables transaction. Simulate lost kernel state
// after the chains have already been read back but before persistent commit.
func TestActivationReadback(t *testing.T) {
	p := mustPolicy(t, sample)
	for _, fault := range []string{"set_readback", "route_readback", "firewall_readback", "set_full"} {
		t.Run(fault, func(t *testing.T) {
			k := kernel()
			n := k.network(t)
			dns, restarted := n.dns, false
			n.dns = func(string, bool) error {
				restarted = true
				switch fault {
				case "set_readback":
					k.sets = slices.Delete(k.sets, 1, 2)
				case "route_readback":
					delete(k.rules, 13001)
				case "firewall_readback":
					k.table = "-N unrelated\n"
				}
				return nil
			}
			n.commit = func(string) error {
				t.Fatal("committed despite lost or full object")
				return nil
			}
			n.run = func(line, in string) (string, error) {
				s, e := k.run(line, in)
				if restarted && fault == "set_full" && line == "ipset list -terse" {
					s = strings.ReplaceAll(s, "entries: 0", "entries: 2048")
				}
				return s, e
			}
			if err := n.switchTo(p, ctx()); err == nil || err.Error() != fault {
				t.Fatal("missing or misleading error", err)
			}
			n.run, n.commit, n.dns = k.run, nil, dns
			if err := n.switchTo(Policy{}, ctx()); err != nil || len(k.rules) != 0 ||
				len(k.sets) != 1 || k.sets[0] != "other" || k.table != "-N unrelated\n" {
				t.Fatal("incomplete recovery", err)
			}
		})
	}
}

func TestDeviceSuffix(t *testing.T) {
	const desktop = "192.168.10.2"
	const media = "192.168.10.3"
	device := Rule{ID: "device", Priority: 2, Enabled: true, Source: desktop, Target: "*", Via: "wgc1", Backup: "wgc2", Fallback: "block"}
	c := Config{Version: 1, Rules: []Rule{
		{ID: "direct", Priority: 1, Enabled: true, Source: desktop, Target: "except.example", Via: "wan", Fallback: "wan"},
		device,
		{ID: "general", Priority: 3, Enabled: true, Target: "global.example", Via: "wgc2", Fallback: "block"},
		{ID: "shadowed", Priority: 4, Enabled: true, Source: desktop, Target: "hidden.example", Via: "wan", Fallback: "wan"},
	}}
	for i := 0; len(c.Rules) < maxRules; i++ {
		// All conditions differ in name and share the second source.
		r := device
		r.ID, r.Priority, r.Source = fmt.Sprintf("d%d", i), i+5, media
		r.Target = r.ID + ".example"
		c.Rules = append(c.Rules, r)
	}
	p, err := compile(c)
	if err != nil {
		t.Fatal(err)
	}
	compact := p.packetMatches()
	if len(compact) != len(p.Matches)-1 || compact[0].ID != "direct" || compact[1].ID != "device" ||
		compact[2].ID != "general" || compact[3].ID != "d0" || deviceSuffix(compact) != 3 {
		t.Fatal("priority or scope changed")
	}
	hidden := p.Matches[3].Set
	if !strings.Contains(p.DNS, hidden) || !slices.Contains(p.Sets, hidden) || p.Config.Rules[3].ID != "shadowed" {
		t.Fatal("discarded DNS or original rule")
	}
	for _, links := range []Links{{"wgc1": {Configured: true, Ready: true, Recent: true}}, {"wgc2": {Configured: true, Ready: true, Recent: true}}, {}} {
		c := ctx()
		c.Links = links
		plan := p.firewall(c)
		for _, chain := range []string{routeChain, guardChain} {
			early := "-A " + chain + " ! -s " + media + "/32"
			if chain == guardChain {
				early += " -o " + c.WAN
			}
			early += " -j RETURN\n"
			before, after, found := strings.Cut(plan, early)
			if !found || strings.Contains(plan, hidden) || !strings.Contains(before, compact[2].Set) ||
				!strings.Contains(after, compact[3].Set) || !strings.HasSuffix(plan, "-A X12E_GUARD ! -o "+c.WAN+" -j DROP\n") {
				t.Fatal("shortcut missed a higher rule or bypassed output verification", chain)
			}
		}
	}
	for i := 0; i <= 8; i++ {
		truncated := compact[:3+i]
		if got := deviceSuffix(truncated); (i < 8 && got != len(truncated)) || (i == 8 && got != 3) {
			t.Fatal("short suffix", i, got)
		}
	}
	for _, other := range []string{"", desktop} {
		mixed := slices.Clone(compact)
		mixed[len(mixed)-8].Source = other
		if deviceSuffix(mixed) != len(mixed) {
			t.Fatal("jump skipped an intervening condition")
		}
	}
}

func TestReplacedSetAtRetirement(t *testing.T) {
	k := kernel()
	n := k.network(t)
	if err := n.switchTo(mustPolicy(t, sample), ctx()); err != nil {
		t.Fatal(err)
	}
	dns := n.dns
	replaced := false
	n.dns = func(string, bool) error { replaced = true; return nil }
	n.run = func(line, in string) (string, error) {
		if replaced && strings.HasPrefix(line, "ipset destroy ") {
			t.Fatal("destroy despite replacement")
		}
		out, err := k.run(line, in)
		if replaced && line == "ipset list -terse" {
			out = strings.ReplaceAll(out, "hash:ip", "bitmap:ip")
		}
		return out, err
	}
	if err := n.switchTo(Policy{}, ctx()); err == nil || len(k.sets) < 2 {
		t.Fatal("unrecognized change", err)
	}
	n.dns, n.run = dns, k.run
	if err := n.switchTo(Policy{}, ctx()); err != nil || len(k.sets) != 1 {
		t.Fatal("retry", err)
	}
}

func TestLocalResetGuard(t *testing.T) {
	c := ctx()
	used := map[string]bool{"wgc1": true, "wgc2": true}
	const list = "5: wgc2@if6 inet 10.77.8.2/32 scope global wgc2\n2: eth0 inet 10.70.0.1/24 scope global eth0\n4: wgc1 inet 10.77.8.1/32 scope global wgc1"
	ips, err := tunnelAddresses(list, used, c.Links)
	if err != nil || len(ips) != 2 || ips[0].ip.String() != "10.77.8.1" {
		t.Fatal("address selection", err)
	}
	for _, bad := range []string{"", "4: wgc1 inet 0.0.0.0/0", "4: wgc1 inet injected"} {
		if _, err := tunnelAddresses(bad, used, c.Links); err == nil {
			t.Fatal("accepted unusable interface")
		}
	}
	// Different providers can assign the very same local IP to two slots.
	shared, err := tunnelAddresses(strings.Replace(list, "10.77.8.2", "10.77.8.1", 1), used, Links{})
	if err != nil || len(shared) != 2 {
		t.Fatal("live addresses ignored during shutdown")
	}
	c.tunnelIPs = shared
	pair := mustPolicy(t, sample).firewall(c)
	if strings.Count(pair, "-s 10.77.8.1/32 -j DROP") != 1 || !strings.Contains(pair, "-s 10.77.8.1/32 -o wgc2 -j RETURN") {
		t.Fatal("shared local address")
	}
	c.tunnelIPs = ips
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, sample)
	if err := n.switchTo(p, c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(k.table, "-A OUTPUT -p tcp -m tcp --tcp-flags RST RST -j X12E_REPLY\n") ||
		strings.Count(k.table, "-A X12E_REPLY -s ") != 4 ||
		!strings.Contains(k.table, "-A X12E_REPLY -s 10.77.8.1/32 -o wgc1 -j RETURN\n-A X12E_REPLY -s 10.77.8.1/32 -j DROP\n") ||
		strings.Contains(k.table, "10.70.0.1") {
		t.Fatal("reset guard scope")
	}
	c.tunnelIPs = ips[1:]
	if n.verify(p, c) == nil || n.switchTo(p, c) != nil || strings.Contains(k.table, "10.77.8.1") {
		t.Fatal("stale address")
	}
	k.table += "-A X12E_REPLY -j ACCEPT\n"
	before := k.table
	if n.switchTo(Policy{}, Context{}) == nil || k.table != before {
		t.Fatal("foreign reset rule removed")
	}
}

func TestRebuildHistoryAfterInterruptedRefill(t *testing.T) {
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, sample)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	h := p.History[0].Set
	k.sets = slices.DeleteFunc(k.sets, func(s string) bool { return s == h })
	restores := 0
	n.run = func(cmd, in string) (string, error) {
		switch cmd {
		case "ipset save " + p.Matches[1].Set:
			return "add " + p.Matches[1].Set + " 11.22.44.55 timeout 12", nil
		case "ipset -exist restore":
			restores++
			if in != "add "+h+" 11.22.44.55\n" {
				t.Fatal("untrusted history input")
			}
			if restores == 1 {
				return "", errors.New("interrupted")
			}
			return "", nil
		}
		return k.run(cmd, in)
	}
	if n.switchTo(p, ctx()) == nil || n.verify(p, ctx()) == nil {
		t.Fatal("acknowledged interrupted refill")
	}
	if err := n.switchTo(p, ctx()); err != nil || n.verify(p, ctx()) != nil || restores != 2 {
		t.Fatal("failed to retry", err, restores)
	}
	if n.switchTo(p, ctx()) != nil || restores != 2 {
		t.Fatal("idle reconciliation extended the denial")
	}
}

func TestHistoryScopeAndPriority(t *testing.T) {
	c := Config{Version: 1, Groups: []Group{}, Rules: []Rule{
		{ID: "first", Priority: 1, Enabled: true, Target: "one.example", Via: "wgc1", Fallback: "block"},
		{ID: "allow", Priority: 2, Enabled: true, Target: "11.22.44.55", Via: "wan", Fallback: "wan"},
		{ID: "late", Priority: 3, Enabled: true, Target: "two.example", Via: "wgc2", Fallback: "block"},
		{ID: "device", Priority: 4, Enabled: true, Target: "one.example", Source: "192.168.10.3", Via: "wgc1", Fallback: "block"},
	}}
	p, e := compile(c)
	if e != nil || len(p.History) != 3 {
		t.Fatal(e)
	}
	f := p.firewall(ctx())
	before, after, ok := strings.Cut(f, "-A X12E_GUARD -d 11.22.44.55/32 -j RETURN")
	if !ok || !strings.Contains(before, p.History[0].Set) || strings.Contains(before, p.History[1].Set) || !strings.Contains(after, p.History[1].Set) || !strings.Contains(after, "-s 192.168.10.3/32 -o eth0 -m set --match-set "+p.History[2].Set+" dst -j DROP") {
		t.Fatal("incorrect history scope")
	}
	l := fixture(t)
	if err := l.applyInput("import-lab", rawPolicy(p)); err != nil {
		t.Fatal(err)
	}
	l.Host.run = func(cmd, in string) (string, error) {
		if cmd == "ipset list "+p.History[0].Set {
			return "Members:\n11.22.44.55 timeout 200", nil
		}
		if strings.HasPrefix(cmd, "ipset list x12") {
			return "Members:", nil
		}
		return l.execute(cmd, in)
	}
	if _, err := l.lookup("192.168.10.2", "11.22.44.55"); err == nil || err.Error() != "dns_history" {
		t.Fatal("direct fallback after history", err)
	}
}

func TestHistoryAcquisitionRollback(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	old := slices.Clone(l.k.sets)
	next := strings.Replace(sample, `"id":"off","priority":5,"enabled":false`, `"id":"off","priority":5,"enabled":true,"source":"192.168.10.3"`, 1)
	next = strings.Replace(next, "wgc3", "wgc1", 1)
	l.k.fail = "ipset create x12h_"
	if err := l.applyInput("import-lab", []byte(next)); err == nil || l.k.fail != "" || !slices.Equal(l.k.sets, old) || l.apply("check") != nil {
		t.Fatal("incomplete rollback", err)
	}
}

func TestHistoryCopyOnWrite(t *testing.T) {
	before := mustPolicy(t, sample)
	old := before.History[0].Set
	for _, domain := range []string{"media.video.example", "video.example", "unrelated.example", "notvideo.example"} {
		replacement := strings.Replace(sample, `"@video"`, `"`+domain+`"`, 1)
		replacement = strings.Replace(replacement, `"id":"direct"`, `"id":"renamed"`, 1)
		next := mustPolicy(t, replacement)
		dst := next.History[0].Set
		if old == dst {
			t.Fatal("precommit modification of a live denial set")
		}
		migration := ""
		n := Network{prior: &before, run: func(cmd, in string) (string, error) {
			switch cmd {
			case "ipset list " + old:
				return "Members:\n11.22.44.55 timeout 34\n11.22.44.57 timeout 0", nil
			case "ipset -exist restore":
				migration += in
				return "", nil
			}
			t.Fatal("unexpected migration")
			return "", nil
		}}
		if e := n.migrateHistory(next, Inventory{sets: before.owners().Sets}); e != nil {
			t.Fatal(e)
		}
		expected := ""
		if domain == "media.video.example" || domain == "video.example" {
			expected = "add " + dst + " 11.22.44.55 timeout 34\n"
		}
		if migration != expected {
			t.Fatal("lost expiry, label boundary or owner")
		}
	}
	after := mustPolicy(t, strings.Replace(sample, "cdn.example", "new.example", 1))
	if after.History[0].Set == old {
		t.Fatal("group edit mutated original history")
	}
}

func TestHistoryLimitsAndOverlap(t *testing.T) {
	a := Match{Domains: []string{"a.video.example"}}
	b := Match{Domains: []string{"video.example"}}
	if !overlapsDNS(a, b) || overlapsDNS(b, a) {
		t.Fatal("wrong containment")
	}
	ip := netip.MustParseAddr("11.22.44.55")
	live := map[netip.Addr]int{ip: 39}
	n := Network{run: func(cmd, in string) (string, error) { return "Members:\n11.22.44.55 timeout 21", nil }}
	if n.mergeDenials("x12h_one", live) != nil || live[ip] != 39 {
		t.Fatal("shortened existing denial")
	}
	n.run = func(cmd, in string) (string, error) { return "Members:\n11.22.44.55 timeout 14401", nil }
	if n.mergeDenials("x12h_two", live) == nil {
		t.Fatal("accepted invalid lease")
	}
	k := kernel()
	for j := 0; j < 254; j++ {
		k.sets = append(k.sets, "foreign"+strconv.Itoa(j))
	}
	n = k.network(t)
	if e := n.switchTo(mustPolicy(t, sample), ctx()); e == nil || e.Error() != "set_budget" || k.writes != 0 {
		t.Fatal("overcommitted ipset", e)
	}
}

func TestXtablesRetryScope(t *testing.T) {
	const read = "iptables -t mangle -S"
	for _, tc := range []struct {
		line                     string
		code, failures, attempts int
	}{
		{read, 0, 0, 1},
		{read, 4, 1, 2},
		{"iptables -t nat -S POSTROUTING", 4, 2, 3},
		{read, 4, 5, 3},
		{read, 1, 1, 1},
		{read, -1, 1, 1},
		{"iptables -t mangle -I FORWARD 1 -j X12E_GUARD", 4, 1, 1},
		{"iptables-restore --noflush", 4, 1, 1},
		{"ip -4 rule show", 4, 1, 1},
	} {
		failed := errors.New("exec_iptables")
		calls := 0
		out, err := withXtablesRetry(t.Context(), tc.line, func() (string, int, error) {
			calls++
			if calls <= tc.failures {
				return "", tc.code, failed
			}
			return "snapshot", 0, nil
		})
		if calls != tc.attempts {
			t.Fatalf("%s exit %d: %d attempts, want %d", tc.line, tc.code, calls, tc.attempts)
		}
		if calls <= tc.failures {
			if err != failed || out != "" {
				t.Fatal("lost command failure")
			}
		} else if err != nil || out != "snapshot" {
			t.Fatal("lost successful read")
		}
	}
}

func TestMigratedDenialNotExtendedBySelector(t *testing.T) {
	before := mustPolicy(t, sample)
	after := mustPolicy(t, strings.Replace(sample, `"id":"direct"`, `"id":"renamed"`, 1))
	old, next := before.History[0].Set, after.History[0].Set
	count := 0
	n := Network{prior: &before, run: func(cmd, in string) (string, error) {
		switch cmd {
		case "ipset list " + old, "ipset list " + next:
			return "Members:\n11.22.44.55 timeout 34", nil
		case "ipset save " + before.Matches[1].Set:
			return "add " + before.Matches[1].Set + " 11.22.44.55 timeout 10", nil
		case "ipset -exist restore":
			count++
			if in != "add "+next+" 11.22.44.55 timeout 34\n" {
				t.Fatal("lease changed")
			}
			return "", nil
		}
		t.Fatal("unexpected operation")
		return "", nil
	}}
	i := Inventory{sets: before.owners().Sets}
	if n.migrateHistory(after, i) != nil || n.restoreHistory(after, i, nil, false) != nil || count != 1 {
		t.Fatal("expiry reset on refill")
	}
}

func TestOverCapacityOwnedSet(t *testing.T) {
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, sample)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	history := p.History[0].Set
	n.run = func(line, in string) (string, error) {
		out, err := k.run(line, in)
		if line == "ipset list -terse" {
			header := "Name: " + history + "\nType: hash:ip\nHeader: family inet hashsize 64 " + setOptions(history) + "\nNumber of entries: "
			out = strings.Replace(out, header+"0", header+"8193", 1)
		}
		return out, err
	}
	if err := n.verify(p, ctx()); !errors.Is(err, errSetFull) {
		t.Fatal("over-capacity set was not reported as full", err)
	}
	committed := false
	n.prior = &p
	n.commit = func(string) error { committed = true; return nil }
	active := mustPolicy(t, strings.Replace(sample, "wgc1", "wgc3", 1))
	before := k.writes
	for _, next := range []Policy{active, {}} {
		if err := n.switchTo(next, ctx()); !errors.Is(err, errSetFull) || committed || k.writes != before {
			t.Fatal("over-capacity commit", err)
		}
	}
	// Simulate growth of a retiring history set during a change to an
	// empty policy. Even after firewall removal the commit must fail.
	owned, err := loadOwners(n.journal)
	if err != nil {
		t.Fatal(err)
	}
	table := k.table
	k.table = "-N unrelated\n"
	if err := n.readback(owned, Owners{}, false); !errors.Is(err, errSetFull) {
		t.Fatal("missed retiring set", err)
	}
	k.table = table
	n.prior = nil
	n.commit = nil
	if err := n.switchTo(Policy{}, ctx()); err != nil {
		t.Fatal("over-capacity cleanup", err)
	}
	if slices.Contains(k.sets, history) || !slices.Contains(k.sets, "other") {
		t.Fatal("wrong set cleanup")
	}
}
